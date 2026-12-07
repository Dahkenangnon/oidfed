/** Scan subordinate chains for expiration and report progress and remaining lifetimes. */

import {
	fetchEntityConfiguration,
	fetchListSubordinates,
	resolveTrustChains,
	type TrustAnchorSet,
	validateEntityId,
} from "@oidfed/core";
import { useCallback, useEffect, useRef, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { extractFederationEntity } from "@/lib/jwt";
import { federationCrypto } from "../../../lib/crypto.js";

export interface ExpiryEntry {
	readonly entityId: string;
	readonly trustAnchorId: string;
	readonly expiresAt: number; // unix seconds
	readonly daysRemaining: number;
	readonly expired: boolean;
}

export type ExpiryStatus = "expired" | "critical" | "warning" | "soon" | "ok";

export function getExpiryStatus(
	daysRemaining: number,
	thresholds: readonly number[],
): ExpiryStatus {
	const sorted = [...thresholds].sort((a, b) => a - b);
	const [t1 = 7, t2 = 30] = sorted;
	if (daysRemaining <= 0) return "expired";
	if (daysRemaining <= t1) return "critical";
	if (daysRemaining <= t2) return "warning";
	if (daysRemaining <= (sorted[2] ?? 90)) return "soon";
	return "ok";
}

export interface ScanProgress {
	readonly total: number;
	readonly done: number;
}

interface UseExpiryScanResult {
	readonly entries: readonly ExpiryEntry[];
	readonly progress: ScanProgress | null;
	readonly loading: boolean;
	readonly error: string | null;
	readonly scan: (authorityId: string, taSet: TrustAnchorSet) => void;
	readonly abort: () => void;
}

export function useExpiryScan(): UseExpiryScanResult {
	const [settings] = useSettings();
	const startLookup = usePublicLookup();
	const [entries, setEntries] = useState<readonly ExpiryEntry[]>([]);
	const [progress, setProgress] = useState<ScanProgress | null>(null);
	const [loading, setLoading] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const active = useRef<AbortController | null>(null);
	useEffect(() => () => active.current?.abort(), []);

	const abort = useCallback(() => {
		active.current?.abort();
		setError("Scan cancelled. Completed batches are shown below.");
		setLoading(false);
	}, []);

	const scan = useCallback(
		(authorityId: string, taSet: TrustAnchorSet) => {
			const ctrl = new AbortController();
			active.current?.abort();
			active.current = ctrl;
			const httpClient = startLookup(
				authorityId,
				() => scan(authorityId, taSet),
				undefined,
				ctrl.signal,
			);
			setLoading(true);
			setError(null);
			setEntries([]);
			setProgress(null);

			const { httpTimeoutMs, maxChainDepth } = settings;

			async function execute() {
				// 1. Fetch authority EC to get list endpoint
				const validated = validateEntityId(authorityId);
				if (!validated.ok) throw new Error(validated.error.description);

				const ecResult = await fetchEntityConfiguration(validated.value, {
					httpClient,
					httpTimeoutMs,
					signal: ctrl.signal,
					...federationCrypto(),
				});
				if (!ecResult.ok) throw new Error(ecResult.error.description);

				const decoded = await verifyConfiguration(ecResult.value, validated.value);
				if (!decoded.ok) throw new Error(decoded.error.description);

				const payload = decoded.value.payload as Record<string, unknown>;
				const fedEntity = extractFederationEntity(payload);
				const listUrl = fedEntity.federation_list_endpoint as string | undefined;

				if (!listUrl) throw new Error("Authority has no federation_list_endpoint");

				// 2. Fetch subordinate list
				const listed = await fetchListSubordinates(listUrl, undefined, {
					httpClient,
					httpTimeoutMs,
					signal: ctrl.signal,
					...federationCrypto(),
				});
				if (ctrl.signal.aborted) return;
				if (!listed.ok) throw new Error(listed.error.description);
				const entityIds = listed.value;
				setProgress({ total: entityIds.length, done: 0 });

				// 3. Resolve chains for each entity — concurrency-limited
				const CONCURRENCY = 4;
				const results: ExpiryEntry[] = [];
				let done = 0;
				const failures: string[] = [];

				async function processOne(entityId: string) {
					if (ctrl.signal.aborted) return;
					try {
						const v = validateEntityId(entityId);
						if (!v.ok) throw new Error(v.error.description);
						const chainResult = await resolveTrustChains(v.value, taSet, {
							httpClient,
							httpTimeoutMs,
							maxChainDepth,
							signal: ctrl.signal,
							...federationCrypto(),
						});
						if (!chainResult.chains.length)
							throw new Error(
								chainResult.errors[0]?.description ?? "No chain to a configured anchor",
							);
						if (chainResult.incomplete) failures.push(`${entityId}: discovery incomplete`);
						const nowSeconds = Math.floor(Date.now() / 1000);
						for (const chain of chainResult.chains) {
							const daysRemaining = Math.ceil((chain.expiresAt - nowSeconds) / 86400);
							results.push({
								entityId,
								trustAnchorId: chain.trustAnchorId,
								expiresAt: chain.expiresAt,
								daysRemaining,
								expired: chain.expiresAt <= nowSeconds,
							});
						}
					} catch (cause) {
						failures.push(
							`${entityId}: ${cause instanceof Error ? cause.message : "lookup failed"}`,
						);
					} finally {
						done++;
						if (!ctrl.signal.aborted) setProgress({ total: entityIds.length, done });
					}
				}

				// Process in batches
				for (let i = 0; i < entityIds.length; i += CONCURRENCY) {
					if (ctrl.signal.aborted) break;
					const batch = entityIds.slice(i, i + CONCURRENCY);
					await Promise.all(batch.map(processOne));
					if (ctrl.signal.aborted) return;
					if (failures.length) setError(failures.join("\n"));
					setEntries([...results].sort((a, b) => a.expiresAt - b.expiresAt));
				}
			}

			execute()
				.catch((err: unknown) => {
					if (ctrl.signal.aborted) return;
					setError(err instanceof Error ? err.message : "Unknown error");
				})
				.finally(() => {
					if (!ctrl.signal.aborted) setLoading(false);
				});
		},
		[settings, startLookup],
	);

	return { entries, progress, loading, error, scan, abort };
}
