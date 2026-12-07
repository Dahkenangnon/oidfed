/** Check expiration for a batch of listed subordinates. */

import { resolveTrustChains, type TrustAnchorSet, validateEntityId } from "@oidfed/core";
import { useCallback, useEffect, useRef, useState } from "react";
import type { ExpiryEntry, ScanProgress } from "@/features/expiry/hooks/use-expiry-scan";
import { getExpiryStatus } from "@/features/expiry/hooks/use-expiry-scan";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { federationCrypto } from "../../../lib/crypto.js";

export { getExpiryStatus };

interface UseBatchExpiryResult {
	readonly failures: readonly string[];
	readonly entries: readonly ExpiryEntry[];
	readonly progress: ScanProgress | null;
	readonly running: boolean;
	readonly start: (entityIds: readonly string[], trustAnchorSet: TrustAnchorSet) => void;
	readonly cancel: () => void;
}

const CONCURRENCY = 4;

export function useBatchExpiry(): UseBatchExpiryResult {
	const [settings] = useSettings();
	const startLookup = usePublicLookup();
	const [failures, setFailures] = useState<string[]>([]);
	const [entries, setEntries] = useState<readonly ExpiryEntry[]>([]);
	const [progress, setProgress] = useState<ScanProgress | null>(null);
	const [running, setRunning] = useState(false);
	const active = useRef<AbortController | null>(null);
	useEffect(() => () => active.current?.abort(), []);

	const cancel = useCallback(() => {
		active.current?.abort();
		setRunning(false);
	}, []);

	const start = useCallback(
		(entityIds: readonly string[], trustAnchorSet: TrustAnchorSet) => {
			const ctrl = new AbortController();
			active.current?.abort();
			active.current = ctrl;
			const httpClient = startLookup(
				entityIds.join(", "),
				() => start(entityIds, trustAnchorSet),
				undefined,
				ctrl.signal,
			);
			setRunning(true);
			setEntries([]);
			setFailures([]);
			setProgress({ total: entityIds.length, done: 0 });

			const { httpTimeoutMs, maxChainDepth } = settings;

			const results: ExpiryEntry[] = [];
			let done = 0;

			async function processOne(entityId: string) {
				if (ctrl.signal.aborted) return;
				try {
					const v = validateEntityId(entityId);
					if (!v.ok) throw new Error(v.error.description);
					const chainResult = await resolveTrustChains(v.value, trustAnchorSet, {
						httpTimeoutMs,
						httpClient,
						maxChainDepth,
						signal: ctrl.signal,
						...federationCrypto(),
					});
					if (!chainResult.chains.length)
						throw new Error(
							chainResult.errors[0]?.description ?? "No chain to a configured anchor",
						);
					if (ctrl.signal.aborted) return;
					if (chainResult.incomplete)
						setFailures((items) => [...items, `${entityId}: discovery incomplete`]);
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
				} catch (error) {
					if (!ctrl.signal.aborted)
						setFailures((previous) => [
							...previous,
							`${entityId}: ${error instanceof Error ? error.message : "Lookup failed"}`,
						]);
				} finally {
					done++;
					if (!ctrl.signal.aborted) setProgress({ total: entityIds.length, done });
				}
			}

			async function execute() {
				for (let i = 0; i < entityIds.length; i += CONCURRENCY) {
					if (ctrl.signal.aborted) break;
					const batch = entityIds.slice(i, i + CONCURRENCY);
					await Promise.all(batch.map(processOne));
					if (!ctrl.signal.aborted) {
						setEntries([...results].sort((a, b) => a.expiresAt - b.expiresAt));
					}
				}
			}

			execute().finally(() => {
				if (!ctrl.signal.aborted) setRunning(false);
			});
		},
		[settings, startLookup],
	);

	return { failures, entries, progress, running, start, cancel };
}
