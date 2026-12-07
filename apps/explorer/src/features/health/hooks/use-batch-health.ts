/** Coordinate concurrent health checks for multiple entities. */

import {
	entityConfigurationUrl,
	fetchEntityConfiguration,
	MediaType,
	validateEntityId,
} from "@oidfed/core";
import { useCallback, useEffect, useRef, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { extractFederationEntity } from "@/lib/jwt";
import { ENDPOINT_EXPECTED_TYPES, probeEndpoint } from "@/lib/probe-endpoint";
import { engine } from "../../../lib/crypto.js";

export interface BatchHealthResult {
	readonly error?: string;
	readonly ok: number;
	readonly fail: number;
	readonly total: number;
}

interface UseBatchHealthResult {
	readonly results: ReadonlyMap<string, BatchHealthResult>;
	readonly progress: { readonly done: number; readonly total: number };
	readonly running: boolean;
	readonly start: (entityIds: readonly string[]) => void;
	readonly cancel: () => void;
}

const CONCURRENCY = 4;

export function useBatchHealth(): UseBatchHealthResult {
	const [settings] = useSettings();
	const startLookup = usePublicLookup();
	const [results, setResults] = useState<ReadonlyMap<string, BatchHealthResult>>(new Map());
	const [progress, setProgress] = useState({ done: 0, total: 0 });
	const [running, setRunning] = useState(false);
	const active = useRef<AbortController | null>(null);
	useEffect(() => () => active.current?.abort(), []);

	const cancel = useCallback(() => {
		active.current?.abort();
		setRunning(false);
	}, []);

	const start = useCallback(
		(entityIds: readonly string[]) => {
			const httpClient = startLookup(entityIds.join(", "), () => start(entityIds));
			const ctrl = new AbortController();
			active.current?.abort();
			active.current = ctrl;
			setRunning(true);
			setResults(new Map());
			setProgress({ done: 0, total: entityIds.length });

			const { httpTimeoutMs } = settings;
			const map = new Map<string, BatchHealthResult>();
			let done = 0;

			async function checkOne(entityId: string) {
				if (ctrl.signal.aborted) return;
				try {
					const v = validateEntityId(entityId);
					if (!v.ok) {
						map.set(entityId, { ok: 0, fail: 1, total: 1, error: v.error.description });
						return;
					}

					const ecResult = await fetchEntityConfiguration(v.value, {
						httpTimeoutMs,
						httpClient,
						signal: ctrl.signal,
						engine: engine,
					});
					if (!ecResult.ok) {
						map.set(entityId, { ok: 0, fail: 1, total: 1, error: ecResult.error.description });
						return;
					}

					const decoded = await verifyConfiguration(ecResult.value, v.value);
					if (!decoded.ok) {
						map.set(entityId, { ok: 0, fail: 1, total: 1, error: decoded.error.description });
						return;
					}

					const payload = decoded.value.payload as Record<string, unknown>;
					const fedEntity = extractFederationEntity(payload);

					// Probe well-known + declared endpoints
					const wellKnownUrl = entityConfigurationUrl(v.value);
					const probes = [
						probeEndpoint(
							".well-known",
							wellKnownUrl,
							MediaType.EntityStatement,
							httpTimeoutMs,
							"get-bare",
							entityId,
							httpClient,
							ctrl.signal,
						),
					];

					for (const ep of ENDPOINT_EXPECTED_TYPES) {
						const url = fedEntity[ep.key] as string | undefined;
						if (url) {
							probes.push(
								probeEndpoint(
									ep.label,
									url,
									ep.expectedContentType,
									httpTimeoutMs,
									ep.strategy,
									entityId,
									httpClient,
									ctrl.signal,
								),
							);
						}
					}

					const probeResults = await Promise.all(probes);
					const okCount = probeResults.filter((r) => r.ok).length;
					map.set(entityId, {
						ok: okCount,
						fail: probeResults.length - okCount,
						total: probeResults.length,
					});
				} catch (error) {
					map.set(entityId, {
						ok: 0,
						fail: 1,
						total: 1,
						error: error instanceof Error ? error.message : "Lookup failed",
					});
				} finally {
					done++;
					if (!ctrl.signal.aborted) setProgress({ done, total: entityIds.length });
				}
			}

			async function execute() {
				for (let i = 0; i < entityIds.length; i += CONCURRENCY) {
					if (ctrl.signal.aborted) break;
					const batch = entityIds.slice(i, i + CONCURRENCY);
					await Promise.all(batch.map(checkOne));
					if (!ctrl.signal.aborted) {
						setResults(new Map(map));
					}
				}
			}

			execute().finally(() => {
				if (!ctrl.signal.aborted) setRunning(false);
			});
		},
		[settings, startLookup],
	);

	return { results, progress, running, start, cancel };
}
