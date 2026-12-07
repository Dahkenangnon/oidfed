/** Load additional entity details for a subordinate listing. */

import { fetchEntityConfiguration, validateEntityId } from "@oidfed/core";
import { useEffect, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { extractFederationEntity } from "@/lib/jwt";
import { federationCrypto } from "../../../lib/crypto.js";

export interface EnrichedEntity {
	readonly organizationName: string | null;
	readonly entityTypes: string[];
	readonly trustMarkCount: number;
}

interface UseSubordinateEnrichmentResult {
	readonly failures: readonly string[];
	readonly enrichment: ReadonlyMap<string, EnrichedEntity>;
	readonly loading: boolean;
}

const CONCURRENCY = 5;

export function useSubordinateEnrichment(
	entityIds: readonly string[],
): UseSubordinateEnrichmentResult {
	const [settings] = useSettings();
	const startLookup = usePublicLookup();
	const [failures, setFailures] = useState<string[]>([]);
	const [retry, setRetry] = useState(0);
	const [enrichment, setEnrichment] = useState<ReadonlyMap<string, EnrichedEntity>>(new Map());
	const [loading, setLoading] = useState(false);

	// biome-ignore lint/correctness/useExhaustiveDependencies: Retry repeats enrichment.
	useEffect(() => {
		setFailures([]);
		if (entityIds.length === 0) {
			setEnrichment(new Map());
			setLoading(false);
			return;
		}

		const controller = new AbortController();
		const httpClient = startLookup(entityIds.join(", "), () => setRetry((n) => n + 1));
		const results = new Map<string, EnrichedEntity>();
		setLoading(true);
		setEnrichment(new Map());

		async function enrichOne(entityId: string): Promise<void> {
			if (controller.signal.aborted) return;
			try {
				const v = validateEntityId(entityId);
				if (!v.ok) throw new Error(v.error.description);

				const ecResult = await fetchEntityConfiguration(v.value, {
					httpClient,
					httpTimeoutMs: settings.httpTimeoutMs,
					signal: controller.signal,
					...federationCrypto(),
				});
				if (!ecResult.ok) throw new Error(ecResult.error.description);

				const decoded = await verifyConfiguration(ecResult.value, v.value);
				if (!decoded.ok) throw new Error(decoded.error.description);

				const payload = decoded.value.payload as Record<string, unknown>;
				const fedEntity = extractFederationEntity(payload);
				const metadata = payload.metadata as Record<string, unknown> | undefined;

				const orgName = (fedEntity.organization_name as string | undefined) ?? null;
				const entityTypes = metadata ? Object.keys(metadata) : [];
				const trustMarks = payload.trust_marks;
				const trustMarkCount = Array.isArray(trustMarks) ? trustMarks.length : 0;

				results.set(entityId, { organizationName: orgName, entityTypes, trustMarkCount });
			} catch (error) {
				if (!controller.signal.aborted)
					setFailures((previous) => [
						...previous,
						`${entityId}: ${error instanceof Error ? error.message : "Lookup failed"}`,
					]);
			}
		}

		async function execute() {
			for (let i = 0; i < entityIds.length; i += CONCURRENCY) {
				if (controller.signal.aborted) break;
				const batch = entityIds.slice(i, i + CONCURRENCY);
				await Promise.all(batch.map(enrichOne));
				if (!controller.signal.aborted) {
					setEnrichment(new Map(results));
				}
			}
		}

		execute().finally(() => {
			if (!controller.signal.aborted) setLoading(false);
		});

		return () => {
			controller.abort();
		};
	}, [entityIds, settings.httpTimeoutMs, retry, startLookup]);

	return { failures, enrichment, loading };
}
