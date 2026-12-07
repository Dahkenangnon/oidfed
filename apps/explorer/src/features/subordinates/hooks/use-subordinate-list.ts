/** Retrieve and filter an authority’s subordinate listing. */

import { fetchEntityConfiguration, fetchListSubordinates, validateEntityId } from "@oidfed/core";
import { useCallback, useEffect, useMemo, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { extractFederationEntity } from "@/lib/jwt";
import { federationCrypto } from "../../../lib/crypto.js";

export interface SubordinateFilters {
	readonly entity_type?: string | undefined;
	readonly trust_mark_type?: string | undefined;
	readonly trust_marked?: boolean | undefined;
	readonly intermediate?: boolean | undefined;
}

interface ListingObservation {
	scope: { authority: string; endpoint: string; filters: SubordinateFilters };
	ids: readonly string[];
	observedAt: string;
}
const emptyList: readonly string[] = [];

export function useSubordinateList(authorityId: string | undefined, filters: SubordinateFilters) {
	const [settings] = useSettings();
	const startLookup = usePublicLookup();
	const [attempt, setAttempt] = useState(0);
	const refetch = useCallback(() => setAttempt((value) => value + 1), []);
	const { entity_type, trust_marked, trust_mark_type, intermediate } = filters;
	const query = useMemo(
		() => ({
			authorityId,
			filters: { entity_type, trust_marked, trust_mark_type, intermediate },
			timeout: settings.httpTimeoutMs,
			algorithms: settings.mlDsaAlgorithms,
			attempt,
			startLookup,
		}),
		[
			authorityId,
			entity_type,
			trust_marked,
			trust_mark_type,
			intermediate,
			settings.httpTimeoutMs,
			settings.mlDsaAlgorithms,
			attempt,
			startLookup,
		],
	);
	const [completed, setCompleted] = useState<{
		query: typeof query;
		observation?: ListingObservation | undefined;
		error?: string;
	}>();
	useEffect(() => {
		if (!query.authorityId) return;
		const controller = new AbortController();
		const authority = query.authorityId;
		async function execute(): Promise<ListingObservation | undefined> {
			const id = validateEntityId(authority);
			if (!id.ok) throw new Error(id.error.description);
			const crypto = federationCrypto(query.algorithms ?? []);
			const options = {
				...crypto,
				httpTimeoutMs: query.timeout,
				signal: controller.signal,
				httpClient: query.startLookup(authority, refetch, undefined, controller.signal),
			};
			const ec = await fetchEntityConfiguration(id.value, options);
			if (!ec.ok) throw new Error(ec.error.description);
			const checked = await verifyConfiguration(ec.value, id.value, undefined, crypto);
			if (!checked.ok) throw new Error(checked.error.description);
			const endpoint = extractFederationEntity(checked.value.payload).federation_list_endpoint;
			if (typeof endpoint !== "string") return;
			controller.signal.throwIfAborted();
			const filters = query.filters;
			const list = await fetchListSubordinates(
				endpoint,
				{
					...(filters.entity_type && { entityType: filters.entity_type }),
					...(filters.trust_mark_type && { trustMarkType: filters.trust_mark_type }),
					...(filters.trust_marked !== undefined && { trustMarked: filters.trust_marked }),
					...(filters.intermediate !== undefined && { intermediate: filters.intermediate }),
				},
				options,
			);
			if (!list.ok) throw new Error(list.error.description);
			return {
				scope: { authority, endpoint, filters },
				ids: list.value,
				observedAt: new Date().toISOString(),
			};
		}
		void execute()
			.then((observation) => {
				if (!controller.signal.aborted) setCompleted({ query, observation });
			})
			.catch((error) => {
				if (!controller.signal.aborted)
					setCompleted({ query, error: error instanceof Error ? error.message : "Listing failed" });
			});
		return () => controller.abort();
	}, [query, refetch]);
	const current = completed?.query === query ? completed : undefined;
	return {
		observation: current?.observation,
		entityIds: current?.observation?.ids ?? emptyList,
		listEndpoint: current?.observation?.scope.endpoint ?? null,
		loading: Boolean(authorityId && !current),
		error: current?.error ?? null,
		refetch,
	};
}
