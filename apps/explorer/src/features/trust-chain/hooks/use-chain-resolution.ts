/** Discover Trust Chains for the selected entity and anchors. */

import {
	type FederationError,
	resolveTrustChains,
	type TrustAnchorSet,
	type TrustChain,
	validateEntityId,
} from "@oidfed/core";
import { useCallback, useEffect, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { federationCrypto } from "../../../lib/crypto.js";

interface UseChainResolutionResult {
	readonly hasResult: boolean;
	readonly incomplete: boolean;
	readonly chains: readonly TrustChain[];
	readonly errors: readonly FederationError[];
	readonly loading: boolean;
	readonly error: string | null;
	readonly refetch: () => void;
}

export function useChainResolution(
	entityId: string | undefined,
	trustAnchorSet: TrustAnchorSet | null,
): UseChainResolutionResult {
	const [incomplete, setIncomplete] = useState(false);
	const [chains, setChains] = useState<readonly TrustChain[] | null>(null);
	const [errors, setErrors] = useState<readonly FederationError[]>([]);
	const [loading, setLoading] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [fetchCount, setFetchCount] = useState(0);
	const [settings] = useSettings();
	const startLookup = usePublicLookup();

	const refetch = useCallback(() => setFetchCount((c) => c + 1), []);

	// biome-ignore lint/correctness/useExhaustiveDependencies: fetchCount triggers refetch
	useEffect(() => {
		setIncomplete(false);
		if (!entityId || !trustAnchorSet) {
			setLoading(false);
			setChains(null);
			setErrors([]);
			setError(null);
			return;
		}

		const validated = validateEntityId(entityId);
		if (!validated.ok) {
			setLoading(false);
			setChains(null);
			setErrors([]);
			setError(validated.error.description);
			return;
		}

		const controller = new AbortController();
		setLoading(true);
		setChains(null);
		setErrors([]);
		setError(null);

		resolveTrustChains(validated.value, trustAnchorSet, {
			httpTimeoutMs: settings.httpTimeoutMs,
			maxChainDepth: settings.maxChainDepth,
			httpClient: startLookup(entityId, refetch),
			signal: controller.signal,
			...federationCrypto(),
		})
			.then((result) => {
				if (controller.signal.aborted) return;
				setIncomplete(result.incomplete === true);
				setChains(result.chains);
				setErrors(result.errors);

				if (result.chains.length === 0 && result.errors.length > 0) {
					setError(
						`No trust chains found. ${result.errors.length} error(s): ${result.errors[0]?.description ?? "unknown"}`,
					);
				}
			})
			.catch((err: unknown) => {
				if (controller.signal.aborted) return;
				setError(err instanceof Error ? err.message : "Unknown error during chain resolution");
				setChains(null);
				setErrors([]);
			})
			.finally(() => {
				if (!controller.signal.aborted) setLoading(false);
			});

		return () => {
			controller.abort();
		};
	}, [
		entityId,
		trustAnchorSet,
		settings.httpTimeoutMs,
		settings.maxChainDepth,
		fetchCount,
		startLookup,
		refetch,
	]);

	return {
		incomplete,
		hasResult: chains !== null,
		chains: chains ?? [],
		errors,
		loading,
		error,
		refetch,
	};
}
