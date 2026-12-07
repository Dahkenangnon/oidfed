/** Fetch and decode the Entity Configuration for inspection. */

import {
	decodeEntityStatement,
	EntityConfigurationSchema,
	fetchEntityConfiguration,
	validateEntityId,
} from "@oidfed/core";
import { useCallback, useEffect, useState } from "react";
import { usePublicLookupWithRetry } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { addRecentEntity } from "@/lib/settings";
import { federationCrypto } from "../../../lib/crypto.js";

export interface DecodedEntityConfig {
	readonly header: Record<string, unknown>;
	readonly payload: Record<string, unknown>;
	readonly pinned: boolean;
	readonly verificationError: string | null;
	readonly validationErrors: readonly string[];
}

interface UseEntityConfigResult {
	readonly relayed: boolean | undefined;
	readonly data: DecodedEntityConfig | null;
	readonly rawJwt: string | null;
	readonly loading: boolean;
	readonly error: string | null;
	readonly canRetryInOtherMode: boolean;
	readonly refetch: () => void;
}

export function useEntityConfig(entityId: string | undefined): UseEntityConfigResult {
	const [relayed, setRelayed] = useState<boolean>();
	const [data, setData] = useState<DecodedEntityConfig | null>(null);
	const [rawJwt, setRawJwt] = useState<string | null>(null);
	const [loading, setLoading] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [fetchCount, setFetchCount] = useState(0);
	const [settings] = useSettings();
	const { startLookup, canRetryInOtherMode } = usePublicLookupWithRetry();

	const refetch = useCallback(() => setFetchCount((c) => c + 1), []);

	// biome-ignore lint/correctness/useExhaustiveDependencies: Retry repeats this lookup.
	useEffect(() => {
		setData(null);
		setRelayed(undefined);
		setRawJwt(null);
		if (!entityId) {
			setData(null);
			setRawJwt(null);
			setError(null);
			setLoading(false);
			return;
		}

		const controller = new AbortController();
		setLoading(true);
		setError(null);

		const validated = validateEntityId(entityId);
		if (!validated.ok) {
			setError(validated.error.description);
			setLoading(false);
			return;
		}

		const httpClient = startLookup(entityId, refetch, undefined, controller.signal);
		fetchEntityConfiguration(validated.value, {
			httpClient,
			httpTimeoutMs: settings.httpTimeoutMs,
			signal: controller.signal,
			...federationCrypto(),
		})
			.then(async (result) => {
				if (controller.signal.aborted) return;

				if (!result.ok) {
					setError(result.error.description);
					setData(null);
					setRawJwt(null);
					return;
				}

				const jwt = result.value;
				setRawJwt(jwt);
				const decoded = decodeEntityStatement(jwt);
				if (!decoded.ok) {
					setError(decoded.error.description);
					return;
				}

				const { header, payload } = decoded.value;

				// Validate against EntityConfigurationSchema
				const validation = EntityConfigurationSchema.safeParse(payload);
				const validationErrors: string[] = [];
				if (!validation.success) {
					for (const issue of validation.error.issues) {
						validationErrors.push(`${issue.path.join(".")}: ${issue.message}`);
					}
				}

				const pin = settings.trustAnchors.find((anchor) => anchor.entityId === entityId)?.jwks;
				const checked = await verifyConfiguration(jwt, entityId, pin);
				if (controller.signal.aborted) return;
				setData({
					pinned: pin !== undefined && checked.ok,
					verificationError: checked.ok ? null : checked.error.description,
					header: header as Record<string, unknown>,
					payload: payload as unknown as Record<string, unknown>,
					validationErrors,
				});
				addRecentEntity(entityId);
			})
			.catch((err: unknown) => {
				if (controller.signal.aborted) return;
				setError(err instanceof Error ? err.message : "Unknown error");
				setData(null);
				setRawJwt(null);
			})
			.finally(() => {
				if (!controller.signal.aborted) {
					setRelayed(httpClient.relayed);
					setLoading(false);
				}
			});

		return () => {
			controller.abort();
		};
	}, [entityId, settings.httpTimeoutMs, settings.trustAnchors, fetchCount, refetch, startLookup]);

	return { data, relayed, rawJwt, loading, error, refetch, canRetryInOtherMode };
}
