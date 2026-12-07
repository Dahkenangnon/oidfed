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
import { engine } from "../../../lib/crypto.js";

interface DecodedEntityConfig {
	readonly header: Record<string, unknown>;
	readonly payload: Record<string, unknown>;
	readonly relayed: boolean;
	readonly verificationError: string | null;
	readonly validationErrors: readonly string[];
}

interface UseEntityConfigResult {
	readonly data: DecodedEntityConfig | null;
	readonly rawJwt: string | null;
	readonly loading: boolean;
	readonly error: string | null;
	readonly retryNotice: { label: string; retry: () => void } | undefined;
	readonly refetch: () => void;
}

export function useEntityConfig(entityId: string | undefined): UseEntityConfigResult {
	const [data, setData] = useState<DecodedEntityConfig | null>(null);
	const [rawJwt, setRawJwt] = useState<string | null>(null);
	const [loading, setLoading] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [fetchCount, setFetchCount] = useState(0);
	const [settings] = useSettings();
	const { startLookup, retryNotice } = usePublicLookupWithRetry();

	const refetch = useCallback(() => setFetchCount((c) => c + 1), []);

	// biome-ignore lint/correctness/useExhaustiveDependencies: Retry repeats this lookup.
	useEffect(() => {
		setData(null);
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
			engine: engine,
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

				const checked = await verifyConfiguration(jwt, entityId);
				if (controller.signal.aborted) return;
				setData({
					relayed: httpClient.relayed,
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
				if (!controller.signal.aborted) setLoading(false);
			});

		return () => {
			controller.abort();
		};
	}, [entityId, settings.httpTimeoutMs, fetchCount, refetch, startLookup]);

	return { data, rawJwt, loading, error, refetch, retryNotice };
}
