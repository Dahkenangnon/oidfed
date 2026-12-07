/** Load an entity’s configuration and probe its advertised endpoints. */

import { validateEntityId } from "@oidfed/core";
import { useCallback, useEffect, useRef, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { extractFederationEntity } from "@/lib/jwt";
import {
	ENDPOINT_EXPECTED_TYPES,
	type EndpointResult,
	inspectHealthConfiguration,
	probeEndpoint,
} from "@/lib/probe-endpoint";

export type { EndpointResult } from "@/lib/probe-endpoint";

export interface EntitySummary {
	readonly entityId: string;
	readonly organizationName: string | null;
	readonly displayName: string | null;
	readonly description: string | null;
	readonly contacts: readonly string[];
	readonly logoUri: string | null;
	readonly entityTypes: readonly string[];
	readonly endpointAuthAlgs: readonly string[];
}

interface UseHealthCheckResult {
	readonly summary: EntitySummary | null;
	readonly results: readonly EndpointResult[];
	readonly loading: boolean;
	readonly error: string | null;
	readonly liveJwks: { keys: readonly Record<string, unknown>[] } | null;
	readonly cancel: () => void;
	readonly run: (entityId: string, subject?: string) => void;
}

export function useHealthCheck(): UseHealthCheckResult {
	const [settings] = useSettings();
	const active = useRef<AbortController | null>(null);
	useEffect(() => () => active.current?.abort(), []);
	const startLookup = usePublicLookup();
	const [summary, setSummary] = useState<EntitySummary | null>(null);
	const [results, setResults] = useState<readonly EndpointResult[]>([]);
	const [loading, setLoading] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [liveJwks, setLiveJwks] = useState<{ keys: readonly Record<string, unknown>[] } | null>(
		null,
	);

	const run = useCallback(
		(rawEntityId: string, subject?: string) => {
			active.current?.abort();
			const controller = new AbortController();
			active.current = controller;
			const httpClient = startLookup(
				rawEntityId,
				() => run(rawEntityId, subject),
				undefined,
				controller.signal,
			);
			setLoading(true);
			setError(null);
			setSummary(null);
			setResults([]);
			setLiveJwks(null);

			const { httpTimeoutMs } = settings;

			async function execute() {
				const validated = validateEntityId(rawEntityId);
				if (!validated.ok) throw new Error(validated.error.description);

				if (subject && !validateEntityId(subject).ok)
					throw new Error("Invalid subordinate Entity ID");
				const { config, result: configurationResult } = await inspectHealthConfiguration(
					validated.value,
					httpClient,
					httpTimeoutMs,
					controller.signal,
				);
				const payload = config.payload as Record<string, unknown>;
				const federationEntity = extractFederationEntity(payload);
				const metadata = payload.metadata as Record<string, Record<string, unknown>> | undefined;

				// Build summary
				const orgName = (federationEntity.organization_name as string | undefined) ?? null;
				const displayName = (federationEntity.display_name as string | undefined) ?? null;
				const description = (federationEntity.description as string | undefined) ?? null;
				const contacts = Array.isArray(federationEntity.contacts)
					? (federationEntity.contacts as string[])
					: [];
				const logoUri = (federationEntity.logo_uri as string | undefined) ?? null;
				const entityTypes = metadata ? Object.keys(metadata) : [];
				const endpointAuthAlgs = Array.isArray(
					federationEntity.endpoint_auth_signing_alg_values_supported,
				)
					? (federationEntity.endpoint_auth_signing_alg_values_supported as string[])
					: [];

				if (controller.signal.aborted) return;

				// Extract live JWKS for TA key comparison
				const jwksPayload = payload.jwks as
					| { keys: readonly Record<string, unknown>[] }
					| undefined;
				if (jwksPayload?.keys) {
					setLiveJwks(jwksPayload);
				}

				setSummary({
					entityId: rawEntityId,
					organizationName: orgName,
					displayName,
					description,
					contacts,
					logoUri,
					entityTypes,
					endpointAuthAlgs,
				});

				// Well-known endpoint (always probe)
				// Declared endpoints
				const endpointProbes = ENDPOINT_EXPECTED_TYPES.flatMap((ep) => {
					const url = federationEntity[ep.key] as string | undefined;
					if (!url) return [];
					return [
						probeEndpoint(
							ep.label,
							url,
							ep.expectedContentType,
							httpTimeoutMs,
							ep.strategy,
							rawEntityId,
							httpClient,
							controller.signal,
							subject,
							federationEntity[`${ep.key}_auth_methods`],
							config.payload.jwks,
						),
					];
				});

				const probeResults = await Promise.all([configurationResult, ...endpointProbes]);
				if (!controller.signal.aborted) setResults(probeResults);
			}

			execute()
				.catch((err: unknown) => {
					if (!controller.signal.aborted)
						setError(err instanceof Error ? err.message : "Unknown error");
				})
				.finally(() => {
					if (!controller.signal.aborted) setLoading(false);
				});
		},
		[settings, startLookup],
	);

	return {
		summary,
		results,
		loading,
		error,
		liveJwks,
		run,
		cancel: () => {
			active.current?.abort();
			setLoading(false);
			setError("Health check cancelled.");
		},
	};
}
