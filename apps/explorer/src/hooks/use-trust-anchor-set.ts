/** Assemble configured anchor keys and report anchors that could not be loaded. */

import {
	fetchEntityConfiguration,
	type JWKSet,
	JWKSetSchema,
	type TrustAnchorSet,
	validateEntityId,
} from "@oidfed/core";
import { useEffect, useMemo, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { federationCrypto } from "../lib/crypto.js";

interface FailedAnchor {
	readonly entityId: string;
	readonly reason: "fetch-failed" | "decode-failed" | "no-jwks" | "invalid-id";
}

interface UseTrustAnchorSetResult {
	readonly trustAnchorSet: TrustAnchorSet | null;
	readonly hasTrustAnchors: boolean;
	readonly anchorsWithoutJwks: readonly string[];
	readonly failedAnchors: readonly FailedAnchor[];
	readonly loading: boolean;
}

export function useTrustAnchorSet(selectedAnchor?: string | null): UseTrustAnchorSetResult {
	const [settings] = useSettings();
	const startLookup = usePublicLookup();
	const [retry, setRetry] = useState(0);
	const query = useMemo(
		() => ({
			anchors: selectedAnchor
				? settings.trustAnchors.filter((a) => a.entityId === selectedAnchor)
				: settings.trustAnchors,
			crypto: federationCrypto(settings.mlDsaAlgorithms ?? []),
			timeout: settings.httpTimeoutMs,
			retry,
			startLookup,
		}),
		[
			selectedAnchor,
			settings.trustAnchors,
			settings.mlDsaAlgorithms,
			settings.httpTimeoutMs,
			retry,
			startLookup,
		],
	);
	const [completed, setCompleted] = useState<{
		query: typeof query;
		result: UseTrustAnchorSetResult;
	}>();
	useEffect(() => {
		const trustAnchors = query.anchors;
		if (!trustAnchors.length) return;
		const controller = new AbortController();

		const httpClient = query.startLookup(
			trustAnchors
				.filter((a) => !a.jwks)
				.map((a) => a.entityId)
				.join(", "),
			() => setRetry((n) => n + 1),
			undefined,
			controller.signal,
		);
		async function resolve() {
			const map = new Map<string, { jwks: JWKSet }>();
			const failed: FailedAnchor[] = [];

			for (const ta of trustAnchors) {
				if (controller.signal.aborted) return;

				const validated = validateEntityId(ta.entityId);
				if (!validated.ok) {
					failed.push({ entityId: ta.entityId, reason: "invalid-id" });
					continue;
				}

				if (ta.jwks !== undefined) {
					const pin = JWKSetSchema.safeParse(ta.jwks);
					if (pin.success && pin.data.keys.length) map.set(ta.entityId, { jwks: pin.data });
					else failed.push({ entityId: ta.entityId, reason: "no-jwks" });
					continue;
				}
				try {
					const ecResult = await fetchEntityConfiguration(validated.value, {
						httpClient,
						httpTimeoutMs: query.timeout,
						signal: controller.signal,
						...query.crypto,
					});
					if (!ecResult.ok) {
						failed.push({ entityId: ta.entityId, reason: "fetch-failed" });
						continue;
					}

					const decoded = await verifyConfiguration(
						ecResult.value,
						ta.entityId,
						undefined,
						query.crypto,
					);
					if (!decoded.ok) {
						failed.push({ entityId: ta.entityId, reason: "decode-failed" });
						continue;
					}

					map.set(ta.entityId, { jwks: decoded.value.payload.jwks });
				} catch {
					failed.push({ entityId: ta.entityId, reason: "fetch-failed" });
				}
			}

			if (controller.signal.aborted) return;

			return {
				trustAnchorSet: map.size ? map : null,
				failedAnchors: failed,
				anchorsWithoutJwks: trustAnchors
					.filter((a) => a.jwks === undefined && map.has(a.entityId))
					.map((a) => a.entityId),
				hasTrustAnchors: true,
				loading: false,
			};
		}
		void resolve().then((result) => {
			if (result && !controller.signal.aborted) setCompleted({ query, result });
		});
		return () => controller.abort();
	}, [query]);
	if (completed?.query === query) return completed.result;
	const hasTrustAnchors = query.anchors.length > 0;
	return {
		trustAnchorSet: null,
		hasTrustAnchors,
		anchorsWithoutJwks: [],
		failedAnchors: [],
		loading: hasTrustAnchors,
	};
}
