/** Assemble configured anchor keys and report anchors that could not be loaded. */

import {
	fetchEntityConfiguration,
	type JWKSet,
	JWKSetSchema,
	type TrustAnchorSet,
	validateEntityId,
} from "@oidfed/core";
import { useEffect, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { engine } from "../lib/crypto.js";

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

export function useTrustAnchorSet(): UseTrustAnchorSetResult {
	const [settings] = useSettings();
	const startLookup = usePublicLookup();
	const [trustAnchorSet, setTrustAnchorSet] = useState<TrustAnchorSet | null>(null);
	const [anchorsWithoutJwks, setAnchorsWithoutJwks] = useState<readonly string[]>([]);
	const [failedAnchors, setFailedAnchors] = useState<readonly FailedAnchor[]>([]);
	const [loading, setLoading] = useState(false);

	const [retry, setRetry] = useState(0);
	const { trustAnchors } = settings;
	const hasTrustAnchors = trustAnchors.length > 0;

	// biome-ignore lint/correctness/useExhaustiveDependencies: Retry repeats anchor discovery.
	useEffect(() => {
		setTrustAnchorSet(null);
		setFailedAnchors([]);
		setLoading(false);
		if (trustAnchors.length === 0) {
			setAnchorsWithoutJwks([]);
			return;
		}

		const controller = new AbortController();
		setLoading(true);

		const httpClient = startLookup(
			trustAnchors
				.filter((a) => !a.jwks)
				.map((a) => a.entityId)
				.join(", "),
			() => setRetry((n) => n + 1),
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
				const ecResult = await fetchEntityConfiguration(validated.value, {
					httpClient,
					httpTimeoutMs: settings.httpTimeoutMs,
					signal: controller.signal,
					engine: engine,
				});
				if (!ecResult.ok) {
					failed.push({ entityId: ta.entityId, reason: "fetch-failed" });
					continue;
				}

				const decoded = await verifyConfiguration(ecResult.value, ta.entityId);
				if (!decoded.ok) {
					failed.push({ entityId: ta.entityId, reason: "decode-failed" });
					continue;
				}

				map.set(ta.entityId, { jwks: decoded.value.payload.jwks });
			}

			if (controller.signal.aborted) return;

			setFailedAnchors(failed);
			setAnchorsWithoutJwks(
				trustAnchors.filter((ta) => !ta.jwks && map.has(ta.entityId)).map((ta) => ta.entityId),
			);
			if (map.size === 0) {
				setTrustAnchorSet(null);
			} else {
				setTrustAnchorSet(map);
			}
			setLoading(false);
		}

		resolve().catch(() => {
			if (!controller.signal.aborted) {
				setLoading(false);
			}
		});

		return () => {
			controller.abort();
		};
	}, [trustAnchors, settings.httpTimeoutMs, retry, startLookup]);

	return { trustAnchorSet, hasTrustAnchors, anchorsWithoutJwks, failedAnchors, loading };
}
