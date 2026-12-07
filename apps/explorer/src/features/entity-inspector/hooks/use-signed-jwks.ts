/** Retrieve and inspect signed JWK Sets advertised in entity metadata. */

import type { JWKSet } from "@oidfed/core";
import { verifySignedJwkSet } from "@oidfed/core";
import { useCallback, useEffect, useRef, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { federationCrypto } from "../../../lib/crypto.js";

interface UseSignedJwksResult {
	readonly keys: readonly Record<string, unknown>[] | null;
	readonly loading: boolean;
	readonly error: string | null;
	readonly signatureValid: boolean | null;
	readonly fetch: () => void;
}

export function useSignedJwks(
	uri: string | undefined,
	issuerJwks: { keys: readonly Record<string, unknown>[] } | undefined,
	expectedIssuer: string,
	entityType?: string,
): UseSignedJwksResult {
	const [keys, setKeys] = useState<readonly Record<string, unknown>[] | null>(null);
	const [loading, setLoading] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [signatureValid, setSignatureValid] = useState<boolean | null>(null);
	const abortRef = useRef<AbortController | null>(null);

	const startLookup = usePublicLookup();
	useEffect(() => () => abortRef.current?.abort(), []);
	const fetchKeys = useCallback(() => {
		if (!uri || !issuerJwks) return;

		abortRef.current?.abort();
		const controller = new AbortController();
		abortRef.current = controller;

		if (!URL.canParse(uri)) {
			setError("Invalid advertised key endpoint");
			setKeys(null);
			setSignatureValid(null);
			setLoading(false);
			return;
		}
		setKeys(null);
		setSignatureValid(null);
		setLoading(true);
		setError(null);

		const httpClient = startLookup(expectedIssuer, fetchKeys, [
			{
				url: new URL(uri),
				read: { entityId: expectedIssuer, operation: "signedKeys", entityType },
			},
		]);
		httpClient(uri, {
			signal: controller.signal,
			headers: { Accept: "application/jwk-set+jwt" },
		})
			.then(async (res) => {
				if (!res.ok) throw new Error(`HTTP ${res.status}: ${res.statusText}`);
				const jwt = await res.text();
				const result = await verifySignedJwkSet(
					jwt,
					{
						keys: issuerJwks.keys as JWKSet["keys"],
					},
					{ expectedIssuer, expectedOwner: expectedIssuer, ...federationCrypto() },
				);
				if (controller.signal.aborted) return;
				if (result.ok) {
					setKeys(result.value.keys as unknown as Record<string, unknown>[]);
					setSignatureValid(true);
				} else {
					setError(result.error.description);
					setSignatureValid(false);
				}
			})
			.catch((err: unknown) => {
				if (controller.signal.aborted) return;
				setError(err instanceof Error ? err.message : "Unknown error");
				setSignatureValid(false);
			})
			.finally(() => {
				if (!controller.signal.aborted) setLoading(false);
			});
	}, [uri, issuerJwks, expectedIssuer, startLookup, entityType]);

	return { keys, loading, error, signatureValid, fetch: fetchKeys };
}
