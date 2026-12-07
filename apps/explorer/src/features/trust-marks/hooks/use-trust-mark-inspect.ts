/** Decode a Trust Mark and gather its verification details. */

import {
	fetchEntityConfiguration,
	type JWKSet,
	JWKSetSchema,
	JwtTyp,
	type TrustMarkDelegationPayload,
	TrustMarkDelegationPayloadSchema,
	type TrustMarkPayload,
	TrustMarkPayloadSchema,
	type ValidatedTrustMark,
	validateEntityId,
	validateTrustMark,
	validateTrustMarkWithIssuer,
	verifyEntityStatement,
	verifyTrustMarkDelegation,
} from "@oidfed/core";
import { useCallback, useEffect, useRef, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { anchoredIssuerEvidence } from "@/lib/anchored-mark";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { decodeJwtPart } from "@/lib/jwt";
import { federationCrypto } from "../../../lib/crypto.js";

export interface TrustMarkInspectResult {
	readonly payload: TrustMarkPayload;
	readonly validationResult: ValidatedTrustMark | null;
	readonly validationError: string | null;
	readonly signatureOnly: boolean;
	readonly delegation: TrustMarkDelegationPayload | null;
	readonly delegationVerified: boolean | null;
	readonly delegationError: string | null;
	readonly trustMarkOwner: { sub: string; fromTA: string } | null;
	readonly authorizations: readonly { anchor: string; message: string }[];
	readonly issuerTrusted: boolean | null;
	readonly issuerChainError: string | null;
	readonly trustedByTA: string | null;
}

interface UseTrustMarkInspectResult {
	readonly result: TrustMarkInspectResult | null;
	readonly loading: boolean;
	readonly error: string | null;
	readonly inspect: (jwt: string, expectedSubject: string) => void;
}

export function useTrustMarkInspect(): UseTrustMarkInspectResult {
	const [settings] = useSettings();
	const startLookup = usePublicLookup();
	const [result, setResult] = useState<TrustMarkInspectResult | null>(null);
	const [loading, setLoading] = useState(false);
	const [error, setError] = useState<string | null>(null);

	const active = useRef<AbortController | null>(null);
	useEffect(() => () => active.current?.abort(), []);

	const inspect = useCallback(
		(jwt: string, expectedSubject: string) => {
			active.current?.abort();
			const controller = new AbortController();
			active.current = controller;
			const { signal } = controller;
			setLoading(true);
			setError(null);
			setResult(null);

			const { httpTimeoutMs } = settings;

			async function execute() {
				// Normalize whitespace that would cause jose to reject the JWT
				const normalized = jwt.replace(/\s+/g, "");
				// Decode JWT parts
				const parts = normalized.split(".");
				if (parts.length !== 3) throw new Error("Not a valid JWT (expected 3 dot-separated parts)");

				const rawPayload = parts[1] ? decodeJwtPart(parts[1]) : null;
				if (!rawPayload) throw new Error("Failed to decode JWT payload");

				// Parse with schema
				const parsed = TrustMarkPayloadSchema.safeParse(rawPayload);
				if (!parsed.success) {
					throw new Error(
						`Invalid trust mark payload: ${parsed.error.issues[0]?.message ?? "unknown"}`,
					);
				}
				const payload = parsed.data;

				// Fetch issuer EC to get JWKS
				const validated = validateEntityId(payload.iss);
				if (!validated.ok)
					throw new Error(`Invalid issuer entity ID: ${validated.error.description}`);

				const httpClient = startLookup(
					validated.value,
					() => inspect(jwt, expectedSubject),
					undefined,
					signal,
				);
				const ecResult = await fetchEntityConfiguration(validated.value, {
					httpTimeoutMs,
					httpClient,
					signal,
					...federationCrypto(),
				});
				if (!ecResult.ok)
					throw new Error(`Failed to fetch issuer EC: ${ecResult.error.description}`);

				const decodedEc = await verifyConfiguration(ecResult.value, validated.value);
				if (!decodedEc.ok)
					throw new Error(`Failed to decode issuer EC: ${decodedEc.error.description}`);

				const issuerPayload = decodedEc.value.payload as Record<string, unknown>;
				const rawJwks = issuerPayload.jwks as unknown;
				const jwksParsed = JWKSetSchema.safeParse(rawJwks);
				if (!jwksParsed.success) {
					throw new Error("Issuer EC has no valid JWKS");
				}
				const issuerJwks: JWKSet = jwksParsed.data;

				const options = { httpTimeoutMs, httpClient, signal, ...federationCrypto() };
				let validatedMark: ValidatedTrustMark | null = null;
				let validationError: string | null = null;
				let signatureOnly = false;
				let delegationError: string | null = null;

				// Decode delegation if present
				let delegation: TrustMarkDelegationPayload | null = null;
				if (payload.delegation) {
					const delegationParts = payload.delegation.split(".");
					const delegationRaw = delegationParts[1] ? decodeJwtPart(delegationParts[1]) : null;
					if (delegationRaw) {
						const delegationParsed = TrustMarkDelegationPayloadSchema.safeParse(delegationRaw);
						if (delegationParsed.success) {
							delegation = delegationParsed.data;
						}
					}
				}

				const authorizations: { anchor: string; message: string }[] = [];
				let trustedByTA: string | null = null;
				let trustMarkOwner: { sub: string; fromTA: string } | null = null;
				for (const anchor of settings.trustAnchors) {
					signal.throwIfAborted();
					try {
						const evidence = await anchoredIssuerEvidence(
							payload.iss,
							payload.trust_mark_type,
							anchor,
							options,
						);
						const expected = {
							...options,
							expectedSubject,
							expectedTrustMarkType: payload.trust_mark_type,
						};
						const checked = evidence.ok
							? await validateTrustMarkWithIssuer(normalized, evidence.value, expected)
							: evidence;
						const source = anchor.jwks === undefined ? "HTTPS-discovered" : "pinned";
						authorizations.push({
							anchor: anchor.entityId,
							message: checked.ok
								? `Authorized by the ${source} anchor`
								: checked.error.description,
						});
						if (checked.ok) {
							trustedByTA ??= anchor.entityId;
							validatedMark ??= checked.value;
							if (checked.value.delegation)
								trustMarkOwner ??= {
									sub: checked.value.delegation.issuer,
									fromTA: anchor.entityId,
								};
						} else if (payload.delegation && evidence.ok && !trustMarkOwner) {
							const owner = evidence.value.trustMarkOwners[payload.trust_mark_type];
							if (owner) {
								const delegated = await verifyTrustMarkDelegation(payload.delegation, owner, {
									...options,
									expectedTrustMarkIssuer: payload.iss,
									expectedTrustMarkType: payload.trust_mark_type,
								});
								if (!delegated.ok) delegationError = delegated.error.description;
							}
						}
					} catch (error) {
						authorizations.push({
							anchor: anchor.entityId,
							message: error instanceof Error ? error.message : "Anchor unavailable",
						});
					}
				}
				const issuerTrusted = settings.trustAnchors.length ? trustedByTA !== null : null;
				const issuerChainError = null;
				if (!validatedMark) {
					if (payload.delegation) {
						// Without an anchored decision, report only what the issuer's keys establish.
						const signature = await verifyEntityStatement(normalized, issuerJwks, {
							...options,
							artifact: "trust-mark",
							expectedTyp: JwtTyp.TrustMark,
						});
						signatureOnly = signature.ok;
						if (!signature.ok) validationError = signature.error.description;
						else if (expectedSubject !== payload.sub)
							validationError = "Trust Mark subject does not match the expected entity.";
					} else {
						const checked = await validateTrustMark(
							normalized,
							{ [payload.trust_mark_type]: [] },
							issuerJwks,
							{ ...options, expectedSubject },
						);
						if (checked.ok) validatedMark = checked.value;
						else validationError = checked.error.description;
					}
				}
				if (trustMarkOwner) delegationError = null;
				const delegationVerified = trustMarkOwner ? true : delegationError ? false : null;
				if (signal.aborted) return;
				setResult({
					authorizations,
					payload,
					validationResult: validatedMark,
					signatureOnly,
					validationError,
					delegation,
					delegationVerified,
					delegationError,
					trustMarkOwner,
					issuerTrusted,
					issuerChainError,
					trustedByTA,
				});
			}

			execute()
				.catch((err: unknown) => {
					if (!signal.aborted) setError(err instanceof Error ? err.message : "Unknown error");
				})
				.finally(() => {
					if (!signal.aborted) setLoading(false);
				});
		},
		[settings, startLookup],
	);

	return { result, loading, error, inspect };
}
