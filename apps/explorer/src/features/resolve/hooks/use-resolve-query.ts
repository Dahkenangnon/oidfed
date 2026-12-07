/** Send Resolve requests and track outcomes per Trust Anchor. */

import {
	decodeEntityConfiguration,
	decodeEntityStatement,
	fetchEntityConfiguration,
	fetchResolveResponse,
	type JWKSet,
	JWKSetSchema,
	type ResolveResponsePayload,
	validateEntityId,
	verifyResolveResponse,
} from "@oidfed/core";
import { useCallback, useEffect, useRef, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { extractFederationEntity } from "@/lib/jwt";
import { authenticatedCaller } from "@/lib/lookup-client";
import { anchorPin, requireResult } from "@/lib/trust-evidence";
import { capturePath, evaluateEvidence, type VerificationReport } from "@/lib/verification-report";
import { federationCrypto } from "../../../lib/crypto.js";

export interface ResolveQueryParams {
	readonly resolverEntityId: string;
	readonly subject: string;
	readonly combined?: boolean;
	readonly trustAnchors: readonly string[];
	readonly entityTypes?: string[] | undefined;
}

export interface ResolvePerTaResult {
	readonly trustAnchorId: string;
	readonly responsePayload: ResolveResponsePayload;
	readonly evidence?: string;
	readonly report?: VerificationReport;
	readonly requestUrl: string;
	readonly error?: undefined;
}

export interface ResolvePerTaError {
	readonly trustAnchorId: string;
	readonly responsePayload?: undefined;
	readonly requestUrl: string;
	readonly error: string;
}

export type ResolvePerTaOutcome = ResolvePerTaResult | ResolvePerTaError;

export interface ResolveQueryResult {
	readonly results: readonly ResolvePerTaOutcome[];
	readonly resolveEndpoint: string;
}

interface UseResolveQueryResult {
	readonly result: ResolveQueryResult | null;
	readonly loading: boolean;
	readonly error: string | null;
	readonly query: (params: ResolveQueryParams) => void;
}

export function useResolveQuery(): UseResolveQueryResult {
	const [settings] = useSettings();
	const active = useRef<AbortController | null>(null);
	useEffect(() => () => active.current?.abort(), []);
	const startLookup = usePublicLookup();
	const [result, setResult] = useState<ResolveQueryResult | null>(null);
	const [loading, setLoading] = useState(false);
	const [error, setError] = useState<string | null>(null);

	const query = useCallback(
		(params: ResolveQueryParams) => {
			const httpClient = startLookup(params.resolverEntityId, () => query(params));
			setLoading(true);
			setError(null);
			setResult(null);

			const { httpTimeoutMs } = settings;
			active.current?.abort();
			const controller = new AbortController();
			active.current = controller;

			async function execute() {
				if (params.trustAnchors.length === 0) {
					throw new Error("At least one trust anchor is required");
				}

				// 1. Validate resolver entity ID
				const validatedResolver = validateEntityId(params.resolverEntityId);
				if (!validatedResolver.ok)
					throw new Error(`Invalid resolver entity ID: ${validatedResolver.error.description}`);

				// 2. Fetch resolver's EC once to find federation_resolve_endpoint and JWKS
				const ecResult = await fetchEntityConfiguration(validatedResolver.value, {
					httpClient,
					httpTimeoutMs,
					signal: controller.signal,
					...federationCrypto(),
				});
				if (!ecResult.ok)
					throw new Error(`Failed to fetch resolver EC: ${ecResult.error.description}`);

				const resolverPin = settings.trustAnchors.find(
					(a) => a.entityId === validatedResolver.value,
				)?.jwks;
				const decoded = await verifyConfiguration(
					ecResult.value,
					validatedResolver.value,
					resolverPin,
				);
				if (!decoded.ok)
					throw new Error(`Failed to decode resolver EC: ${decoded.error.description}`);

				const payload = decoded.value.payload as Record<string, unknown>;
				const fedEntity = extractFederationEntity(payload);

				const resolveEndpoint = fedEntity.federation_resolve_endpoint as string | undefined;
				if (!resolveEndpoint)
					throw new Error("Resolver entity has no federation_resolve_endpoint declared");

				// Extract resolver JWKS for response verification
				const rawJwks = payload.jwks as unknown;
				const jwksParsed = JWKSetSchema.safeParse(rawJwks);
				if (!jwksParsed.success) throw new Error("Resolver EC has no valid JWKS");
				const resolverJwks: JWKSet = jwksParsed.data;

				// 3. Fire one resolve request per TA in parallel
				const groups = params.combined
					? [params.trustAnchors]
					: params.trustAnchors.map((id) => [id]);
				const outcomes = await Promise.allSettled(
					groups.map(async (group): Promise<ResolvePerTaOutcome> => {
						const ta = group.join(", ");
						const anchors = group.map((id) => requireResult(validateEntityId(id)));
						const subject = validateEntityId(params.subject);
						let requestUrl = resolveEndpoint;
						let requester: string | undefined;
						if (!subject.ok)
							return {
								trustAnchorId: ta,
								requestUrl,
								error: "Invalid subject or trust anchor Entity ID",
							};
						const response = await fetchResolveResponse(
							resolveEndpoint,
							{
								sub: subject.value,
								trustAnchor: anchors,
								...(params.entityTypes?.length && { entityType: params.entityTypes }),
							},
							{
								httpTimeoutMs,
								signal: controller.signal,
								...federationCrypto(),
								httpClient: async (input, init) => {
									requestUrl = input instanceof Request ? input.url : String(input);
									const response = await httpClient(input, init);
									requester = authenticatedCaller(response);
									return response;
								},
							},
						);
						if (!response.ok)
							return { trustAnchorId: ta, requestUrl, error: response.error.description };
						const jwt = response.value;
						const verifyResult = await verifyResolveResponse(jwt, resolverJwks, {
							expectedIssuer: params.resolverEntityId,
							expectedSubject: params.subject,
							...(requester && { expectedAudience: requester }),
							...federationCrypto(),
						});
						if (!verifyResult.ok) {
							return {
								trustAnchorId: ta,
								requestUrl,
								error: `Response verification failed: ${verifyResult.error.description}`,
							};
						}

						// The resolver signs the embedded chain. Check which path it reports;
						// the exact returned chain is independently checked when its anchor is pinned.
						const chain = verifyResult.value.trust_chain;
						const leaf = decodeEntityConfiguration(chain[0] ?? "");
						const last = decodeEntityStatement(chain.at(-1) ?? "");
						if (
							!leaf.ok ||
							!last.ok ||
							leaf.value.payload.sub !== subject.value ||
							leaf.value.payload.iss !== subject.value ||
							!group.includes(last.value.payload.iss)
						)
							return {
								trustAnchorId: ta,
								requestUrl,
								error:
									"The resolver's embedded chain does not identify the requested subject and anchor.",
							};
						const id = last.value.payload.iss;
						const configs: Record<string, string> = { [validatedResolver.value]: ecResult.value };
						const options = {
							...federationCrypto(),
							httpClient,
							httpTimeoutMs,
							signal: controller.signal,
						};
						let signerChain: string[] = [];
						if (settings.trustAnchors.some((a) => a.entityId === id && a.jwks) && !resolverPin) {
							try {
								const path = await capturePath(
									validatedResolver.value,
									anchorPin(settings, id),
									options,
								);
								signerChain = path.chain;
								Object.assign(configs, path.configurations);
							} catch {
								controller.signal.throwIfAborted();
							}
						}
						const report = await evaluateEvidence(
							{
								kind: "resolve",
								requester,
								subject: subject.value,
								anchor: id,
								chain: [...chain],
								configurations: configs,
								signer: validatedResolver.value,
								signerConfiguration: ecResult.value,
								signerChain,
								artifact: jwt,
								entityTypes: params.entityTypes,
							},
							settings,
							options,
						);
						return {
							trustAnchorId: ta,
							responsePayload: verifyResult.value,
							report,
							requestUrl,
						};
					}),
				);

				// Map settled results, preserving TA ordering
				const results: ResolvePerTaOutcome[] = outcomes.map((outcome, i) => {
					const ta = groups[i]?.join(", ") ?? "";
					if (outcome.status === "fulfilled") {
						return outcome.value;
					}
					return {
						trustAnchorId: ta,
						requestUrl: resolveEndpoint,
						error: outcome.reason instanceof Error ? outcome.reason.message : "Unknown error",
					} satisfies ResolvePerTaError;
				});

				if (controller.signal.aborted) return;
				setResult({ results, resolveEndpoint });
			}

			execute()
				.catch((err: unknown) => {
					if (controller.signal.aborted) return;
					setError(err instanceof Error ? err.message : "Unknown error");
				})
				.finally(() => {
					if (!controller.signal.aborted) setLoading(false);
				});
		},
		[settings, startLookup],
	);

	return { result, loading, error, query };
}
