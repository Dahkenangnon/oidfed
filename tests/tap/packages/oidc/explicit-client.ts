import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import {
	decodeEntityStatement,
	FederationErrorCode,
	type FederationOptions,
	type HttpClient,
	InternalErrorCode,
	isErr,
	isOk,
	MediaType,
	ok,
	signEntityStatement,
} from "../../../../packages/core/src/index.js";
import {
	OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE,
	OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE,
} from "../../../../packages/oidc/src/registration/constants.js";
import { explicitRegistration } from "../../../../packages/oidc/src/registration/explicit-client.js";
import { createExplicitRegistrationHandler } from "../../../../packages/oidc/src/registration/explicit-endpoint.js";
import { oidcRegistrationSchemas } from "../../../../packages/oidc/src/schemas/explicit-registration.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import {
	createDualAnchorRegistrationFixture,
	createFederationSigningKey,
	createMockDiscovery,
	createRpConfig,
	type RpConfig,
	validProviderMetadata,
} from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// registration/explicit
	// -------------------------------------------------------------------------
	module("oidc / explicitRegistration (RP-side)", () => {
		async function createMockOpWithRegistration(
			registrationEndpoint = `${OP_ID}/federation_registration`,
		) {
			const fed = await createMockFederation({
				opMetadata: {
					openid_provider: {
						...validProviderMetadata,
						federation_registration_endpoint: registrationEndpoint,
						client_registration_types_supported: ["automatic", "explicit"],
					},
				},
			});
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const now = Math.floor(Date.now() / 1000);
			const registrationResponsePayload = {
				iss: OP_ID,
				sub: LEAF_ID,
				aud: LEAF_ID,
				iat: now,
				exp: now + 3600,
				authority_hints: [TA_ID],
				trust_anchor: TA_ID,
				metadata: {
					openid_relying_party: {
						client_id: LEAF_ID,
						redirect_uris: ["https://rp.example.com/callback"],
						response_types: ["code"],
					},
				},
			};
			const originalHttpClient = fed.httpClient;
			const httpClient: HttpClient = async (input, init) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration") {
					const requestBody = input instanceof Request ? await input.clone().text() : "";
					const requestPayload = decodeEntityStatement(requestBody);
					const responsePayload = {
						...registrationResponsePayload,
						...(requestPayload.ok
							? { jwks: (requestPayload.value.payload as Record<string, unknown>).jwks }
							: {}),
					};
					const registrationResponseJwt = await signEntityStatement(
						responsePayload,
						new SigningEntryFixture(fed.opSigningKey),
						{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
					);
					return new Response(registrationResponseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				}
				return originalHttpClient(input, init);
			};
			return {
				...fed,
				config,
				discovery,
				httpClient,
				options: { engine: testEngine, httpClient } as FederationOptions,
				registrationResponsePayload,
			};
		}

		async function explicitRegistrationWithResponse(
			responsePayload: Record<string, unknown>,
			configOverrides?: Partial<RpConfig>,
			responseOptions?: {
				readonly status?: number;
				readonly contentType?: string | null;
			},
			validationOptions?: Pick<FederationOptions, "clock" | "clockSkewSeconds">,
		) {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
				...configOverrides,
			});
			const responseJwt = await signEntityStatement(
				responsePayload,
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
			);
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration") {
					const headers = new Headers();
					if (responseOptions?.contentType !== null) {
						headers.set(
							"Content-Type",
							responseOptions?.contentType ?? OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE,
						);
					}
					return new Response(responseJwt, {
						status: responseOptions?.status ?? 200,
						headers,
					});
				}
				return fed.httpClient(input);
			};
			return explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				...validationOptions,
				httpClient,
			});
		}

		function explicitRegistrationResponseBase(overrides?: Record<string, unknown>) {
			const now = Math.floor(Date.now() / 1000);
			return {
				iss: OP_ID,
				sub: LEAF_ID,
				aud: LEAF_ID,
				iat: now,
				exp: now + 3600,
				authority_hints: [TA_ID],
				trust_anchor: TA_ID,
				metadata: {
					openid_relying_party: {
						client_id: LEAF_ID,
						redirect_uris: ["https://rp.example.com/callback"],
					},
				},
				...overrides,
			};
		}

		test("read-only registration credentials round-trip through the OP and RP", async (t) => {
			const mock = await createMockOpWithRegistration();
			const access = {
				registration_access_token: "read-only-test-token",
				registration_client_uri: "https://op.example.com/registered/library",
			};
			const handler = createExplicitRegistrationHandler({
				opEntityId: OP_ID,
				crypto: new FixtureCrypto(createFederationSigningKey(mock.opSigningKey)),
				trustAnchors: mock.trustAnchors,
				options: { engine: testEngine, httpClient: mock.httpClient },
				registrationManagement: "read-only",
				registrationProtocolAdapter: {
					validateClientMetadata: () => ok(undefined),
					enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
						const metadata = responseMetadata[context.clientMetadataType] ?? {};
						return {
							...responseMetadata,
							[context.clientMetadataType]: {
								...metadata,
								...access,
								client_secret_expires_at: 0,
							},
						};
					},
				},
				generateClientSecret: async () => "test-client-secret",
			});
			let posts = 0;
			const httpClient: HttpClient = async (input, init) => {
				const request = createFederationRequest(input, init);
				if (new URL(request.url).pathname === "/federation_registration") {
					posts++;
					return handler(request);
				}
				return mock.httpClient(input, init);
			};
			const result = await explicitRegistration(mock.discovery, mock.config, mock.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(result.ok, result.ok ? "registered" : result.error.description);
			t.equal(posts, 1);
			if (!result.ok) return;
			t.equal(result.value.clientSecret, "test-client-secret");
			t.equal(result.value.registeredMetadata.client_secret_expires_at, 0);
			t.equal(
				result.value.registeredMetadata.registration_access_token,
				access.registration_access_token,
			);
			t.equal(
				result.value.registeredMetadata.registration_client_uri,
				access.registration_client_uri,
			);
		});

		test("POSTs EC JWT to correct endpoint", async (t) => {
			const mock = await createMockOpWithRegistration();
			let registrationRequest: Request | undefined;
			const trackingClient: HttpClient = async (input, init) => {
				if (input instanceof Request && input.method === "POST")
					registrationRequest = input.clone();
				return mock.httpClient(input, init);
			};
			const result = await explicitRegistration(mock.discovery, mock.config, mock.trustAnchors, {
				engine: testEngine,
				httpClient: trackingClient,
			});
			t.true(isOk(result), isErr(result) ? result.error.description : undefined);
			t.equal(registrationRequest?.url, `${OP_ID}/federation_registration`);
			t.equal(registrationRequest?.headers.get("Content-Type"), MediaType.EntityStatement);
			t.equal(
				registrationRequest?.headers.get("Accept"),
				OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE,
			);
			t.equal(registrationRequest?.redirect, "manual");
		});

		test("applies the host allowlist to the signed registration endpoint before sending the JWT", async (t) => {
			const mock = await createMockOpWithRegistration(
				"https://registration.example.com/federation_registration",
			);
			let posts = 0;
			const result = await explicitRegistration(mock.discovery, mock.config, mock.trustAnchors, {
				...mock.options,
				allowedHosts: [OP_ID, TA_ID, LEAF_ID].map((id) => new URL(id).hostname),
				httpClient: async (input, init) => {
					if (input instanceof Request && input.method === "POST") posts++;
					return mock.httpClient(input, init);
				},
			});
			t.equal(posts, 0);
			t.true(isErr(result));
			if (isErr(result))
				t.ok(/registration\.example\.com.*allowed hosts/.test(result.error.description));
		});

		test("rejects redirects and caps the registration response before JWT verification", async (t) => {
			const mock = await createMockOpWithRegistration();
			const maxResponseBytes = 32 * 1024;
			for (const scenario of ["redirect", "followed redirect", "declared size", "stream size"]) {
				let cancelled = false;
				const result = await explicitRegistration(mock.discovery, mock.config, mock.trustAnchors, {
					...mock.options,
					maxResponseBytes,
					httpClient: async (input, init) => {
						if (!(input instanceof Request) || input.method !== "POST")
							return mock.httpClient(input, init);
						const body = new ReadableStream<Uint8Array>(
							{
								pull(stream) {
									stream.enqueue(new Uint8Array(maxResponseBytes + 1));
								},
								cancel() {
									cancelled = true;
								},
							},
							{ highWaterMark: 0 },
						);
						const response = new Response(body, {
							status: scenario === "redirect" ? 307 : 200,
							headers: {
								"Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE,
								...(scenario === "redirect" ? { Location: "https://other.example.com" } : {}),
								...(scenario === "declared size"
									? { "Content-Length": String(maxResponseBytes + 1) }
									: {}),
							},
						});
						if (scenario === "followed redirect")
							Object.defineProperty(response, "redirected", { value: true });
						return response;
					},
				});
				t.true(isErr(result), scenario);
				if (isErr(result)) {
					const expected =
						scenario === "redirect"
							? /HTTP 307/
							: scenario === "followed redirect"
								? /must not redirect/
								: /Response too large/;
					t.ok(expected.test(result.error.description), result.error.description);
				}
				t.true(cancelled, scenario);
			}
		});

		test("cancellation and timeout stop the registration transport and response stream", async (t) => {
			const mock = await createMockOpWithRegistration();
			for (const phase of ["request", "response"]) {
				for (const stop of ["abort", "timeout"]) {
					const caller = new AbortController();
					let requestSignal: AbortSignal | undefined;
					let cancelled = false;
					const result = await explicitRegistration(
						mock.discovery,
						mock.config,
						mock.trustAnchors,
						{
							...mock.options,
							signal: caller.signal,
							httpTimeoutMs: stop === "timeout" ? 300 : 10_000,
							httpClient: async (input, init) => {
								if (!(input instanceof Request) || input.method !== "POST")
									return mock.httpClient(input, init);
								requestSignal = input.signal;
								if (phase === "request") {
									if (stop === "abort") caller.abort();
									// Simulate a custom client that ignores the signal.
									return new Promise<Response>(() => {});
								}
								return new Response(
									new ReadableStream<Uint8Array>(
										{
											pull() {
												if (stop === "abort") caller.abort();
												return new Promise<void>(() => {});
											},
											cancel() {
												cancelled = true;
											},
										},
										{ highWaterMark: 0 },
									),
									{
										headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
									},
								);
							},
						},
					);
					const scenario = `${stop} during ${phase}`;
					t.true(requestSignal?.aborted, scenario);
					t.true(isErr(result), scenario);
					if (isErr(result)) t.equal(result.error.code, InternalErrorCode.Timeout, scenario);
					if (phase === "response") t.true(cancelled, scenario);
				}
			}
		});

		test("RP EC includes all REQUIRED claims", async (t) => {
			const mock = await createMockOpWithRegistration();
			let capturedBody = "";
			const trackingClient: HttpClient = async (input, init) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration" && input instanceof Request) {
					capturedBody = await (input as Request).clone().text();
				}
				return mock.httpClient(input, init);
			};
			const result = await explicitRegistration(mock.discovery, mock.config, mock.trustAnchors, {
				engine: testEngine,
				httpClient: trackingClient,
			});
			t.true(isOk(result));
			const decoded = decodeEntityStatement(capturedBody);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.equal(p.iss, LEAF_ID);
			t.equal(p.sub, LEAF_ID);
			t.equal(typeof p.iat, "number");
			t.equal(typeof p.exp, "number");
			t.ok(p.jwks);
			t.equal(p.aud, OP_ID);
			t.ok(p.authority_hints);
			t.ok(p.metadata);
		});

		test("uses options.clock for the RP Entity Configuration", async (t) => {
			const mock = await createMockOpWithRegistration();
			const now = Math.floor(Date.now() / 1000) + 30;
			let capturedBody = "";
			const trackingClient: HttpClient = async (input, init) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration" && input instanceof Request) {
					capturedBody = await input.clone().text();
				}
				return mock.httpClient(input, init);
			};
			const result = await explicitRegistration(mock.discovery, mock.config, mock.trustAnchors, {
				engine: testEngine,
				clock: { now: () => now },
				httpClient: trackingClient,
			});
			t.true(isOk(result));
			const decoded = decodeEntityStatement(capturedBody);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iat, now);
			t.equal(decoded.value.payload.exp, now + 86400);
		});

		test("attaches peer_trust_chain when includePeerTrustChain is true", async (t) => {
			const mock = await createMockOpWithRegistration();
			let capturedBody = "";
			const trackingClient: HttpClient = async (input, init) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration" && input instanceof Request) {
					capturedBody = await (input as Request).clone().text();
				}
				return mock.httpClient(input, init);
			};
			const result = await explicitRegistration(
				mock.discovery,
				{ ...mock.config, includePeerTrustChain: true },
				mock.trustAnchors,
				{ engine: testEngine, httpClient: trackingClient },
			);
			t.true(isOk(result));
			const decoded = decodeEntityStatement(capturedBody);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const h = decoded.value.header as Record<string, unknown>;
			t.ok(Array.isArray(h.peer_trust_chain));
			const peerChain = h.peer_trust_chain as string[];
			t.ok(peerChain.length > 0);
			const peerFirst = decodeEntityStatement(peerChain[0] as string);
			t.true(peerFirst.ok);
			if (!peerFirst.ok) return;
			const peerFirstPayload = peerFirst.value.payload as Record<string, unknown>;
			t.equal(peerFirstPayload.iss, OP_ID);
			t.equal(peerFirstPayload.sub, OP_ID);
		});

		test("selects a trust_chain rooted in a Trust Anchor shared with the OP", async (t) => {
			const fx = await createDualAnchorRegistrationFixture();
			let capturedBody = "";
			const httpClient: HttpClient = async (input, init) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration" && input instanceof Request) {
					capturedBody = await input.clone().text();
					const responseJwt = await signEntityStatement(
						{
							iss: OP_ID,
							sub: LEAF_ID,
							aud: LEAF_ID,
							iat: fx.now,
							exp: fx.now + 3600,
							authority_hints: [fx.taB],
							trust_anchor: fx.taB,
							metadata: {
								openid_relying_party: {
									client_id: LEAF_ID,
									redirect_uris: ["https://rp.example.com/callback"],
								},
							},
						},
						new SigningEntryFixture(fx.opSigningKey),
						{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
					);
					return new Response(responseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				}
				return fx.httpClient(input, init);
			};
			const result = await explicitRegistration(fx.discovery, fx.rpConfig, fx.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isOk(result), isErr(result) ? result.error.description : undefined);
			if (!isOk(result)) return;
			t.equal(
				(result.value.registrationStatement.payload as Record<string, unknown>).trust_anchor,
				fx.taB,
			);
			const decoded = decodeEntityStatement(capturedBody);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const trustChain = (decoded.value.header as Record<string, unknown>).trust_chain;
			t.true(Array.isArray(trustChain));
			if (!Array.isArray(trustChain)) return;
			const root = decodeEntityStatement(trustChain[trustChain.length - 1] as string);
			t.true(root.ok);
			if (!root.ok) return;
			t.equal(root.value.payload.iss, fx.taB);
			t.equal(root.value.payload.sub, fx.taB);
		});

		test("returns correct clientId and registeredMetadata", async (t) => {
			const mock = await createMockOpWithRegistration();
			const result = await explicitRegistration(
				mock.discovery,
				mock.config,
				mock.trustAnchors,
				mock.options,
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(result.value.clientId, LEAF_ID);
				t.ok(result.value.registeredMetadata);
				t.ok(result.value.expiresAt > 0);
			}
		});

		test("returns clientId from response metadata instead of response sub", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({
					metadata: {
						openid_relying_party: {
							client_id: "op-issued-client-id",
							redirect_uris: ["https://rp.example.com/callback"],
						},
					},
				}),
			);
			t.true(isOk(result), isErr(result) ? result.error.description : undefined);
			if (isOk(result)) {
				t.equal(result.value.clientId, "op-issued-client-id");
				t.equal(result.value.registeredMetadata.client_id, "op-issued-client-id");
			}
		});

		test("fails if explicit registration response status is not exactly 200", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase(),
				undefined,
				{ status: 201 },
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/HTTP 201/.test(result.error.description), result.error.description);
			}
		});

		test("fails if explicit registration response Content-Type is missing", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase(),
				undefined,
				{ contentType: null },
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/Content-Type/.test(result.error.description), result.error.description);
			}
		});

		test("fails if explicit registration response Content-Type is wrong", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase(),
				undefined,
				{ contentType: "application/entity-statement+jwt" },
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/Content-Type/.test(result.error.description), result.error.description);
			}
		});

		test("accepts a UTF-8 charset on the signed registration response", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase(),
				undefined,
				{ contentType: `${OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE}; charset=utf-8` },
			);
			t.true(result.ok, isErr(result) ? result.error.description : undefined);
		});

		test("rejects supplied discovery metadata without a registration endpoint before posting", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { federation_registration_endpoint: _endpoint, ...metadata } =
				discovery.trustChain.resolvedMetadata.openid_provider!;
			const suppliedDiscovery = {
				...discovery,
				trustChain: {
					...discovery.trustChain,
					resolvedMetadata: { ...discovery.trustChain.resolvedMetadata, openid_provider: metadata },
				},
			};
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			let posts = 0;
			const httpClient: HttpClient = async (input, init) => {
				if (init?.method === "POST" || (input instanceof Request && input.method === "POST"))
					posts++;
				return fed.httpClient(input, init);
			};
			const result = await explicitRegistration(suppliedDiscovery, config, fed.trustAnchors, {
				...fed.options,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
			t.equal(posts, 0);
		});

		test("response has registrationStatement with correct typ", async (t) => {
			const mock = await createMockOpWithRegistration();
			const result = await explicitRegistration(
				mock.discovery,
				mock.config,
				mock.trustAnchors,
				mock.options,
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(
					result.value.registrationStatement.header.typ,
					OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE,
				);
			}
		});

		test("fails if OP does not advertise explicit registration", async (t) => {
			const fed = await createMockFederation({
				opMetadata: {
					openid_provider: {
						...validProviderMetadata,
						issuer: OP_ID,
						authorization_endpoint: `${OP_ID}/authorize`,
						token_endpoint: `${OP_ID}/token`,
						federation_registration_endpoint: `${OP_ID}/federation_registration`,
						response_types_supported: ["code"],
						subject_types_supported: ["public"],
						id_token_signing_alg_values_supported: ["RS256", "ES256"],
						client_registration_types_supported: ["automatic"],
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, fed.options);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(result.error.description.includes("explicit"), result.error.description);
			}
		});

		test("CRIT-1: fails if JWKS is missing (cannot verify response)", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { privateKey: unknownKey } = await generateSigningKey("ES256");
			const now = Math.floor(Date.now() / 1000);
			const badResponseJwt = await signEntityStatement(
				{ iss: OP_ID, sub: LEAF_ID, aud: LEAF_ID, iat: now, exp: now + 86400, trust_anchor: TA_ID },
				new SigningEntryFixture(unknownKey),
				{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
			);
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response(badResponseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				return fed.httpClient(input);
			};
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/signature|verification/i.test(result.error.description), result.error.description);
			}
		});

		test("returns trustChainExpiresAt", async (t) => {
			const mock = await createMockOpWithRegistration();
			const result = await explicitRegistration(
				mock.discovery,
				mock.config,
				mock.trustAnchors,
				mock.options,
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.ok(result.value.trustChainExpiresAt > 0);
				t.equal(result.value.trustChainExpiresAt, mock.discovery.trustChain.expiresAt);
			}
		});

		test("fails if response trust_anchor doesn't match OP chain root", async (t) => {
			const fed = await createMockFederation();
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const now = Math.floor(Date.now() / 1000);
			const badResponseJwt = await signEntityStatement(
				{
					iss: OP_ID,
					sub: LEAF_ID,
					aud: LEAF_ID,
					iat: now,
					exp: now + 86400,
					authority_hints: [TA_ID],
					trust_anchor: "https://wrong-ta.example.com",
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							redirect_uris: ["https://rp.example.com/callback"],
						},
					},
				},
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
			);
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response(badResponseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/trust_anchor/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response metadata is missing a requested entity type", async (t) => {
			const fed = await createMockFederation();
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const now = Math.floor(Date.now() / 1000);
			// The RP requested openid_relying_party metadata, while the OP responds
			// with a different entity type. This must hit the missing-entity-type guard.
			const badEntityTypeJwt = await signEntityStatement(
				{
					iss: OP_ID,
					sub: LEAF_ID,
					aud: LEAF_ID,
					iat: now,
					exp: now + 3600,
					authority_hints: [TA_ID],
					trust_anchor: TA_ID,
					metadata: { openid_provider: { issuer: OP_ID } },
				},
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
			);
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response(badEntityTypeJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(
					/missing requested entity type/i.test(result.error.description),
					result.error.description,
				);
			}
		});

		test("fails if response metadata is missing", async (t) => {
			const { metadata: _, ...payload } = explicitRegistrationResponseBase();
			const result = await explicitRegistrationWithResponse(payload);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/metadata/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response metadata.openid_relying_party.client_id is missing", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({
					metadata: { openid_relying_party: { response_types: ["code"] } },
				}),
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/client_id/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response authority_hints is missing", async (t) => {
			const { authority_hints: _, ...payload } = explicitRegistrationResponseBase();
			const result = await explicitRegistrationWithResponse(payload);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/authority_hints/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response authority_hints has multiple elements", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({
					authority_hints: [TA_ID, "https://other.example.com"],
				}),
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/single-element/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response authority_hints does not match selected RP trust chain", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({
					authority_hints: ["https://unrelated.example.com"],
				}),
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/authority_hints/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response expires after selected RP trust chain", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const now = Math.floor(Date.now() / 1000);
			const responseJwt = await signEntityStatement(
				{
					iss: OP_ID,
					sub: LEAF_ID,
					aud: LEAF_ID,
					iat: now,
					exp: discovery.trustChain.expiresAt + 1,
					authority_hints: [TA_ID],
					trust_anchor: TA_ID,
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							redirect_uris: ["https://rp.example.com/callback"],
						},
					},
				},
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
			);
			const httpClient: HttpClient = async (input) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration") {
					return new Response(responseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				}
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/trust chain expiry/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response metadata contains an unrequested entity type", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({
					metadata: {
						openid_relying_party: { client_id: LEAF_ID },
						oauth_client: { client_id: LEAF_ID },
					},
				}),
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/unrequested entity type/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response jwks is not a verbatim copy of request EC jwks", async (t) => {
			const otherKey = await generateSigningKey("ES256");
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({ jwks: { keys: [otherKey.publicKey] } }),
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/jwks/i.test(result.error.description), result.error.description);
			}
		});

		test("does not leak raw OP response body in errors", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response("SECRET_INTERNAL_ERROR_DETAILS", { status: 500 });
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				const msg = result.error.description;
				t.notOk(msg.includes("SECRET_INTERNAL_ERROR_DETAILS"), "no secret in message");
				t.ok(msg.includes("500"), "includes status code");
			}
		});

		test("fails if OP response is already expired", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const past = Math.floor(Date.now() / 1000) - 7200;
			const expiredResponseJwt = await signEntityStatement(
				{
					iss: OP_ID,
					sub: LEAF_ID,
					aud: LEAF_ID,
					iat: past - 86400,
					exp: past,
					trust_anchor: TA_ID,
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							redirect_uris: ["https://rp.example.com/callback"],
						},
					},
				},
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
			);
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response(expiredResponseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(
					/expired|signature|verification/i.test(result.error.description),
					result.error.description,
				);
			}
		});

		test("fails if OP response is missing exp", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const now = Math.floor(Date.now() / 1000);
			const noExpResponseJwt = await signEntityStatement(
				{
					iss: OP_ID,
					sub: LEAF_ID,
					aud: LEAF_ID,
					iat: now,
					trust_anchor: TA_ID,
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							redirect_uris: ["https://rp.example.com/callback"],
						},
					},
				},
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
			);
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response(noExpResponseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/exp/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response cannot be decoded", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response("not-a-jwt", {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(
					/signature verification failed/i.test(result.error.description),
					result.error.description,
				);
			}
		});

		test("fails if response has wrong typ header", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const now = Math.floor(Date.now() / 1000);
			const wrongTypResponseJwt = await signEntityStatement(
				{
					iss: OP_ID,
					sub: LEAF_ID,
					aud: LEAF_ID,
					iat: now,
					exp: now + 86400,
					trust_anchor: TA_ID,
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							redirect_uris: ["https://rp.example.com/callback"],
						},
					},
				},
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: "invalid-typ" },
			);
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response(wrongTypResponseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(
					/signature verification failed/i.test(result.error.description),
					result.error.description,
				);
			}
		});

		test("fails if response iss does not match OP", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const now = Math.floor(Date.now() / 1000);
			const wrongIssResponseJwt = await signEntityStatement(
				{
					iss: "https://wrong-op.example.com",
					sub: LEAF_ID,
					aud: LEAF_ID,
					iat: now,
					exp: now + 86400,
					trust_anchor: TA_ID,
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							redirect_uris: ["https://rp.example.com/callback"],
						},
					},
				},
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
			);
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response(wrongIssResponseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/iss/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response sub is missing", async (t) => {
			const { sub: _, ...payload } = explicitRegistrationResponseBase();
			const result = await explicitRegistrationWithResponse(payload);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/sub/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response sub does not match RP", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({ sub: "https://other-rp.example.com" }),
				undefined,
				{ contentType: `${OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE};charset=UTF-8` },
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/sub/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response aud does not match RP", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const now = Math.floor(Date.now() / 1000);
			const wrongAudResponseJwt = await signEntityStatement(
				{
					iss: OP_ID,
					sub: LEAF_ID,
					aud: "https://wrong-rp.example.com",
					iat: now,
					exp: now + 86400,
					trust_anchor: TA_ID,
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							redirect_uris: ["https://rp.example.com/callback"],
						},
					},
				},
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
			);
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response(wrongAudResponseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/aud/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response aud has multiple values", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({
					aud: [LEAF_ID, "https://other-rp.example.com"],
				}),
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/aud/i.test(result.error.description), result.error.description);
			}
		});

		for (const { name, offset, skew, accepted } of [
			{ name: "past iat", offset: -1, skew: 0, accepted: true },
			{ name: "current iat with zero skew", offset: 0, skew: 0, accepted: true },
			{ name: "future iat with zero skew", offset: 1, skew: 0, accepted: false },
			{ name: "iat at default skew boundary", offset: 60, skew: undefined, accepted: true },
			{ name: "iat beyond default skew", offset: 61, skew: undefined, accepted: false },
			{ name: "iat at custom skew boundary", offset: 120, skew: 120, accepted: true },
			{ name: "iat beyond custom skew", offset: 121, skew: 120, accepted: false },
		]) {
			test(`registration response time validation: ${name}`, async (t) => {
				// Keep fixture chains valid and distinguish the injected clock from wall time.
				const now = Math.floor(Date.now() / 1000) + 300;
				const result = await explicitRegistrationWithResponse(
					explicitRegistrationResponseBase({ iat: now + offset, exp: now + 1800 }),
					undefined,
					undefined,
					{
						clock: { now: () => now },
						...(skew !== undefined ? { clockSkewSeconds: skew } : {}),
					},
				);
				t.strictEqual(result.ok, accepted);
				if (!accepted && isErr(result)) {
					t.strictEqual(result.error.code, FederationErrorCode.InvalidRequest);
					t.strictEqual(result.error.description, "Registration response 'iat' is in the future");
				}
			});
		}

		test("fails if response is missing iat", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const now = Math.floor(Date.now() / 1000);
			const noIatResponseJwt = await signEntityStatement(
				{
					iss: OP_ID,
					sub: LEAF_ID,
					aud: LEAF_ID,
					exp: now + 86400,
					trust_anchor: TA_ID,
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							redirect_uris: ["https://rp.example.com/callback"],
						},
					},
				},
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
			);
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response(noIatResponseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/iat/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response trust_anchor is unknown", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const now = Math.floor(Date.now() / 1000);
			const unknownTaResponseJwt = await signEntityStatement(
				{
					iss: OP_ID,
					sub: LEAF_ID,
					aud: LEAF_ID,
					iat: now,
					exp: now + 86400,
					trust_anchor: "https://unknown-ta.example.com",
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							redirect_uris: ["https://rp.example.com/callback"],
						},
					},
				},
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
			);
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response(unknownTaResponseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/trust_anchor.*configured/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response authority_hints is invalid", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
			});
			const now = Math.floor(Date.now() / 1000);
			const invalidHintsResponseJwt = await signEntityStatement(
				{
					iss: OP_ID,
					sub: LEAF_ID,
					aud: LEAF_ID,
					iat: now,
					exp: now + 86400,
					trust_anchor: TA_ID,
					authority_hints: ["not-a-string-hint", 123],
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							redirect_uris: ["https://rp.example.com/callback"],
						},
					},
				},
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
			);
			const httpClient = async (input: string | URL | Request) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (new URL(url).pathname === "/federation_registration")
					return new Response(invalidHintsResponseJwt, {
						status: 200,
						headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
					});
				return fed.httpClient(input);
			};
			const result = await explicitRegistration(discovery, config, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/authority_hints/i.test(result.error.description), result.error.description);
			}
		});

		test("returns clientSecret from nested response metadata", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							client_secret: "super-secret-123",
							redirect_uris: ["https://rp.example.com/callback"],
						},
					},
				}),
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(result.value.clientSecret, "super-secret-123");
			}
		});

		test("RP accepts non-expiring secrets and validates supplied registration-access pairs", async (t) => {
			const exp = Math.floor(Date.now() / 1000) + 3600;
			for (const expiry of [undefined, 0, exp - 1, exp, exp + 1, -1, "0", Infinity]) {
				const payload = explicitRegistrationResponseBase({
					exp,
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							redirect_uris: ["https://rp.example.com/callback"],
							client_secret: "secret",
							...(expiry !== undefined ? { client_secret_expires_at: expiry } : {}),
						},
					},
				});
				const expected =
					expiry === undefined || expiry === 0 || expiry === exp || expiry === exp + 1;
				t.equal(
					oidcRegistrationSchemas.response.safeParse(payload).success,
					expected,
					`schema: ${expiry}`,
				);
				const response = await explicitRegistrationWithResponse(payload);
				t.equal(response.ok, expected, `RP: ${expiry}: ${JSON.stringify(response)}`);
			}
			const pair = {
				registration_access_token: "read-token",
				registration_client_uri: `${OP_ID}/client`,
			};
			for (const fields of [
				{},
				pair,
				{ registration_access_token: pair.registration_access_token },
				{ registration_client_uri: pair.registration_client_uri },
				{ ...pair, registration_access_token: "" },
			]) {
				const result = await explicitRegistrationWithResponse(
					explicitRegistrationResponseBase({
						metadata: {
							openid_relying_party: {
								client_id: LEAF_ID,
								redirect_uris: ["https://rp.example.com/callback"],
								...fields,
							},
						},
					}),
				);
				const expected = !Object.keys(fields).length || fields === pair;
				t.equal(result.ok, expected, JSON.stringify(result));
				if (result.ok && fields === pair)
					t.equal(
						result.value.registeredMetadata.registration_access_token,
						pair.registration_access_token,
					);
			}
		});

		test("fails if nested client_secret expires before the response", async (t) => {
			const now = Math.floor(Date.now() / 1000);
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({
					iat: now,
					exp: now + 3600,
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							client_secret: "super-secret-123",
							redirect_uris: ["https://rp.example.com/callback"],
							client_secret_expires_at: now + 3599,
						},
					},
				}),
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/client_secret_expires_at/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if nested response client_secret is not a string", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							client_secret: 123,
						},
					},
				}),
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/client_secret/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response credential timestamps are invalid", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({
					metadata: {
						openid_relying_party: {
							client_id: LEAF_ID,
							client_id_issued_at: -1,
						},
					},
				}),
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/invalid/i.test(result.error.description), result.error.description);
			}
		});

		test("fails if response uses top-level client_secret", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase({ client_secret: "super-secret-123" }),
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/client_secret/i.test(result.error.description), result.error.description);
			}
		});
	});
};
