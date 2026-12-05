import type { SubordinateStore } from "@oidfed/core";
import { authenticatedEndpointCaller, createFederationRequest, jsonResponse } from "@oidfed/core";
import type QUnit from "qunit";
import { createAuthenticatedHandler } from "../../../../packages/authority/src/endpoints/client-auth.js";
import type { HandlerContext } from "../../../../packages/authority/src/endpoints/context.js";
import {
	type AuthorityConfig,
	Intermediate,
	type IntermediateConfig,
	TrustAnchor,
} from "../../../../packages/authority/src/index.js";
import {
	DEFAULT_MAX_REQUEST_BODY_BYTES,
	type EntityId,
	entityId,
	FederationEndpoint,
	FederationErrorCode,
	type FederationStorage,
	JwtTyp,
	signEntityStatement,
	verifyEntityStatement,
} from "../../../../packages/core/src/index.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import { TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { createFederationSigningKey } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// endpoints/client-auth
	// -------------------------------------------------------------------------
	{
		const CA_AUTHORITY_ID = entityId("https://authority.example.com");
		const CA_CLIENT_ID = entityId("https://client.example.com");
		const JWT_BEARER_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

		async function echoHandler(request: Request): Promise<Response> {
			const url = new URL(request.url);
			const sub = url.searchParams.get("sub");
			return jsonResponse({ sub, method: request.method });
		}

		async function postEchoHandler(request: Request): Promise<Response> {
			const text = await request.text();
			const params = new URLSearchParams(text);
			return jsonResponse({ trust_mark: params.get("trust_mark"), method: request.method });
		}

		async function setupClientAuthContext(overrides?: Partial<HandlerContext>) {
			const { privateKey: taPrivateKey } = await generateSigningKey("ES256");
			const taSigningKey = { ...taPrivateKey, kid: "ta-key-1" };
			const clientKeys = await generateSigningKey("ES256");
			const clientSigningKey = { ...clientKeys.privateKey, kid: "client-key-1" };
			const clientPublicKey = { ...clientKeys.publicKey, kid: "client-key-1" };
			const crypto = new FixtureCrypto(createFederationSigningKey(taSigningKey));
			const storage = memoryStorage({ engine: testEngine, trustMarks: true });
			const clientKeyProvider = {
				async getClientFederationJwks(clientEntityId: EntityId) {
					return clientEntityId === CA_CLIENT_ID ? { keys: [clientPublicKey] } : undefined;
				},
			};
			const ctx: HandlerContext = {
				entityId: CA_AUTHORITY_ID,
				crypto,
				storage,
				clientKeyProvider,
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${CA_AUTHORITY_ID}${FederationEndpoint.Fetch}`,
					},
				},
				...overrides,
				options: { engine: testEngine },
			};

			const createClientAssertionJwt = async (assertionOverrides?: {
				iss?: string;
				sub?: string;
				aud?: string | string[];
				exp?: number;
			}): Promise<string> => {
				const now = Math.floor(Date.now() / 1000);
				return signEntityStatement(
					{
						iss: assertionOverrides?.iss ?? CA_CLIENT_ID,
						sub: assertionOverrides?.sub ?? CA_CLIENT_ID,
						aud: assertionOverrides?.aud ?? CA_AUTHORITY_ID,
						jti: globalThis.crypto.randomUUID(),
						iat: now,
						exp: assertionOverrides?.exp ?? now + 60,
					},
					new SigningEntryFixture(clientSigningKey),
					{ typ: "JWT" },
				);
			};

			return {
				ctx,
				clientPublicKey,
				createClientAssertionJwt,
			};
		}

		module("authority / createAuthenticatedHandler", () => {
			test("authenticated forwarding keeps form selectors and strips routing and credentials", async (t) => {
				const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
				let forwarded: URL | undefined;
				const handler = createAuthenticatedHandler(
					ctx,
					async (request) => {
						forwarded = new URL(request.url);
						t.strictEqual(authenticatedEndpointCaller(request), CA_CLIENT_ID);
						t.strictEqual(request.headers.get("X-Authenticated-Entity"), null);
						return new Response("ok");
					},
					["private_key_jwt"],
					{
						fixedQuery: new URLSearchParams({ tenant: "alpha" }),
						operationParameterNames: ["entity_type"],
					},
				);
				const request = async (extra: string) =>
					createFederationRequest(
						`${CA_AUTHORITY_ID}/api?tenant=alpha&entity_type=one&entity_type=two`,
						{
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `client_assertion=${encodeURIComponent(await createClientAssertionJwt())}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}&client_id=${encodeURIComponent(CA_CLIENT_ID)}&entity_type=one&entity_type=two${extra}`,
						},
					);
				const response = await handler(await request(""));
				t.equal(response.status, 200);
				await response.body?.cancel();
				t.false(forwarded?.searchParams.has("tenant"));
				t.deepEqual(forwarded?.searchParams.getAll("entity_type"), ["one", "two"]);
				t.false(forwarded?.searchParams.has("client_assertion"));
				t.false(forwarded?.searchParams.has("client_id"));
				const conflict = await handler(await request("&tenant=beta"));
				t.equal(conflict.status, 400);
				await conflict.body?.cancel();
				const echoedRoute = await handler(await request("&tenant=alpha"));
				t.equal(echoedRoute.status, 200);
				t.false(forwarded?.searchParams.has("tenant"));
				await echoedRoute.body?.cancel();
				for (const name of ["client_id", "client_secret", "client_assertion"]) {
					const input = await request("");
					const url = new URL(input.url);
					url.searchParams.set(name, "misplaced");
					const response = await handler(
						createFederationRequest(url, {
							method: "POST",
							body: new URLSearchParams(await input.text()),
						}),
					);
					t.equal(response.status, 401);
					t.equal(((await response.json()) as { error: string }).error, "invalid_client");
				}
			});

			test("optional Trust Mark Status and required fetch leave discovery public", async (t) => {
				const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
				const config: AuthorityConfig = {
					entityId: ctx.entityId,
					crypto: ctx.crypto,
					storage: ctx.storage,
					clientKeyProvider: ctx.clientKeyProvider,
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${CA_AUTHORITY_ID}/fetch`,
							federation_list_endpoint: `${CA_AUTHORITY_ID}/list`,
							federation_fetch_endpoint_auth_methods: ["private_key_jwt"],
							federation_trust_mark_status_endpoint: `${CA_AUTHORITY_ID}/status`,
							federation_trust_mark_status_endpoint_auth_methods: ["none", "private_key_jwt"],
						},
					},
				};
				for (const authority of [
					await TrustAnchor.create(fixtureHostConfig(configForHost())),
					await Intermediate.create(
						fixtureHostConfig({
							...configForHost(),
							authorityHints: [TA_ID],
						}) as IntermediateConfig,
					),
				]) {
					const statusJwt = await authority.issueTrustMark(CA_CLIENT_ID, "auth-test");
					const discovery = await authority.handleRequest(
						new Request(`${CA_AUTHORITY_ID}/.well-known/openid-federation`),
					);
					t.equal(discovery.status, 200);
					t.true(
						(
							await verifyEntityStatement(
								await discovery.text(),
								(
									await ctx.crypto.keyring.entry("federation")
								).publishedJwks,
								{ engine: testEngine },
							)
						).ok,
					);
					t.equal(
						(
							await authority.handleRequest(
								new Request(`${CA_AUTHORITY_ID}/fetch?sub=${CA_CLIENT_ID}`),
							)
						).status,
						405,
					);
					const anonymous = await authority.handleRequest(
						createFederationRequest(`${CA_AUTHORITY_ID}/status`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: new URLSearchParams({ trust_mark: statusJwt }),
						}),
					);
					t.equal(anonymous.status, 200);
					const queryOnly = await authority.handleRequest(
						createFederationRequest(
							`${CA_AUTHORITY_ID}/status?trust_mark=${encodeURIComponent(statusJwt)}`,
							{
								method: "POST",
								body: new URLSearchParams(),
							},
						),
					);
					t.equal(queryOnly.status, 400);
					t.equal(((await queryOnly.json()) as { error: string }).error, "invalid_request");
					const checked = await verifyEntityStatement(
						await anonymous.text(),
						(await ctx.crypto.keyring.entry("federation")).publishedJwks,
						{ engine: testEngine, expectedTyp: JwtTyp.TrustMarkStatusResponse },
					);
					t.true(checked.ok);
					if (checked.ok) t.equal(checked.value.payload.status, "active");
					const authenticated = await authority.handleRequest(
						createFederationRequest(`${CA_AUTHORITY_ID}/status`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: new URLSearchParams({
								trust_mark: statusJwt,
								client_assertion: await createClientAssertionJwt(),
								client_assertion_type: JWT_BEARER_TYPE,
							}),
						}),
					);
					t.equal(authenticated.status, 200);
				}
				function configForHost(): AuthorityConfig {
					return { ...config, metadata: structuredClone(config.metadata) };
				}
			});

			test("unsupported authentication cannot leave an advertised endpoint open", async (t) => {
				const { ctx } = await setupClientAuthContext();
				for (const suffix of [
					"fetch",
					"list",
					"extended_list",
					"resolve",
					"historical_keys",
					"trust_mark",
					"trust_mark_status",
					"trust_mark_list",
					"subordinate_events",
					"collection",
				]) {
					for (const methods of [
						[],
						["private_key_jwt_typo"],
						["none", "private_key_jwt_typo"],
						["private_key_jwt", "private_key_jwt_typo"],
					]) {
						const endpoint = `federation_${suffix}_endpoint`;
						await t.rejects(
							(async () =>
								await TrustAnchor.create(
									fixtureHostConfig({
										entityId: ctx.entityId,
										crypto: ctx.crypto,
										storage: memoryStorage({
											collections: true,
											engine: testEngine,
											trustMarks: true,
											subordinateEvents: true,
										}),
										...(suffix === "collection" ? { collection: { trustAnchors: new Map() } } : {}),
										metadata: {
											federation_entity: {
												federation_fetch_endpoint: `${ctx.entityId}/fetch`,
												federation_list_endpoint: `${ctx.entityId}/list`,
												[endpoint]: `${ctx.entityId}/${suffix}`,
												[`${endpoint}_auth_methods`]: methods,
											},
										},
									}),
								))(),
							/auth.*method/i,
							`${endpoint}: ${JSON.stringify(methods)}`,
						);
					}
				}
			});
			test("optional POST preserves anonymous parameters and authenticates supplied assertions", async (t) => {
				const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
				let forwardedSignal: AbortSignal | undefined;
				const inner = async (request: Request) => {
					forwardedSignal = request.signal;
					const form = new URLSearchParams(await request.text());
					return jsonResponse({
						method: request.method,
						marks: form.getAll("trust_mark"),
						authenticated: authenticatedEndpointCaller(request) ?? null,
						contentLength: request.headers.get("Content-Length"),
						hasCredentials: form.has("client_assertion") || form.has("client_assertion_type"),
					});
				};
				const handler = createAuthenticatedHandler(ctx, inner, ["none", "private_key_jwt"], {
					nativeMethod: "POST",
				});
				const controller = new AbortController();
				const response = await handler(
					createFederationRequest(`${CA_AUTHORITY_ID}/status`, {
						method: "POST",
						signal: controller.signal,
						headers: {
							"Content-Type": "application/x-www-form-urlencoded",
							"Content-Length": "20",
							"X-Authenticated-Entity": "https://spoof.example",
						},
						body: "trust_mark=a&trust_mark=b",
					}),
				);
				t.equal(response.status, 200);
				t.deepEqual(await response.json(), {
					method: "POST",
					marks: ["a", "b"],
					authenticated: null,
					contentLength: null,
					hasCredentials: false,
				});
				controller.abort();
				t.true(forwardedSignal?.aborted);
				const assertion = await createClientAssertionJwt();
				const authenticated = await handler(
					createFederationRequest(`${CA_AUTHORITY_ID}/status`, {
						method: "POST",
						headers: { "Content-Type": "application/x-www-form-urlencoded" },
						body: new URLSearchParams({
							trust_mark: "mark",
							client_assertion: assertion,
							client_assertion_type: JWT_BEARER_TYPE,
						}),
					}),
				);
				t.equal(authenticated.status, 200);
				t.deepEqual(await authenticated.json(), {
					method: "POST",
					marks: ["mark"],
					authenticated: CA_CLIENT_ID,
					contentLength: null,
					hasCredentials: false,
				});
				t.equal(
					(await handler(new Request(`${CA_AUTHORITY_ID}/status`))).status,
					405,
					"anonymous Trust Mark Status still requires POST",
				);
			});
			test("optional authentication never downgrades supplied invalid credentials", async (t) => {
				const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
				for (const nativeMethod of ["GET", "POST"] as const) {
					let calls = 0;
					const handler = createAuthenticatedHandler(
						ctx,
						async () => {
							calls++;
							return jsonResponse({});
						},
						["none", "private_key_jwt"],
						{ nativeMethod },
					);
					const valid = await createClientAssertionJwt();
					const expired = await createClientAssertionJwt({
						exp: Math.floor(Date.now() / 1000) - 120,
					});
					for (const credentials of [
						"client_assertion=",
						"client_assertion_type=",
						`client_assertion=${valid}`,
						`client_assertion_type=${JWT_BEARER_TYPE}`,
						`client_assertion=invalid&client_assertion_type=${JWT_BEARER_TYPE}`,
						`client_assertion=${expired}&client_assertion_type=${JWT_BEARER_TYPE}`,
						`client_assertion=${valid}&client_assertion=${valid}&client_assertion_type=${JWT_BEARER_TYPE}`,
					]) {
						t.equal(
							(
								await handler(
									createFederationRequest(`${CA_AUTHORITY_ID}/endpoint`, {
										method: "POST",
										headers: { "Content-Type": "application/x-www-form-urlencoded" },
										body: `trust_mark=mark&${credentials}`,
									}),
								)
							).status,
							401,
							credentials.slice(0, 40),
						);
					}
					t.equal(calls, 0);
					const replay = () =>
						handler(
							createFederationRequest(`${CA_AUTHORITY_ID}/endpoint`, {
								method: "POST",
								headers: { "Content-Type": "application/x-www-form-urlencoded" },
								body: new URLSearchParams({
									trust_mark: "mark",
									client_assertion: valid,
									client_assertion_type: JWT_BEARER_TYPE,
								}),
							}),
						);
					t.equal((await replay()).status, 200);
					t.equal((await replay()).status, 401);
					t.equal(calls, 1);
				}
			});
			test("optional authentication bounds forms before dispatch and rejects credential-bearing GET", async (t) => {
				const { ctx } = await setupClientAuthContext();
				for (const nativeMethod of ["GET", "POST"] as const) {
					let calls = 0;
					const handler = createAuthenticatedHandler(
						ctx,
						async () => {
							calls++;
							return jsonResponse({});
						},
						["none", "private_key_jwt"],
						{ nativeMethod },
					);
					t.equal(
						(
							await handler(
								createFederationRequest(`${CA_AUTHORITY_ID}/endpoint`, {
									method: "POST",
									headers: { "Content-Type": "application/x-www-form-urlencoded" },
									body: `trust_mark=${"a".repeat(DEFAULT_MAX_REQUEST_BODY_BYTES + 1)}`,
								}),
							)
						).status,
						413,
					);
					t.equal(
						(await handler(new Request(`${CA_AUTHORITY_ID}/endpoint?client_assertion=`))).status,
						nativeMethod === "GET" ? 401 : 405,
					);
					t.equal(calls, 0);
				}
			});

			test("requires replay storage only for authenticated endpoints", async (t) => {
				const { ctx } = await setupClientAuthContext();
				const storage: FederationStorage & { subordinate: SubordinateStore } = {
					...ctx.storage,
					capabilities: ctx.storage.capabilities.filter((cap) => cap !== "replay"),
					subordinate: ctx.storage.subordinate as SubordinateStore,
					transaction: (operation) => ctx.storage.transaction!(operation),
				};
				t.equal(
					typeof createAuthenticatedHandler({ ...ctx, storage }, echoHandler, ["none"]),
					"function",
				);
				t.throws(
					() => createAuthenticatedHandler({ ...ctx, storage }, echoHandler, ["private_key_jwt"]),
					/storage capability replay/,
				);
			});
			test("rejects concurrent reuse across endpoint handlers and fails closed on store errors", async (t) => {
				const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
				const assertion = await createClientAssertionJwt();
				const request = () =>
					createFederationRequest(`${CA_AUTHORITY_ID}/fetch`, {
						method: "POST",
						headers: { "Content-Type": "application/x-www-form-urlencoded" },
						body: new URLSearchParams({
							sub: "test",
							client_assertion: assertion,
							client_assertion_type: JWT_BEARER_TYPE,
						}),
					});
				const handlers = [
					createAuthenticatedHandler(ctx, echoHandler, ["private_key_jwt"]),
					createAuthenticatedHandler(ctx, echoHandler, ["private_key_jwt"]),
				];
				const responses = await Promise.all(handlers.map((handler) => handler(request())));
				t.deepEqual(responses.map((r) => r.status).sort(), [200, 401]);
				const storage: FederationStorage & { subordinate: SubordinateStore } = {
					...ctx.storage,
					subordinate: ctx.storage.subordinate as SubordinateStore,
					transaction: (operation) => ctx.storage.transaction!(operation),
					replay: {
						useJti: async () => {
							throw new Error("unavailable");
						},
					},
				};
				const handler = createAuthenticatedHandler({ ...ctx, storage }, echoHandler, [
					"private_key_jwt",
				]);
				t.equal((await handler(request())).status, 500);
			});

			module("no auth required (passthrough)", () => {
				test("omitted endpoint auth metadata defaults to ['none']", async (t) => {
					const { ctx } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, undefined);
					t.equal(typeof handler, "function");
				});

				test("returns inner handler unchanged when authMethods is ['none']", async (t) => {
					const { ctx } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, ["none"]);
					t.equal(typeof handler, "function");
				});

				test("rejects explicit empty auth methods", async (t) => {
					const { ctx } = await setupClientAuthContext();
					t.throws(
						() => createAuthenticatedHandler(ctx, echoHandler, []),
						/auth methods must not be empty/,
					);
				});
			});

			module("private_key_jwt enforcement", () => {
				test("rejects GET when only 'private_key_jwt' configured", async (t) => {
					const { ctx } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, ["private_key_jwt"]);
					const res = await handler(new Request(`${CA_AUTHORITY_ID}/test?sub=test`));
					t.equal(res.status, 405);
				});

				test("accepts GET when both 'none' and 'private_key_jwt' configured", async (t) => {
					const { ctx } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, ["none", "private_key_jwt"]);
					const res = await handler(new Request(`${CA_AUTHORITY_ID}/test?sub=test`));
					t.equal(res.status, 200);
					t.equal(((await res.json()) as Record<string, unknown>).sub, "test");
				});

				test("rejects POST without client_assertion", async (t) => {
					const { ctx } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, ["private_key_jwt"]);
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: "sub=https%3A%2F%2Ffoo.com",
						}),
					);
					t.equal(res.status, 401);
					t.equal(
						((await res.json()) as Record<string, unknown>).error,
						FederationErrorCode.InvalidClient,
					);
				});

				test("rejects POST with wrong client_assertion_type", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, ["private_key_jwt"]);
					const assertion = await createClientAssertionJwt();
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=wrong`,
						}),
					);
					t.equal(res.status, 401);
					const body = (await res.json()) as Record<string, string>;
					t.equal(body.error, FederationErrorCode.InvalidClient);
					t.true(body.error_description!.includes("client_assertion_type"));
				});

				test("accepts valid POST with correct client_assertion", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const ctxWithoutDiscovery: HandlerContext = {
						...ctx,
						options: {
							engine: testEngine,
							httpClient: async () => {
								throw new Error("discovery should not run for endpoint authentication");
							},
						},
					};
					const handler = createAuthenticatedHandler(ctxWithoutDiscovery, echoHandler, [
						"private_key_jwt",
					]);
					const assertion = await createClientAssertionJwt();
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test_value&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 200);
					const body = (await res.json()) as Record<string, unknown>;
					t.equal(body.sub, "test_value");
					t.equal(body.method, "GET");
				});

				test("forwards endpoint params correctly from POST body", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, ["private_key_jwt"]);
					const subValue = "https://sub.example.com";
					const assertion = await createClientAssertionJwt();
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=${encodeURIComponent(subValue)}&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 200);
					t.equal(((await res.json()) as Record<string, unknown>).sub, subValue);
				});

				test("rejects POST with expired client_assertion", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const ctxWithClock: HandlerContext = {
						...ctx,
						options: { engine: testEngine, clockSkewSeconds: 0 },
					};
					const handler = createAuthenticatedHandler(ctxWithClock, echoHandler, [
						"private_key_jwt",
					]);
					const now = Math.floor(Date.now() / 1000);
					const assertion = await createClientAssertionJwt({ exp: now - 120 });
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 401);
				});

				test("rejects POST with wrong aud in assertion", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, ["private_key_jwt"]);
					const assertion = await createClientAssertionJwt({ aud: "https://wrong.example.com" });
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 401);
				});

				test("rejects private_key_jwt with multiple audience values", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, ["private_key_jwt"]);
					const assertion = await createClientAssertionJwt({
						aud: [CA_AUTHORITY_ID, "https://wrong.example.com"],
					});
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 401);
				});

				test("accepts private_key_jwt with sole audience as endpoint Entity Identifier", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, ["private_key_jwt"]);
					const assertion = await createClientAssertionJwt({ aud: [CA_AUTHORITY_ID] });
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 200);
				});

				test("rejects POST when client key provider has no keys for issuer", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, ["private_key_jwt"]);
					const unknownClientId = "https://unknown-client.example.com";
					const assertion = await createClientAssertionJwt({
						iss: unknownClientId,
						sub: unknownClientId,
					});
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 401);
					const body = (await res.json()) as Record<string, string>;
					t.equal(body.error, FederationErrorCode.InvalidClient);
					t.true(body.error_description!.includes("No federation keys"));
				});

				test("rejects POST with invalid signature", async (t) => {
					const { ctx } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, ["private_key_jwt"]);
					const otherKeys = await generateSigningKey("ES256");
					const now = Math.floor(Date.now() / 1000);
					const badAssertion = await signEntityStatement(
						{
							iss: CA_CLIENT_ID,
							sub: CA_CLIENT_ID,
							aud: CA_AUTHORITY_ID,
							jti: globalThis.crypto.randomUUID(),
							iat: now,
							exp: now + 60,
						},
						new SigningEntryFixture(otherKeys.privateKey),
						{ typ: "JWT" },
					);
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test&client_assertion=${encodeURIComponent(badAssertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 401);
				});

				test("accepts POST without trust anchors when key provider resolves keys", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const ctxNoTa: HandlerContext = {
						entityId: ctx.entityId,
						crypto: ctx.crypto,
						storage: ctx.storage,
						clientKeyProvider: ctx.clientKeyProvider,
						metadata: ctx.metadata,
						options: { engine: testEngine },
					};
					const handler = createAuthenticatedHandler(ctxNoTa, echoHandler, ["private_key_jwt"]);
					const assertion = await createClientAssertionJwt();
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 200);
				});

				test("passes assertion issuer to configured client key provider", async (t) => {
					const { ctx, createClientAssertionJwt, clientPublicKey } = await setupClientAuthContext();
					let requestedEntityId: EntityId | undefined;
					const ctxWithCustomProvider: HandlerContext = {
						...ctx,
						clientKeyProvider: {
							async getClientFederationJwks(entityId) {
								requestedEntityId = entityId;
								return { keys: [clientPublicKey] };
							},
						},
					};
					const handler = createAuthenticatedHandler(ctxWithCustomProvider, echoHandler, [
						"private_key_jwt",
					]);
					const assertion = await createClientAssertionJwt();
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 200);
					t.equal(requestedEntityId, CA_CLIENT_ID);
				});

				test("returns sanitized server_error when client key provider fails", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const ctxWithFailingProvider: HandlerContext = {
						...ctx,
						clientKeyProvider: {
							async getClientFederationJwks() {
								throw new Error("secret backend detail");
							},
						},
					};
					const handler = createAuthenticatedHandler(ctxWithFailingProvider, echoHandler, [
						"private_key_jwt",
					]);
					const assertion = await createClientAssertionJwt();
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 500);
					const body = (await res.json()) as Record<string, string>;
					t.equal(body.error, FederationErrorCode.ServerError);
					t.false(body.error_description!.includes("secret backend detail"));
				});

				test("rejects POST when client key provider returns the wrong key", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const wrongKeys = await generateSigningKey("ES256");
					const ctxWithWrongKey: HandlerContext = {
						...ctx,
						clientKeyProvider: {
							async getClientFederationJwks() {
								return { keys: [{ ...wrongKeys.publicKey, kid: "wrong-client-key" }] };
							},
						},
					};
					const handler = createAuthenticatedHandler(ctxWithWrongKey, echoHandler, [
						"private_key_jwt",
					]);
					const assertion = await createClientAssertionJwt();
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 401);
				});

				test("iss !== sub in assertion returns 401", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, echoHandler, ["private_key_jwt"]);
					const assertion = await createClientAssertionJwt({
						iss: CA_CLIENT_ID,
						sub: "https://other.example.com",
					});
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=test&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 401);
				});
			});

			module("nativeMethod: POST", () => {
				test("forwards remaining POST body for POST-native endpoints", async (t) => {
					const { ctx, createClientAssertionJwt } = await setupClientAuthContext();
					const handler = createAuthenticatedHandler(ctx, postEchoHandler, ["private_key_jwt"], {
						nativeMethod: "POST",
					});
					const assertion = await createClientAssertionJwt();
					const res = await handler(
						createFederationRequest(`${CA_AUTHORITY_ID}/test`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `trust_mark=some_trust_mark_jwt&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 200);
					const body = (await res.json()) as Record<string, unknown>;
					t.equal(body.trust_mark, "some_trust_mark_jwt");
					t.equal(body.method, "POST");
				});
			});
		});
	}
};
