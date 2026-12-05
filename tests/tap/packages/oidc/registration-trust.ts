import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import {
	decodeEntityStatement,
	entityId,
	FederationErrorCode,
	type FederationOptions,
	type HttpClient,
	type JWK,
	JwtTyp,
	MediaType,
	type PolicyOperatorDefinition,
	resolveTrustChains,
	signEntityStatement,
	stripPrivateFields,
	WELL_KNOWN_OPENID_FEDERATION,
} from "../../../../packages/core/src/index.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import { OAuthClientRole, OidcProviderRole } from "../../../../packages/oidc/src/index.js";
import type { RegistrationProtocolAdapter } from "../../../../packages/oidc/src/registration/adapter-types.js";
import { automaticRegistration } from "../../../../packages/oidc/src/registration/automatic-client.js";
import { processAutomaticRegistration } from "../../../../packages/oidc/src/registration/automatic-server.js";
import {
	OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE,
	OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE,
	RequestObjectTyp,
} from "../../../../packages/oidc/src/registration/constants.js";
import { explicitRegistration } from "../../../../packages/oidc/src/registration/explicit-client.js";
import {
	createExplicitRegistrationHandler,
	type ExplicitRegistrationHandlerConfig,
} from "../../../../packages/oidc/src/registration/explicit-endpoint.js";
import { replayStorage } from "../../../storage-fixtures.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	fixtureRoleContext,
	generateSigningKey,
	instrumentSigningEntry,
	PurposeBindingsFixture,
	rawFixtureJwt,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import {
	createFederationSigningKey,
	createMockDiscovery,
	createRpConfig,
	validProviderMetadata,
} from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("oidc / registration trust binding", () => {
		async function fixture(
			options?: FederationOptions,
			statementOverrides?: Record<string, unknown>,
		) {
			const fed = await createMockFederation();
			const decoded = decodeEntityStatement(fed.taSubStatementForLeaf);
			if (!decoded.ok) throw new Error(decoded.error.description);
			const statement = await signEntityStatement(
				{ ...decoded.value.payload, ...statementOverrides },
				new SigningEntryFixture(fed.taSigningKey),
			);
			const events: string[] = [];
			const httpClient: HttpClient = async (input, init) => {
				const url = new URL(input instanceof Request ? input.url : String(input));
				if (
					url.origin === TA_ID &&
					url.pathname === "/federation_fetch" &&
					url.searchParams.get("sub") === LEAF_ID
				) {
					return new Response(statement, {
						headers: { "Content-Type": MediaType.EntityStatement },
					});
				}
				return fed.httpClient(input, init);
			};
			const config: ExplicitRegistrationHandlerConfig = {
				opEntityId: OP_ID,
				crypto: new FixtureCrypto(createFederationSigningKey(fed.opSigningKey)),
				trustAnchors: fed.trustAnchors,
				options: { engine: testEngine, httpClient, ...options },
				generateClientSecret: async () => {
					events.push("secret");
					return "test-secret";
				},
				onRegistrationInvalidation: async () => {
					events.push("invalidate");
				},
				onRegistration: async () => {
					events.push("register");
				},
			};
			const now = Math.floor(Date.now() / 1000);
			const payload = {
				iss: LEAF_ID,
				sub: LEAF_ID,
				aud: OP_ID,
				iat: now,
				exp: now + 1800,
				jwks: { keys: [fed.leafPublicKey] },
				authority_hints: [TA_ID],
				metadata: {
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/tailored"],
						response_types: ["code"],
					},
				},
			};
			const chain = [fed.leafEcJwt, statement, fed.taEcJwt];
			const sign = (
				overrides: Record<string, unknown> = {},
				key = fed.leafSigningKey,
				headers: Record<string, unknown> = {},
			) =>
				signEntityStatement({ ...payload, ...overrides }, new SigningEntryFixture(key), {
					typ: JwtTyp.EntityStatement,
					extraHeaders: headers,
				});
			const post = (jwt: string, mode = "header") =>
				createExplicitRegistrationHandler(config)(
					createFederationRequest(`${OP_ID}/federation_registration`, {
						method: "POST",
						headers: {
							"Content-Type": mode === "body" ? MediaType.TrustChain : MediaType.EntityStatement,
						},
						body: mode === "body" ? JSON.stringify([jwt, statement, fed.taEcJwt]) : jwt,
					}),
				);
			return { fed, config, now, events, payload, chain, sign, post };
		}

		test("registration responses omit RP choice inputs and reject incompatible engine selections before side effects", async (t) => {
			for (const selected of ["private_key_jwt", "client_secret_basic"] as const) {
				const fx = await fixture(
					{ engine: testEngine },
					{
						metadata: {
							openid_relying_party: { token_endpoint_auth_methods_supported: ["private_key_jwt"] },
						},
					},
				);
				let responseSignatures = 0;
				const original = await fx.config.crypto.keyring.entry("federation");
				const handler = createExplicitRegistrationHandler({
					...fx.config,
					crypto: new FixtureCrypto({
						publicJwk: original.publishedJwks.keys[0]!,
						signer: instrumentSigningEntry(original.signer, (...args) => {
							responseSignatures++;
							return rawFixtureJwt(original.signer, ...args);
						}),
					}),
					registrationProtocolAdapter: {
						validateClientMetadata: () => ({ ok: true, value: undefined }),
						enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
							const metadata = responseMetadata[context.clientMetadataType] ?? {};
							return {
								...responseMetadata,
								[context.clientMetadataType]: {
									...metadata,
									token_endpoint_auth_method: selected,
								},
							};
						},
					},
				});
				const res = await handler(
					createFederationRequest(`${OP_ID}/federation_registration`, {
						method: "POST",
						headers: { "content-type": MediaType.EntityStatement },
						body: await fx.sign(),
					}),
				);
				if (selected === "client_secret_basic") {
					t.equal(res.status, 400);
					t.deepEqual(fx.events, []);
					t.equal(responseSignatures, 0);
				} else {
					t.equal(res.status, 200, await res.clone().text());
					const decoded = decodeEntityStatement(await res.text());
					t.true(decoded.ok);
					if (decoded.ok) {
						const metadata = decoded.value.payload.metadata!.openid_relying_party!;
						t.equal(metadata.token_endpoint_auth_method, "private_key_jwt");
						t.false(Object.hasOwn(metadata, "token_endpoint_auth_methods_supported"));
					}
					t.equal(responseSignatures, 1);
					t.deepEqual(fx.events, ["secret", "invalidate", "register"]);
				}
			}
		});

		test("an incompatible default cannot escape RP choices through a registration response", async (t) => {
			const fx = await fixture(
				{ engine: testEngine },
				{
					metadata_policy: {
						openid_relying_party: {
							token_endpoint_auth_methods_supported: { value: ["private_key_jwt"] },
						},
					},
				},
			);
			const res = await fx.post(await fx.sign());
			t.equal(res.status, 400);
			t.deepEqual(fx.events, []);
		});

		test("explicit registration logs the failing integration without changing its outcome", async (t) => {
			for (const failure of [
				"validate",
				"reject",
				"enrich",
				"secret",
				"invalidate",
				"persist",
				"none",
			] as const)
				for (const throwingLogger of [false, true]) {
					const messages: [string, unknown[]][] = [];
					const calls: string[] = [];
					const original = new Error("private-callback-error");
					const record =
						(level: string) =>
						(...args: unknown[]) => {
							messages.push([level, args]);
							if (throwingLogger) throw new Error("Logger failed");
						};
					const fx = await fixture({
						logger: {
							debug: record("debug"),
							info: record("info"),
							warn: record("warn"),
							error: record("error"),
						},
						engine: testEngine,
					});
					const handler = createExplicitRegistrationHandler({
						...fx.config,
						registrationProtocolAdapter: {
							validateClientMetadata: () => {
								calls.push("validate");
								if (failure === "validate") throw original;
								return failure === "reject"
									? {
											ok: false,
											error: { code: FederationErrorCode.InvalidMetadata, description: "Rejected" },
										}
									: { ok: true, value: undefined };
							},
							enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
								const metadata = responseMetadata[context.clientMetadataType] ?? {};

								calls.push("enrich");
								if (failure === "enrich") throw original;
								return { ...responseMetadata, [context.clientMetadataType]: metadata };
							},
						},
						generateClientSecret: async () => {
							calls.push("secret");
							if (failure === "secret") throw original;
							return "private-client-secret";
						},
						onRegistrationInvalidation: async () => {
							calls.push("invalidate");
							if (failure === "invalidate") throw original;
						},
						onRegistration: async () => {
							calls.push("persist");
							if (failure === "persist") throw original;
						},
					});
					const request = createFederationRequest(`${OP_ID}/federation_registration`, {
						method: "POST",
						headers: { "content-type": MediaType.EntityStatement },
						body: await fx.sign(),
					});
					if (["validate", "enrich", "secret"].includes(failure))
						await t.rejects(handler(request), (error: unknown) => error === original);
					else {
						const response = await handler(request);
						t.equal(
							response.status,
							failure === "none" ? 200 : failure === "reject" ? 400 : 500,
							failure,
						);
					}
					const expected = {
						validate: "RP metadata validation failed in registrationProtocolAdapter",
						reject: "RP metadata was rejected by registrationProtocolAdapter",
						enrich:
							"Explicit Client Registration response metadata preparation failed in registrationProtocolAdapter",
						secret:
							"Explicit Client Registration client_secret generation failed in generateClientSecret",
						invalidate:
							"Existing client registration invalidation failed in onRegistrationInvalidation",
						persist: "Explicit Client Registration failed in onRegistration",
						none: "Explicit Client Registration completed",
					}[failure];
					t.true(
						messages.some(
							([level, args]) =>
								level === (failure === "none" ? "info" : failure === "reject" ? "warn" : "error") &&
								args[0] === expected,
						),
						failure,
					);
					t.equal(
						messages.filter(([, args]) => args[0] === "Explicit Client Registration completed")
							.length,
						failure === "none" ? 1 : 0,
					);
					t.equal(new Set(calls).size, calls.length, "each hook is called once");
					t.true(messages.every(([, args]) => args.length === 1));
					t.false(JSON.stringify(messages).includes("private-"));
					if (failure === "none")
						t.deepEqual(calls, ["validate", "enrich", "secret", "invalidate", "persist"]);
				}
		});

		for (const mode of ["header", "discovery", "body"]) {
			for (const keyKind of ["federation", "attacker", "same-kid", "protocol"]) {
				test(`${mode} registration authenticates ${keyKind} key before side effects`, async (t) => {
					const fx = await fixture();
					const attacker = await generateSigningKey("ES256");
					const key =
						keyKind === "federation"
							? fx.fed.leafSigningKey
							: keyKind === "protocol"
								? fx.fed.leafProtocolSigningKey
								: keyKind === "same-kid"
									? { ...attacker.privateKey, kid: fx.fed.leafSigningKey.kid }
									: attacker.privateKey;
					const jwt = await fx.sign(
						{ jwks: { keys: [stripPrivateFields(key)] } },
						key,
						mode === "header" ? { trust_chain: fx.chain } : {},
					);
					const res = await fx.post(jwt, mode);
					if (keyKind === "federation") {
						t.equal(res.status, 200, await res.clone().text());
						t.deepEqual(fx.events, ["secret", "invalidate", "register"]);
						const decoded = decodeEntityStatement(await res.text());
						t.true(decoded.ok);
						if (decoded.ok)
							t.deepEqual(decoded.value.payload.metadata?.openid_relying_party?.redirect_uris, [
								"https://rp.example.com/tailored",
							]);
					} else {
						t.equal(res.status, 400);
						t.equal(
							((await res.json()) as { error: string }).error,
							FederationErrorCode.InvalidTrustChain,
						);
						t.deepEqual(fx.events, []);
					}
				});
			}
		}

		test("discovery uses the submitted EC without fetching a published RP EC", async (t) => {
			const fx = await fixture();
			const original = fx.config.options?.httpClient as HttpClient;
			let rpFetches = 0;
			const config = {
				...fx.config,
				options: {
					engine: testEngine,
					httpClient: (async (input, init) => {
						const url = new URL(input instanceof Request ? input.url : String(input));
						if (url.origin === LEAF_ID) {
							rpFetches++;
							return new Response("unavailable", { status: 503 });
						}
						return original(input, init);
					}) as HttpClient,
				},
			};
			const res = await createExplicitRegistrationHandler(config)(
				createFederationRequest(`${OP_ID}/federation_registration`, {
					method: "POST",
					headers: { "Content-Type": MediaType.EntityStatement },
					body: await fx.sign(),
				}),
			);
			t.equal(res.status, 200, await res.clone().text());
			t.equal(rpFetches, 0);
		});

		test("resolves tailored metadata through superior overrides and policy", async (t) => {
			const fx = await fixture(
				{ engine: testEngine },
				{
					metadata: { openid_relying_party: { organization_name: "Federation name" } },
					metadata_policy: {
						openid_relying_party: {
							redirect_uris: {
								subset_of: ["https://rp.example.com/tailored", "https://rp.example.com/callback"],
							},
							organization_name: { essential: true },
						},
					},
				},
			);
			const jwt = await fx.sign(
				{
					metadata: {
						openid_relying_party: {
							redirect_uris: ["https://rp.example.com/tailored", "https://unapproved.example/cb"],
							organization_name: "Requested name",
						},
					},
				},
				undefined,
				{ trust_chain: fx.chain },
			);
			const res = await fx.post(jwt);
			t.equal(res.status, 200, await res.clone().text());
			const decoded = decodeEntityStatement(await res.text());
			t.true(decoded.ok);
			if (decoded.ok) {
				t.deepEqual(decoded.value.payload.metadata?.openid_relying_party?.redirect_uris, [
					"https://rp.example.com/tailored",
				]);
				t.equal(
					decoded.value.payload.metadata?.openid_relying_party?.organization_name,
					"Federation name",
				);
				t.equal(decoded.value.payload.exp, fx.payload.exp);
			}
		});

		test("superior metadata can supply a required RP value before schema validation", async (t) => {
			const fx = await fixture(
				{ engine: testEngine },
				{
					metadata: {
						openid_relying_party: { redirect_uris: ["https://rp.example.com/superior"] },
					},
				},
			);
			const res = await fx.post(await fx.sign({ metadata: { openid_relying_party: {} } }));
			t.equal(res.status, 200, await res.clone().text());
		});

		test("rejects policy violations and adapter policy bypass before credentials or hooks", async (t) => {
			const fx = await fixture(
				{ engine: testEngine },
				{
					metadata_policy: {
						openid_relying_party: {
							redirect_uris: {
								subset_of: ["https://rp.example.com/tailored", "https://rp.example.com/callback"],
							},
						},
					},
				},
			);
			const handler = createExplicitRegistrationHandler({
				...fx.config,
				registrationProtocolAdapter: {
					validateClientMetadata: () => ({ ok: true, value: undefined }),
					enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
						const metadata = responseMetadata[context.clientMetadataType] ?? {};
						return {
							...responseMetadata,
							[context.clientMetadataType]: {
								...metadata,
								redirect_uris: ["https://attacker.example/cb"],
							},
						};
					},
				},
			});
			const res = await handler(
				createFederationRequest(`${OP_ID}/federation_registration`, {
					method: "POST",
					headers: { "Content-Type": MediaType.EntityStatement },
					body: await fx.sign(),
				}),
			);
			t.equal(res.status, 400);
			t.equal(((await res.json()) as { error: string }).error, FederationErrorCode.InvalidMetadata);
			t.deepEqual(fx.events, []);
		});

		for (const mode of ["header", "discovery", "body"]) {
			test(`${mode} enforces request iat and crit`, async (t) => {
				// Pin the skew boundary while asynchronous signing and discovery run.
				const now = Math.floor(Date.now() / 1000);
				const fx = await fixture({ clock: { now: () => now }, engine: testEngine });
				const headers = mode === "header" ? { trust_chain: fx.chain } : {};
				for (const overrides of [
					{ iat: now + 61 },
					{ exp: now - 61, iat: now - 600 },
					{ crit: ["extension"], extension: true },
					{ crit: ["iss"] },
					{ crit: ["extension", "extension"], extension: true },
					{ crit: [] },
					{ crit: "extension" },
				]) {
					const res = await fx.post(await fx.sign(overrides, undefined, headers), mode);
					t.true(res.status >= 400, JSON.stringify(overrides));
				}
				t.deepEqual(fx.events, []);
			});
		}

		test("accepts understood extensions and the iat skew boundary", async (t) => {
			const now = Math.floor(Date.now() / 1000);
			const fx = await fixture({
				clock: { now: () => now },
				understoodCriticalClaims: new Set(["extension"]),
				engine: testEngine,
			});
			const missing = await fx.post(await fx.sign({ crit: ["extension"] }));
			t.true(missing.status >= 400);
			const res = await fx.post(
				await fx.sign({ iat: now + 60, crit: ["extension"], extension: true }),
			);
			t.equal(res.status, 200, await res.clone().text());
		});

		test("keeps one-time Request Objects consumed through the entire skew window", async (t) => {
			const fed = await createMockFederation();
			const start = Math.floor(Date.now() / 1000);
			for (const skew of [0, 60]) {
				let now = start;
				const clock = { now: () => now };
				const jwt = await signEntityStatement(
					{ iss: LEAF_ID, client_id: LEAF_ID, aud: OP_ID, jti: `replay-${skew}`, exp: start + 10 },
					new SigningEntryFixture(fed.leafProtocolSigningKey),
					{
						typ: RequestObjectTyp,
						extraHeaders: { trust_chain: [fed.leafEcJwt, fed.taSubStatementForLeaf, fed.taEcJwt] },
					},
				);
				const options = {
					...fed.options,
					opEntityId: OP_ID,
					clock,
					clockSkewSeconds: skew,
					storage: replayStorage(new MemoryReplayStore({ engine: testEngine, clock })),
				};
				const simultaneous = await Promise.all([
					processAutomaticRegistration(jwt, fed.trustAnchors, options),
					processAutomaticRegistration(jwt, fed.trustAnchors, options),
				]);
				t.equal(simultaneous.filter((result) => result.ok).length, 1);
				now = start + 11;
				const replay = await processAutomaticRegistration(jwt, fed.trustAnchors, options);
				t.false(replay.ok);
				if (!replay.ok)
					t.true(
						skew
							? /replay/.test(replay.error.description)
							: /expired/.test(replay.error.description),
						replay.error.description,
					);
				now = start + 10 + skew;
				t.false((await processAutomaticRegistration(jwt, fed.trustAnchors, options)).ok);
			}
		});

		test("round trip filters request hints and exposes the OP trust deadline", async (t) => {
			const fx = await fixture();
			const discovery = await createMockDiscovery(OP_ID, fx.fed);
			const opDeadline = fx.now + 90;
			const boundedDiscovery = {
				...discovery,
				trustChain: { ...discovery.trustChain, expiresAt: opDeadline },
			};
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fx.fed.leafSigningKey)),
				authorityHints: [TA_ID, entityId("https://unrelated.example")],
			});
			let hints: unknown;
			const httpClient: HttpClient = async (input, init) => {
				if (input instanceof Request && input.url === `${OP_ID}/federation_registration`) {
					const decoded = decodeEntityStatement(await input.clone().text());
					if (decoded.ok) hints = decoded.value.payload.authority_hints;
					return createExplicitRegistrationHandler(fx.config)(input);
				}
				return fx.fed.httpClient(input, init);
			};
			const result = await explicitRegistration(boundedDiscovery, config, fx.fed.trustAnchors, {
				engine: testEngine,
				httpClient,
			});
			t.true(result.ok, result.ok ? undefined : result.error.description);
			t.deepEqual(hints, [TA_ID]);
			if (result.ok) {
				t.equal(result.value.trustChainExpiresAt, opDeadline);
				t.true(result.value.expiresAt > opDeadline);
			}
			const missingHint = await explicitRegistration(
				discovery,
				{ ...config, authorityHints: [entityId("https://unrelated.example")] },
				fx.fed.trustAnchors,
				{ engine: testEngine, httpClient },
			);
			t.false(missingHint.ok);
		});

		test("RP enforces critical response claims", async (t) => {
			const fx = await fixture();
			const discovery = await createMockDiscovery(OP_ID, fx.fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fx.fed.leafSigningKey)),
			});
			for (const understood of [undefined, new Set(["extension"])]) {
				const result = await explicitRegistration(discovery, config, fx.fed.trustAnchors, {
					...(understood
						? { engine: testEngine, understoodCriticalClaims: understood }
						: { engine: testEngine }),
					httpClient: async (input, init) => {
						if (input instanceof Request && input.url === `${OP_ID}/federation_registration`) {
							const res = await createExplicitRegistrationHandler(fx.config)(input);
							const decoded = decodeEntityStatement(await res.text());
							if (!decoded.ok) throw new Error(decoded.error.description);
							return new Response(
								await signEntityStatement(
									{ ...decoded.value.payload, crit: ["extension"], extension: true },
									new SigningEntryFixture(fx.fed.opSigningKey),
									{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
								),
								{ headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE } },
							);
						}
						return fx.fed.httpClient(input, init);
					},
				});
				t.equal(
					result.ok,
					understood !== undefined,
					result.ok ? undefined : result.error.description,
				);
			}
		});
		test("selects a path attesting the current key on both sides of registration", async (t) => {
			const fx = await fixture();
			const nextKey = await generateSigningKey("ES256");
			const ta2 = entityId("https://ta2.example.com");
			const signAs = (payload: Record<string, unknown>, key: JWK) =>
				signEntityStatement(payload, new SigningEntryFixture(key));
			const read = (jwt: string) => {
				const decoded = decodeEntityStatement(jwt);
				if (!decoded.ok) throw new Error(decoded.error.description);
				return decoded.value.payload as Record<string, unknown>;
			};
			const publishedRp = await signAs(
				{
					...read(fx.fed.leafEcJwt),
					authority_hints: [TA_ID, ta2],
					jwks: { keys: [fx.fed.leafPublicKey, nextKey.publicKey] },
				},
				fx.fed.leafSigningKey,
			);
			const publishedOp = await signAs(
				{ ...read(fx.fed.opEcJwt), authority_hints: [TA_ID, ta2] },
				fx.fed.opSigningKey,
			);
			const anchor2 = await signAs(
				{
					...read(fx.fed.taEcJwt),
					iss: ta2,
					sub: ta2,
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${ta2}/federation_fetch`,
							federation_list_endpoint: `${ta2}/federation_list`,
						},
					},
				},
				fx.fed.taSigningKey,
			);
			const rpStatement2 = await signAs(
				{
					...read(fx.fed.taSubStatementForLeaf),
					iss: ta2,
					jwks: { keys: [fx.fed.leafPublicKey, nextKey.publicKey] },
				},
				fx.fed.taSigningKey,
			);
			const opStatement2 = await signAs(
				{ ...read(fx.fed.taSubStatementForOp), iss: ta2 },
				fx.fed.taSigningKey,
			);
			const anchors = new Map([
				...fx.fed.trustAnchors,
				[ta2, { jwks: { keys: [fx.fed.taPublicKey] } }] as const,
			]);
			const httpClient: HttpClient = async (input, init) => {
				const url = new URL(input instanceof Request ? input.url : String(input));
				const jwt =
					url.pathname === WELL_KNOWN_OPENID_FEDERATION
						? url.origin === LEAF_ID
							? publishedRp
							: url.origin === OP_ID
								? publishedOp
								: url.origin === ta2
									? anchor2
									: undefined
						: url.origin === ta2 && url.pathname === "/federation_fetch"
							? url.searchParams.get("sub") === LEAF_ID
								? rpStatement2
								: opStatement2
							: undefined;
				if (jwt)
					return new Response(jwt, { headers: { "Content-Type": MediaType.EntityStatement } });
				return fx.fed.httpClient(input, init);
			};
			const ordered = await resolveTrustChains(LEAF_ID, anchors, {
				engine: testEngine,
				httpClient,
				maxConcurrentFetches: 1,
			});
			t.deepEqual(
				new Set(ordered.chains.map((chain) => chain.trustAnchorId)),
				new Set([TA_ID, ta2]),
				"both candidates are available regardless of concurrent completion order",
			);
			const handler = createExplicitRegistrationHandler({
				...fx.config,
				trustAnchors: anchors,
				options: { engine: testEngine, httpClient, maxConcurrentFetches: 1 },
			});
			const jwt = await fx.sign(
				{ authority_hints: [TA_ID, ta2], jwks: { keys: [nextKey.publicKey] } },
				nextKey.privateKey,
			);
			const oldAnchorOnly = createExplicitRegistrationHandler({
				...fx.config,
				trustAnchors: fx.fed.trustAnchors,
				options: { engine: testEngine, httpClient, maxConcurrentFetches: 1 },
			});
			const rejectedOldPath = await oldAnchorOnly(
				createFederationRequest(`${OP_ID}/federation_registration`, {
					method: "POST",
					headers: { "Content-Type": MediaType.EntityStatement },
					body: jwt,
				}),
			);
			t.notEqual(
				rejectedOldPath.status,
				200,
				"the previous-key-only path cannot authenticate the current request",
			);

			const res = await handler(
				createFederationRequest(`${OP_ID}/federation_registration`, {
					method: "POST",
					headers: { "Content-Type": MediaType.EntityStatement },
					body: jwt,
				}),
			);
			t.equal(res.status, 200, await res.clone().text());
			t.equal(read(await res.text()).trust_anchor, ta2);
			const discovery = await createMockDiscovery(OP_ID, fx.fed);
			t.equal(
				discovery.trustChain.trustAnchorId,
				TA_ID,
				"the preferred OP path uses the old-key anchor",
			);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(nextKey.privateKey)),
				authorityHints: [TA_ID, ta2],
			});
			let sentHints: unknown;
			const result = await explicitRegistration(discovery, config, anchors, {
				engine: testEngine,
				httpClient: async (input, init) => {
					if (input instanceof Request && input.url === `${OP_ID}/federation_registration`) {
						sentHints = read(await input.clone().text()).authority_hints;
						return handler(input);
					}
					return httpClient(input, init);
				},
			});
			t.true(result.ok, result.ok ? undefined : result.error.description);
			t.deepEqual(sentHints, [ta2]);
			if (result.ok) t.equal(result.value.registrationStatement.payload.trust_anchor, ta2);
		});

		test("cannot explicitly register through a direct-anchor-only path", async (t) => {
			const fx = await fixture();
			const jwt = await fx.sign(
				{ iss: TA_ID, sub: TA_ID, jwks: { keys: [fx.fed.taPublicKey] } },
				fx.fed.taSigningKey,
				{ trust_chain: [fx.fed.taEcJwt] },
			);
			const res = await fx.post(jwt);
			t.equal(res.status, 400);
			t.deepEqual(fx.events, []);
			const error = (await res.json()) as { error_description: string };
			t.true(error.error_description.includes("Immediate Superior"));
		});

		test("rejects a registration that loses an entity type under constraints", async (t) => {
			const fx = await fixture(
				{ engine: testEngine },
				{ constraints: { allowed_entity_types: [] } },
			);
			const res = await fx.post(await fx.sign());
			t.equal(res.status, 400);
			t.equal(((await res.json()) as { error: string }).error, FederationErrorCode.InvalidMetadata);
			t.deepEqual(fx.events, []);
		});
		test("registration policies apply only to declared Entity Types", async (t) => {
			const fx = await fixture(
				{ engine: testEngine },
				{
					metadata_policy: {
						openid_provider: {
							token_endpoint_auth_methods_supported: { default: ["private_key_jwt"] },
						},
					},
				},
			);
			const res = await fx.post(await fx.sign({}, undefined, { trust_chain: fx.chain }));
			t.equal(res.status, 200, await res.clone().text());
			const decoded = decodeEntityStatement(await res.text());
			t.true(decoded.ok);
			if (decoded.ok)
				t.deepEqual(Object.keys(decoded.value.payload.metadata ?? {}), ["openid_relying_party"]);
		});

		test("RP rejects a signed response that violates the selected policy", async (t) => {
			const fx = await fixture(
				{ engine: testEngine },
				{
					metadata_policy: {
						openid_relying_party: {
							redirect_uris: {
								subset_of: ["https://rp.example.com/callback", "https://rp.example.com/tailored"],
							},
						},
					},
				},
			);
			const discovery = await createMockDiscovery(OP_ID, fx.fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fx.fed.leafSigningKey)),
			});
			const result = await explicitRegistration(discovery, config, fx.fed.trustAnchors, {
				engine: testEngine,
				httpClient: async (input, init) => {
					if (input instanceof Request && input.url === `${OP_ID}/federation_registration`) {
						const response = await createExplicitRegistrationHandler(fx.config)(input);
						const decoded = decodeEntityStatement(await response.text());
						if (!decoded.ok) throw new Error(decoded.error.description);
						const payload = decoded.value.payload;
						const jwt = await signEntityStatement(
							{
								...payload,
								metadata: {
									openid_relying_party: {
										...payload.metadata?.openid_relying_party,
										redirect_uris: ["https://unapproved.example/cb"],
									},
								},
							},
							new SigningEntryFixture(fx.fed.opSigningKey),
							{ typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE },
						);
						return new Response(jwt, {
							headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE },
						});
					}
					const httpClient = fx.config.options?.httpClient;
					if (!httpClient) throw new Error("Fixture HTTP client is missing");
					return httpClient(input, init);
				},
			});
			t.false(result.ok);
			if (!result.ok) {
				t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
				t.true(result.error.description.includes("policy"));
			}
		});
		test("scope serialization: explicit registration accepts policy-initialized scopes", async (t) => {
			for (const operator of ["default", "add", "value"]) {
				const fx = await fixture(
					{ engine: testEngine },
					{
						metadata_policy: {
							openid_relying_party: { scope: { [operator]: ["openid", "profile"] } },
						},
					},
				);
				t.false(Object.hasOwn(fx.payload.metadata.openid_relying_party, "scope"));
				const response = await fx.post(await fx.sign({}, undefined, { trust_chain: fx.chain }));
				t.equal(response.status, 200, `${operator}: ${await response.clone().text()}`);
				if (response.status === 200) {
					const parsed = decodeEntityStatement(await response.text());
					t.true(parsed.ok);
					if (parsed.ok)
						t.equal(parsed.value.payload.metadata?.openid_relying_party?.scope, "openid profile");
					t.true(fx.events.includes("register"));
				}
			}
		});

		test("scope serialization: explicit registration rejects non-string scope members", async (t) => {
			for (const operator of ["default", "add", "value"]) {
				for (const scope of [[123], [{}]]) {
					const fx = await fixture(
						{ engine: testEngine },
						{
							metadata_policy: { openid_relying_party: { scope: { [operator]: scope } } },
						},
					);
					const response = await fx.post(await fx.sign({}, undefined, { trust_chain: fx.chain }));
					t.equal(response.status, 400, `${operator}: ${await response.clone().text()}`);
					if (response.status === 400) {
						const body = (await response.json()) as { error: string; error_description: string };
						t.equal(body.error, FederationErrorCode.InvalidTrustChain);
						t.true(body.error_description.includes("scope"));
					}
					t.deepEqual(fx.events, []);
				}
			}
		});

		test("honors critical custom policy operators throughout explicit registration", async (t) => {
			let calls = 0;
			const fx = await fixture(
				{
					customPolicyOperators: [
						{
							name: "all_https",
							action: "check",
							order: 4,
							apply: (value) => {
								calls++;
								return Array.isArray(value) &&
									value.every((uri) => typeof uri === "string" && uri.startsWith("https://"))
									? { ok: true, value }
									: { ok: false, error: "HTTPS required" };
							},
							merge: (value) => ({ ok: true, value }),
							canCombineWith: () => true,
						},
					],
					engine: testEngine,
				},
				{
					metadata_policy_crit: ["all_https"],
					metadata_policy: { openid_relying_party: { redirect_uris: { all_https: true } } },
				},
			);
			const res = await fx.post(await fx.sign({}, undefined, { trust_chain: fx.chain }));
			t.equal(res.status, 200, await res.clone().text());
			t.true(calls > 0, "custom policy validates the submitted metadata");
			fx.events.length = 0;
			const jwt = await fx.sign({}, undefined, { trust_chain: fx.chain });
			const response = await createExplicitRegistrationHandler({
				...fx.config,
				registrationProtocolAdapter: {
					validateClientMetadata: () => ({ ok: true, value: undefined }),
					enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
						const metadata = responseMetadata[context.clientMetadataType] ?? {};
						return {
							...responseMetadata,
							[context.clientMetadataType]: {
								...metadata,
								redirect_uris: ["http://rp.example.com/callback"],
							},
						};
					},
				},
			})(
				createFederationRequest(`${OP_ID}/federation_registration`, {
					method: "POST",
					headers: { "Content-Type": MediaType.EntityStatement },
					body: jwt,
				}),
			);
			t.equal(response.status, 400);
			t.true((await response.text()).includes("HTTPS required"));
			t.deepEqual(fx.events, []);
		});

		for (const mode of ["header", "body", "discovery"]) {
			test(`${mode} uses tailored metadata when published metadata cannot satisfy policy`, async (t) => {
				const fx = await fixture(
					{ engine: testEngine },
					{
						metadata_policy: {
							openid_relying_party: {
								scope: { essential: true },
								client_name: { one_of: ["Tailored"] },
							},
						},
					},
				);
				const metadata = {
					openid_relying_party: {
						...fx.payload.metadata.openid_relying_party,
						scope: "openid",
						client_name: "Tailored",
					},
				};
				const headers = mode === "header" ? { trust_chain: fx.chain } : {};
				const response = await fx.post(await fx.sign({ metadata }, undefined, headers), mode);
				t.equal(response.status, 200, await response.clone().text());
				const parsed = decodeEntityStatement(await response.text());
				t.true(parsed.ok);
				if (parsed.ok)
					t.equal(parsed.value.payload.metadata?.openid_relying_party?.scope, "openid");
				fx.events.length = 0;
				const rejected = await fx.post(await fx.sign({}, undefined, headers), mode);
				t.true(rejected.status >= 400);
				t.deepEqual(fx.events, []);
			});
		}

		test("authenticates registration evidence with a matching audience and rejects corrupt evidence", async (t) => {
			const fx = await fixture();
			const attacker = await generateSigningKey("ES256");
			for (const variant of ["matching", "wrong-audience", "expired", "attacker", "nested"]) {
				fx.events.length = 0;
				const evidence = await fx.sign(
					variant === "wrong-audience"
						? { aud: LEAF_ID }
						: variant === "expired"
							? { iat: fx.now - 300, exp: fx.now - 120 }
							: {},
					variant === "attacker" ? attacker.privateKey : undefined,
					variant === "nested" ? { trust_chain: fx.chain } : {},
				);
				const response = await fx.post(
					await fx.sign({}, undefined, { trust_chain: [evidence, ...fx.chain.slice(1)] }),
				);
				t.equal(response.status, variant === "matching" ? 200 : 400, variant);
				if (variant !== "matching") t.deepEqual(fx.events, []);
			}
		});

		test("RP selection resolves policy from its tailored request before choosing a path", async (t) => {
			const fx = await fixture(
				{ engine: testEngine },
				{
					metadata_policy: { openid_relying_party: { scope: { essential: true } } },
				},
			);
			const discovery = await createMockDiscovery(OP_ID, fx.fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fx.fed.leafSigningKey)),
				metadata: {
					openid_relying_party: { ...fx.payload.metadata.openid_relying_party, scope: "openid" },
				},
			});
			const httpClient = fx.config.options?.httpClient;
			if (!httpClient) throw new Error("Missing fixture client");
			const result = await explicitRegistration(discovery, config, fx.fed.trustAnchors, {
				engine: testEngine,
				httpClient: (input, init) =>
					input instanceof Request && input.url === `${OP_ID}/federation_registration`
						? createExplicitRegistrationHandler(fx.config)(input)
						: httpClient(input, init),
			});
			t.true(result.ok, JSON.stringify(result));
			if (result.ok) t.equal(result.value.registeredMetadata.scope, "openid");
		});

		for (const field of ["grant_types", "token_endpoint_auth_method"]) {
			test(`preserves policy removal of the optional ${field} default`, async (t) => {
				const fx = await fixture(
					{ engine: testEngine },
					{
						metadata_policy: { openid_relying_party: { [field]: { value: null } } },
					},
				);
				const response = await fx.post(await fx.sign({}, undefined, { trust_chain: fx.chain }));
				t.equal(response.status, 200, await response.clone().text());
				const parsed = decodeEntityStatement(await response.text());
				t.true(parsed.ok);
				if (parsed.ok)
					t.false(Object.hasOwn(parsed.value.payload.metadata?.openid_relying_party ?? {}, field));
				t.deepEqual(fx.events, ["secret", "invalidate", "register"]);
			});
		}

		const scaleAge: PolicyOperatorDefinition = {
			name: "scale_age",
			action: "modify",
			order: 2,
			apply: (value, factor) =>
				typeof value === "number" && typeof factor === "number"
					? factor === 0
						? { ok: true, value: undefined, removed: true }
						: { ok: true, value: value * factor }
					: { ok: false, error: "Expected an age and a factor" },
			merge: (left, right) =>
				typeof left === "number" && typeof right === "number"
					? { ok: true, value: left * right }
					: { ok: false, error: "Expected numeric factors" },
			canCombineWith: () => true,
		};
		for (const action of ["modify", "both"] as const) {
			test(`preserves custom ${action} output and rejects adapter changes or baseline mutation`, async (t) => {
				for (const factor of [0.5, 0]) {
					const fx = await fixture(
						{ customPolicyOperators: [{ ...scaleAge, action }], engine: testEngine },
						{
							metadata_policy_crit: ["scale_age"],
							metadata_policy: { openid_relying_party: { default_max_age: { scale_age: factor } } },
						},
					);
					const jwt = await fx.sign(
						{
							metadata: {
								openid_relying_party: {
									...fx.payload.metadata.openid_relying_party,
									default_max_age: 100,
								},
							},
						},
						undefined,
						{ trust_chain: fx.chain },
					);
					for (const edit of ["unchanged", "replace", "remove", "mutate-baseline"]) {
						fx.events.length = 0;
						const adapter: RegistrationProtocolAdapter = {
							validateClientMetadata: () => ({ ok: true, value: undefined }),
							enrichResponseMetadata: (responseMetadata, chain, context) => {
								const raw = responseMetadata[context.clientMetadataType] ?? {};

								if (edit === "replace" || edit === "mutate-baseline") raw.default_max_age = 999;
								if (edit === "remove") delete raw.default_max_age;
								if (edit === "mutate-baseline")
									(
										chain.resolvedMetadata.openid_relying_party as Record<string, unknown>
									).default_max_age = 999;
								return { ...responseMetadata, [context.clientMetadataType]: raw };
							},
						};
						const response = await createExplicitRegistrationHandler({
							...fx.config,
							registrationProtocolAdapter: adapter,
						})(
							createFederationRequest(`${OP_ID}/federation_registration`, {
								method: "POST",
								headers: { "Content-Type": MediaType.EntityStatement },
								body: jwt,
							}),
						);
						const accepted = edit === "unchanged" || (factor === 0 && edit === "remove");
						t.equal(response.status, accepted ? 200 : 400, `${factor}: ${edit}`);
						if (accepted) {
							const parsed = decodeEntityStatement(await response.text());
							t.true(parsed.ok);
							if (parsed.ok)
								t.equal(
									parsed.value.payload.metadata?.openid_relying_party?.default_max_age,
									factor === 0 ? undefined : 50,
								);
						} else t.deepEqual(fx.events, [], "rejected before credential and registration hooks");
					}
				}
			});
		}

		test("RP checks custom-modified response fields against its tailored resolved baseline", async (t) => {
			const fx = await fixture(
				{ customPolicyOperators: [scaleAge], engine: testEngine },
				{
					metadata_policy_crit: ["scale_age"],
					metadata_policy: { openid_relying_party: { default_max_age: { scale_age: 0.5 } } },
				},
			);
			const discovery = await createMockDiscovery(OP_ID, fx.fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fx.fed.leafSigningKey)),
				metadata: {
					openid_relying_party: {
						...fx.payload.metadata.openid_relying_party,
						default_max_age: 100,
					},
				},
			});
			const httpClient = fx.config.options?.httpClient;
			if (!httpClient) throw new Error("Missing fixture client");
			for (const tamper of [false, true]) {
				const result = await explicitRegistration(discovery, config, fx.fed.trustAnchors, {
					...fx.config.options,
					httpClient: async (input, init) => {
						if (!(input instanceof Request) || input.url !== `${OP_ID}/federation_registration`)
							return httpClient(input, init);
						const response = await createExplicitRegistrationHandler(fx.config)(input);
						if (!tamper || response.status !== 200) return response;
						const parsed = decodeEntityStatement(await response.text());
						if (!parsed.ok) throw new Error(parsed.error.description);
						const payload = parsed.value.payload;
						const metadata = payload.metadata?.openid_relying_party as Record<string, unknown>;
						metadata.default_max_age = 999;
						return new Response(
							await signEntityStatement(payload, new SigningEntryFixture(fx.fed.opSigningKey), {
								typ: OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE,
							}),
							{ headers: { "Content-Type": OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE } },
						);
					},
				});
				t.equal(result.ok, !tamper, JSON.stringify(result));
				if (result.ok) t.equal(result.value.registeredMetadata.default_max_age, 50);
			}
		});

		test("accepts fractional request and response times without rounding expiry", async (t) => {
			const fx = await fixture();
			const now = fx.now + 0.25;
			const clock = { now: () => now };
			const handler = createExplicitRegistrationHandler({
				...fx.config,
				options: { ...fx.config.options, clock },
			});
			const jwt = await fx.sign({ iat: now - 0.5, exp: now + 500.5 });
			const response = await handler(
				createFederationRequest(`${OP_ID}/federation_registration`, {
					method: "POST",
					headers: { "Content-Type": MediaType.EntityStatement },
					body: jwt,
				}),
			);
			t.equal(response.status, 200, await response.clone().text());
			const parsed = decodeEntityStatement(await response.text());
			t.true(parsed.ok);
			if (parsed.ok) {
				t.equal(parsed.value.payload.iat, now);
				t.equal(parsed.value.payload.exp, now + 500.5);
			}
			const discovery = await createMockDiscovery(OP_ID, fx.fed);
			const { config } = await createRpConfig({
				crypto: new FixtureCrypto(createFederationSigningKey(fx.fed.leafSigningKey)),
				entityConfigurationTtlSeconds: 600,
			});
			const httpClient = fx.config.options?.httpClient;
			if (!httpClient) throw new Error("Missing fixture client");
			const result = await explicitRegistration(discovery, config, fx.fed.trustAnchors, {
				engine: testEngine,
				clock,
				httpClient: (input, init) =>
					input instanceof Request && input.url === `${OP_ID}/federation_registration`
						? handler(input)
						: httpClient(input, init),
			});
			t.true(result.ok, JSON.stringify(result));
			if (result.ok) t.equal(result.value.expiresAt, now + 600);
		});
	});
	module("oidc / registration key and authentication selection", () => {
		test("automatic registration callbacks receive the verified protocol keys", async (t) => {
			for (const source of ["jwks", "jwks_uri", "signed_jwks_uri"] as const) {
				const keys = await generateSigningKey("ES256");
				const decoy = await generateSigningKey("ES256");
				const metadata = {
					openid_relying_party: {
						redirect_uris: [`${LEAF_ID}/callback`],
						response_types: ["code"],
						client_registration_types: ["automatic"],
						...(source === "jwks"
							? { jwks: { keys: [keys.publicKey] } }
							: { [source]: `${LEAF_ID}/keys` }),
						...(source === "signed_jwks_uri" ? { jwks: { keys: [decoy.publicKey] } } : {}),
					},
				};
				const fed = await createMockFederation({ leafMetadata: metadata });
				const now = Math.floor(Date.now() / 1000);
				const signedKeys = await signEntityStatement(
					{ iss: LEAF_ID, sub: LEAF_ID, iat: now, exp: now + 300, keys: [keys.publicKey] },
					new SigningEntryFixture(fed.leafSigningKey),
					{ typ: "jwk-set+jwt" },
				);
				let reads = 0,
					callbacks = 0;
				const options = {
					...fed.options,
					httpClient: async (input: string | URL | Request, init?: RequestInit) => {
						const url =
							typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
						if (url === `${LEAF_ID}/keys`) {
							reads++;
							return source === "signed_jwks_uri"
								? new Response(signedKeys, {
										headers: { "Content-Type": "application/jwk-set+jwt" },
									})
								: Response.json({ keys: [keys.publicKey] });
						}
						return fed.httpClient(input, init);
					},
				};
				const role = new OidcProviderRole({
					onRegistration: async (_id, value) => {
						callbacks++;
						t.deepEqual(value.jwks, { keys: [keys.publicKey] }, source);
						(value.jwks as { keys: JWK[] }).keys.length = 0;
					},
				});
				await role.initialize(
					fixtureRoleContext(role, {
						storage: replayStorage(new MemoryReplayStore({ engine: testEngine })),
						entityId: OP_ID,
						crypto: FixtureCrypto.fromJWK(fed.opSigningKey),
						trustAnchors: fed.trustAnchors,
						options,
					}),
				);
				const payload = {
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					iat: now,
					exp: now + 60,
					jti: globalThis.crypto.randomUUID(),
					response_type: "code",
					scope: "openid",
					redirect_uri: `${LEAF_ID}/callback`,
				};
				const request = await signEntityStatement(
					payload,
					new SigningEntryFixture(keys.privateKey),
					{
						typ: RequestObjectTyp,
					},
				);
				const result = await role.processAutomaticRegistration(request);
				t.true(result.ok, result.ok ? source : result.error.description);
				if (result.ok) {
					t.deepEqual(result.value.protocolKeys, { keys: [keys.publicKey], source });
					t.deepEqual(
						result.value.resolvedRpMetadata,
						metadata.openid_relying_party,
						"callback mutation is detached",
					);
				}
				t.equal(reads, source === "jwks" ? 0 : 1);
				const invalid = await signEntityStatement(
					{ ...payload, jti: globalThis.crypto.randomUUID() },
					new SigningEntryFixture(decoy.privateKey),
					{ typ: RequestObjectTyp },
				);
				t.false((await role.processAutomaticRegistration(invalid)).ok);
				t.equal(callbacks, 1);
			}
		});
		test("OAuth PAR selects the calling role's authenticated metadata", async (t) => {
			for (const scenario of [
				{ method: "private_key_jwt", rpMethod: undefined, assertion: true },
				{ method: "private_key_jwt", rpMethod: "custom", assertion: true },
				{ method: "custom", rpMethod: "private_key_jwt", assertion: false },
			]) {
				const key = await generateSigningKey("ES256");
				const clientMetadata = {
					redirect_uris: [`${LEAF_ID}/callback`],
					response_types: ["code"],
					client_registration_types: ["automatic"],
					jwks: { keys: [key.publicKey] },
					token_endpoint_auth_method: scenario.method,
				};
				const fed = await createMockFederation({
					leafMetadata: {
						oauth_client: clientMetadata,
						...(scenario.rpMethod
							? {
									openid_relying_party: {
										...clientMetadata,
										token_endpoint_auth_method: scenario.rpMethod,
									},
								}
							: {}),
					},
					opMetadata: {
						oauth_authorization_server: {
							...validProviderMetadata,
							issuer: OP_ID,
							authorization_endpoint: `${OP_ID}/authorize`,
							token_endpoint: `${OP_ID}/token`,
							pushed_authorization_request_endpoint: `${OP_ID}/par`,
							response_types_supported: ["code"],
							subject_types_supported: ["public"],
							id_token_signing_alg_values_supported: ["RS256", "ES256"],
							client_registration_types_supported: ["automatic"],
							token_endpoint_auth_methods_supported: ["private_key_jwt"],
						},
					},
				});
				const role = new OAuthClientRole({
					metadata: clientMetadata,
					signing: new PurposeBindingsFixture({
						requestObjectSigner: new SigningEntryFixture(key.privateKey),
					}),
					requestDelivery: "par",
				});
				await role.initialize(
					fixtureRoleContext(role, {
						entityId: LEAF_ID,
						crypto: FixtureCrypto.fromJWK(fed.leafSigningKey),
						authorityHints: [TA_ID],
						options: fed.options,
					}),
				);
				let posts = 0;
				const result = await role.createAuthorizationRequest(
					await createMockDiscovery(OP_ID, fed),
					{ response_type: "code", redirect_uri: `${LEAF_ID}/callback` },
					fed.trustAnchors,
					{
						httpClient: async (input, init) => {
							const url =
								typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
							if (url !== `${OP_ID}/par`) return fed.httpClient(input, init);
							posts++;
							const body = new URLSearchParams(init?.body as string);
							t.equal(body.has("client_assertion"), scenario.assertion, JSON.stringify(scenario));
							t.equal(body.has("client_assertion_type"), scenario.assertion);
							t.ok(body.get("request"));
							return Response.json(
								{ request_uri: "urn:example:oauth", expires_in: 60 },
								{ status: 201 },
							);
						},
					},
				);
				t.true(result.ok, result.ok ? "OAuth PAR succeeds" : result.error.description);
				t.equal(posts, 1);
			}
		});
		test("PAR uses Request Object proof unless private_key_jwt is mutually supported", async (t) => {
			for (const scenario of [
				{ rp: {}, op: undefined, assertion: false },
				{
					rp: { token_endpoint_auth_method: "private_key_jwt" },
					op: ["private_key_jwt"],
					assertion: false,
					policyMethod: "custom",
				},
				{
					rp: { token_endpoint_auth_method: "custom" },
					op: ["private_key_jwt"],
					assertion: true,
					policyMethod: "private_key_jwt",
				},
				{
					rp: { token_endpoint_auth_method: "private_key_jwt" },
					op: ["private_key_jwt"],
					assertion: true,
					signerFails: true,
				},
				{
					rp: { token_endpoint_auth_method: "private_key_jwt" },
					op: ["self_signed_tls_client_auth"],
					assertion: false,
				},
				{ rp: { token_endpoint_auth_method: "custom" }, op: ["private_key_jwt"], assertion: false },
				{
					rp: { token_endpoint_auth_method: "private_key_jwt" },
					op: ["private_key_jwt"],
					assertion: true,
				},
				{
					rp: {
						token_endpoint_auth_methods_supported: ["private_key_jwt", "custom"],
						token_endpoint_auth_method: "custom",
					},
					op: ["private_key_jwt"],
					assertion: true,
				},
				{
					rp: {
						token_endpoint_auth_methods_supported: ["custom"],
						token_endpoint_auth_method: "private_key_jwt",
					},
					op: ["private_key_jwt"],
					assertion: false,
					invalid: true,
				},
			]) {
				const keys = await generateSigningKey("ES256");
				const metadata = {
					openid_relying_party: {
						redirect_uris: [`${LEAF_ID}/callback`],
						response_types: ["code"],
						client_registration_types: ["automatic"],
						jwks: { keys: [keys.publicKey] },
						...scenario.rp,
					},
				};
				const fed = await createMockFederation({
					leafMetadata: metadata,
					opMetadata: {
						openid_provider: {
							...validProviderMetadata,
							issuer: OP_ID,
							authorization_endpoint: `${OP_ID}/authorize`,
							token_endpoint: `${OP_ID}/token`,
							pushed_authorization_request_endpoint: `${OP_ID}/par`,
							response_types_supported: ["code"],
							subject_types_supported: ["public"],
							id_token_signing_alg_values_supported: ["RS256", "ES256"],
							client_registration_types_supported: ["automatic"],
							...(scenario.op ? { token_endpoint_auth_methods_supported: scenario.op } : {}),
						},
					},
				});
				if (scenario.policyMethod) {
					const decoded = decodeEntityStatement(fed.taSubStatementForLeaf);
					if (!decoded.ok) throw new Error("Invalid fixture");
					const jwt = await signEntityStatement(
						{
							...decoded.value.payload,
							metadata_policy: {
								openid_relying_party: {
									token_endpoint_auth_method: { value: scenario.policyMethod },
								},
							},
						},
						new SigningEntryFixture(fed.taSigningKey),
						{ typ: JwtTyp.EntityStatement },
					);
					const original = fed.httpClient;
					fed.httpClient = async (input, init) => {
						const url = new URL(
							typeof input === "string" ? input : input instanceof URL ? input.href : input.url,
						);
						if (
							url.origin === TA_ID &&
							url.pathname === "/federation_fetch" &&
							url.searchParams.get("sub") === LEAF_ID
						)
							return new Response(jwt, { headers: { "Content-Type": MediaType.EntityStatement } });
						return original(input, init);
					};
					fed.options.httpClient = fed.httpClient;
				}
				const discovery = await createMockDiscovery(OP_ID, fed);
				let posts = 0,
					signerCalls = 0;
				const result = await automaticRegistration(
					discovery,
					fixtureHostConfig({
						entityId: LEAF_ID,
						crypto: FixtureCrypto.fromJWK(fed.leafSigningKey),
						authorityHints: [TA_ID],
						metadata,
						requestDelivery: "par",
						signing: new PurposeBindingsFixture({
							getRequestObjectSigner: async () => new SigningEntryFixture(keys.privateKey),
							getClientAssertionSigner: async () => {
								signerCalls++;
								if (scenario.signerFails) throw new Error("signer unavailable");
								return new SigningEntryFixture(keys.privateKey);
							},
						}),
					}),
					{ response_type: "code", scope: "openid", redirect_uri: `${LEAF_ID}/callback` },
					fed.trustAnchors,
					{
						...fed.options,
						httpClient: async (input, init) => {
							const url =
								typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
							if (url !== `${OP_ID}/par`) return fed.httpClient(input, init);
							posts++;
							const body = new URLSearchParams(init?.body as string);
							t.ok(body.get("request"));
							t.equal(body.has("client_assertion"), scenario.assertion);
							t.equal(body.has("client_assertion_type"), scenario.assertion);
							return Response.json(
								{ request_uri: "urn:example:par", expires_in: 60 },
								{ status: 201 },
							);
						},
					},
				);
				t.equal(result.ok, !scenario.invalid && !scenario.signerFails, JSON.stringify(scenario));
				if (scenario.invalid && !result.ok)
					t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
				t.equal(posts, scenario.invalid || scenario.signerFails ? 0 : 1);
				if (scenario.signerFails && !result.ok)
					t.equal(result.error.code, FederationErrorCode.ServerError);
				t.equal(signerCalls, scenario.assertion ? 1 : 0);
			}
		});
	});
};
