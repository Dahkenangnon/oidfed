import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	entityId,
	err,
	FederationErrorCode,
	federationError,
	isOk,
	type JWK,
	JwtTyp,
	MediaType,
	signEntityStatement,
} from "../../../../packages/core/src/index.js";
import type { RegistrationProtocolAdapter } from "../../../../packages/oidc/src/registration/adapter-types.js";
import {
	OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE,
	OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE,
} from "../../../../packages/oidc/src/registration/constants.js";
import {
	createExplicitRegistrationHandler,
	type ExplicitRegistrationHandlerConfig,
} from "../../../../packages/oidc/src/registration/explicit-endpoint.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureCryptoFromRead,
	generateSigningKey,
	instrumentSigningEntry,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { createFederationSigningKey } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// registration / createExplicitRegistrationHandler
	// -------------------------------------------------------------------------
	{
		const REG_NOW = Math.floor(Date.now() / 1000);
		const HANDLER_ENTITY_ID = entityId("https://op.example.com");
		const REQUIRED_FIELDS = {
			authority_hints: ["https://ta.example.com"],
			metadata: {
				openid_relying_party: {
					redirect_uris: ["https://rp.example.com/callback"],
					response_types: ["code"],
				},
			},
		};

		type HandlerConfigOverrides = {
			[K in keyof ExplicitRegistrationHandlerConfig]?:
				| ExplicitRegistrationHandlerConfig[K]
				| undefined;
		};
		async function createHandlerConfig(
			overrides?: HandlerConfigOverrides,
		): Promise<ExplicitRegistrationHandlerConfig> {
			const { privateKey } = await generateSigningKey("ES256");
			const opSigningKey: JWK = { ...privateKey, kid: "op-handler-test-kid" };
			const baseConfig: ExplicitRegistrationHandlerConfig = {
				opEntityId: HANDLER_ENTITY_ID,
				crypto: new FixtureCrypto(createFederationSigningKey(opSigningKey)),
				trustAnchors: new Map([[TA_ID, { jwks: { keys: [] } }]]),
				options: { engine: testEngine },
			};
			return { ...baseConfig, ...overrides };
		}

		async function createFederatedHandlerFixture(overrides?: HandlerConfigOverrides) {
			const fed = await createMockFederation();
			const config = await createHandlerConfig({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
				...overrides,
			});
			return { config, fed };
		}

		async function buildRegistrationRequest(
			rpEntityId: string,
			opEntityId: string,
			rpPrivateKey: JWK,
			rpPublicKey: Record<string, unknown>,
			overrides?: Record<string, unknown>,
		) {
			return signEntityStatement(
				{
					iss: rpEntityId,
					sub: rpEntityId,
					aud: opEntityId,
					iat: REG_NOW,
					exp: REG_NOW + 3600,
					jwks: { keys: [rpPublicKey] },
					...REQUIRED_FIELDS,
					...overrides,
				},
				new SigningEntryFixture(rpPrivateKey),
				{ typ: JwtTyp.EntityStatement },
			);
		}

		module("oidc / createExplicitRegistrationHandler", () => {
			test("requires non-empty trust anchors when constructed", async (t) => {
				const missingTrustAnchors = await createHandlerConfig({ trustAnchors: undefined });
				t.throws(() => createExplicitRegistrationHandler(missingTrustAnchors), /Trust Anchor/);

				const emptyTrustAnchors = await createHandlerConfig({ trustAnchors: new Map() });
				t.throws(() => createExplicitRegistrationHandler(emptyTrustAnchors), /Trust Anchor/);
			});

			test("accepts a valid explicit registration request", async (t) => {
				const { config, fed } = await createFederatedHandlerFixture();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				t.equal(res.headers.get("Content-Type"), OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE);
				const responseJwt = await res.text();
				const decoded = decodeEntityStatement(responseJwt);
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				t.equal(decoded.value.header.typ, OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE);
				t.equal(decoded.value.payload.iss, HANDLER_ENTITY_ID);
				t.equal(decoded.value.payload.sub, LEAF_ID);
				const payload = decoded.value.payload as Record<string, unknown>;
				t.equal(payload.aud, LEAF_ID);
				t.equal(payload.trust_anchor, TA_ID);
				t.notEqual(payload.trust_anchor, HANDLER_ENTITY_ID);
				t.ok(payload.authority_hints);
				t.true(Array.isArray(payload.authority_hints));
				t.equal((payload.authority_hints as string[]).length, 1);
			});

			test("rejects request RP metadata with registration response fields", async (t) => {
				const { config, fed } = await createFederatedHandlerFixture();
				const handler = createExplicitRegistrationHandler(config);
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					fed.leafSigningKey,
					fed.leafPublicKey as unknown as Record<string, unknown>,
					{
						metadata: {
							openid_relying_party: {
								redirect_uris: ["https://rp.example.com/callback"],
								client_id_issued_at: 1,
							},
						},
					},
				);
				const res = await handler(
					createFederationRequest(`${String(HANDLER_ENTITY_ID)}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, FederationErrorCode.InvalidMetadata);
			});

			test("response includes metadata with openid_relying_party and client_id", async (t) => {
				const { config, fed } = await createFederatedHandlerFixture();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				const decoded = decodeEntityStatement(await res.text());
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const meta = (decoded.value.payload as Record<string, unknown>).metadata as Record<
					string,
					Record<string, unknown>
				>;
				t.ok(meta.openid_relying_party);
				t.equal(meta.openid_relying_party!.client_id, LEAF_ID);
			});

			test("response includes OIDC default values", async (t) => {
				const { config, fed } = await createFederatedHandlerFixture();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				const decoded = decodeEntityStatement(await res.text());
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const rpMeta = (
					(decoded.value.payload as Record<string, unknown>).metadata as Record<
						string,
						Record<string, unknown>
					>
				).openid_relying_party as Record<string, unknown>;
				t.deepEqual(rpMeta.response_types, ["code"]);
				t.deepEqual(rpMeta.grant_types, ["authorization_code"]);
				t.equal(rpMeta.token_endpoint_auth_method, "client_secret_basic");
			});

			test("read-only registration access is opt-in and validated before signing or hooks", async (t) => {
				const { config, fed } = await createFederatedHandlerFixture({});
				const requestJwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID,
					fed.leafSigningKey,
					fed.leafPublicKey,
				);
				const valid = {
					registration_access_token: "read-token",
					registration_client_uri: `${HANDLER_ENTITY_ID}/client`,
				};
				const malformed: Record<string, unknown>[] = [
					{ registration_access_token: "read-token" },
					{ registration_client_uri: valid.registration_client_uri },
					{ ...valid, registration_access_token: "" },
					{ ...valid, registration_access_token: 42 },
					{ ...valid, registration_client_uri: "http://op.example/client" },
					{ ...valid, registration_client_uri: `${HANDLER_ENTITY_ID}/client#fragment` },
				];
				for (const mode of [undefined, "disabled", "read-only"] as const) {
					for (const fields of [{}, valid, ...malformed]) {
						let signatures = 0,
							secrets = 0,
							invalidations = 0;
						let saved: Record<string, unknown> | undefined;
						const signer = new SigningEntryFixture(fed.opSigningKey);
						const handler = createExplicitRegistrationHandler({
							...config,
							...(mode !== undefined ? { registrationManagement: mode } : {}),
							crypto: fixtureCryptoFromRead(async () => ({
								jwks: { keys: [fed.opPublicKey] },
								signer: instrumentSigningEntry(
									signer,
									async (
										...args: [payload: Uint8Array, header: Readonly<Record<string, unknown>>]
									) => {
										signatures++;
										return signer.signJwt(...args);
									},
								),
							})),
							registrationProtocolAdapter: {
								validateClientMetadata: () => CorePublic.ok(undefined),
								enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
									const m = responseMetadata[context.clientMetadataType] ?? {};
									return { ...responseMetadata, [context.clientMetadataType]: { ...m, ...fields } };
								},
							},
							generateClientSecret: async () => {
								secrets++;
								return "secret";
							},
							onRegistrationInvalidation: async () => {
								invalidations++;
							},
							onRegistration: async (_sub, m) => {
								saved = m;
							},
						});
						const response = await handler(
							createFederationRequest(`${HANDLER_ENTITY_ID}/registration`, {
								method: "POST",
								headers: { "content-type": MediaType.EntityStatement },
								body: requestJwt,
							}),
						);
						const success = mode !== "read-only" || !malformed.includes(fields);
						t.equal(response.status, success ? 200 : 500, `${mode}: ${JSON.stringify(fields)}`);
						t.deepEqual([signatures, secrets, invalidations], success ? [1, 1, 1] : [0, 0, 0]);
						if (!success) {
							t.equal(saved, undefined);
							continue;
						}
						const decoded = decodeEntityStatement(await response.text());
						t.true(decoded.ok);
						if (decoded.ok) {
							const rp = decoded.value.payload.metadata?.openid_relying_party;
							t.equal(
								rp?.registration_access_token,
								mode === "read-only" ? fields.registration_access_token : undefined,
							);
							t.equal(
								rp?.registration_client_uri,
								mode === "read-only" ? fields.registration_client_uri : undefined,
							);
							t.deepEqual(saved, rp, "persistence receives the signed metadata");
						}
					}
				}
				t.throws(
					() =>
						createExplicitRegistrationHandler({
							...config,
							registrationManagement: "writable" as "read-only",
						}),
					/registrationManagement/,
				);
			});
			test("read-only registration output must still satisfy federation policy", async (t) => {
				const { config, fed } = await createFederatedHandlerFixture({});
				const original = decodeEntityStatement(fed.taSubStatementForLeaf);
				if (!original.ok) throw new Error("Invalid fixture");
				const policy = await signEntityStatement(
					{
						...original.value.payload,
						metadata_policy: {
							openid_relying_party: { registration_access_token: { value: null } },
						},
					},
					new SigningEntryFixture(fed.taSigningKey),
				);
				let signed = 0,
					persisted = 0;
				const signer = new SigningEntryFixture(fed.opSigningKey);
				const handler = createExplicitRegistrationHandler({
					...config,
					registrationManagement: "read-only",
					options: {
						...fed.options,
						httpClient: async (input, init) => {
							const url = new URL(input instanceof Request ? input.url : String(input));
							if (url.pathname === "/federation_fetch" && url.searchParams.get("sub") === LEAF_ID)
								return new Response(policy, {
									headers: { "content-type": MediaType.EntityStatement },
								});
							return fed.httpClient(input, init);
						},
					},
					crypto: fixtureCryptoFromRead(async () => ({
						jwks: { keys: [fed.opPublicKey] },
						signer: instrumentSigningEntry(
							signer,
							async (...args: [payload: Uint8Array, header: Readonly<Record<string, unknown>>]) => {
								signed++;
								return signer.signJwt(...args);
							},
						),
					})),
					registrationProtocolAdapter: {
						validateClientMetadata: () => CorePublic.ok(undefined),
						enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
							const m = responseMetadata[context.clientMetadataType] ?? {};
							return {
								...responseMetadata,
								[context.clientMetadataType]: {
									...m,
									registration_access_token: "read-token",
									registration_client_uri: `${HANDLER_ENTITY_ID}/client`,
								},
							};
						},
					},
					onRegistration: async () => {
						persisted++;
					},
				});
				const request = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID,
					fed.leafSigningKey,
					fed.leafPublicKey,
				);
				const response = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/registration`, {
						method: "POST",
						headers: { "content-type": MediaType.EntityStatement },
						body: request,
					}),
				);
				t.equal(response.status, 400, await response.clone().text());
				t.deepEqual([signed, persisted], [0, 0]);
			});

			test("removes registration management fields from response metadata", async (t) => {
				let committedMetadata: Record<string, unknown> | undefined;
				const adapter: RegistrationProtocolAdapter = {
					validateClientMetadata: () => ({ ok: true, value: undefined }),
					enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
						const metadata = responseMetadata[context.clientMetadataType] ?? {};
						return {
							...responseMetadata,
							[context.clientMetadataType]: {
								...metadata,
								registration_access_token: "token-123",
								registration_client_uri: `${HANDLER_ENTITY_ID}/registration/client-123`,
							},
						};
					},
				};
				const { config, fed } = await createFederatedHandlerFixture({
					registrationProtocolAdapter: adapter,
					onRegistration: async (_sub, clientMetadata) => {
						committedMetadata = clientMetadata;
					},
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				const decoded = decodeEntityStatement(await res.text());
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const responseMetadata = (decoded.value.payload as Record<string, unknown>)
					.metadata as Record<string, Record<string, unknown>>;
				const rpMeta = responseMetadata.openid_relying_party as Record<string, unknown>;
				t.false("registration_access_token" in rpMeta);
				t.false("registration_client_uri" in rpMeta);
				t.ok(committedMetadata);
				t.false("registration_access_token" in (committedMetadata ?? {}));
				t.false("registration_client_uri" in (committedMetadata ?? {}));
			});

			test("rejects wrong Content-Type", async (t) => {
				const config = await createHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": "application/json" },
						body: "{}",
					}),
				);
				t.equal(res.status, 400);
			});

			test("rejects parameterized or substring Content-Type", async (t) => {
				const config = await createHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const cases = [
					`${MediaType.EntityStatement}; charset=utf-8`,
					"text/plain; note=application/entity-statement+jwt",
					`${MediaType.TrustChain}; charset=utf-8`,
				];

				for (const contentType of cases) {
					const res = await handler(
						createFederationRequest(`${String(HANDLER_ENTITY_ID)}/federation_registration`, {
							method: "POST",
							headers: { "Content-Type": contentType },
							body: "ignored",
						}),
					);
					t.equal(res.status, 400, contentType);
					const body = (await res.json()) as Record<string, string>;
					t.equal(body.error, FederationErrorCode.InvalidRequest, contentType);
				}
			});

			test("accepts application/trust-chain+json Content-Type", async (t) => {
				const { config, fed } = await createFederatedHandlerFixture({
					options: {
						httpClient: async () => {
							throw new Error("discovery fetch should not run for supplied trust-chain+json");
						},
						engine: testEngine,
					},
				});
				const handler = createExplicitRegistrationHandler(config);
				const ecJwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					fed.leafSigningKey,
					fed.leafPublicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.TrustChain },
						body: JSON.stringify([ecJwt, fed.taSubStatementForLeaf, fed.taEcJwt]),
					}),
				);
				t.equal(res.status, 200);
			});

			test("rejects one-entry application/trust-chain+json body", async (t) => {
				const { config, fed } = await createFederatedHandlerFixture();
				const handler = createExplicitRegistrationHandler(config);
				const ecJwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					fed.leafSigningKey,
					fed.leafPublicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.TrustChain },
						body: JSON.stringify([ecJwt]),
					}),
				);
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, FederationErrorCode.InvalidTrustChain);
			});

			test("rejects application/trust-chain+json body that is not an array", async (t) => {
				const { config } = await createFederatedHandlerFixture();
				const handler = createExplicitRegistrationHandler(config);
				const res = await handler(
					createFederationRequest(`${String(HANDLER_ENTITY_ID)}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.TrustChain },
						body: JSON.stringify({ trust_chain: [] }),
					}),
				);
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, FederationErrorCode.InvalidRequest);
			});

			test("rejects application/trust-chain+json body with non-string members", async (t) => {
				const { config } = await createFederatedHandlerFixture();
				const handler = createExplicitRegistrationHandler(config);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.TrustChain },
						body: JSON.stringify([{}]),
					}),
				);
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, FederationErrorCode.InvalidRequest);
			});

			test("rejects wrong aud", async (t) => {
				const config = await createHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = await generateSigningKey("ES256");
				const jwt = await buildRegistrationRequest(
					"https://rp.example.com",
					"https://wrong-op.example.com",
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
				t.true(
					((await res.json()) as Record<string, string | undefined>).error_description!.includes(
						"aud",
					),
				);
			});

			test("uses custom registrationResponseTtlSeconds for exp", async (t) => {
				const { config, fed } = await createFederatedHandlerFixture({
					registrationResponseTtlSeconds: 7200,
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
					{ exp: REG_NOW + 86400 },
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				const decoded = decodeEntityStatement(await res.text());
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const payload = decoded.value.payload as Record<string, unknown>;
				t.equal((payload.exp as number) - (payload.iat as number), 7200);
			});

			test("rejects GET method", async (t) => {
				const config = await createHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const res = await handler(new Request(`${HANDLER_ENTITY_ID}/federation_registration`));
				t.equal(res.status, 405);
			});

			test("rejects invalid self-signature", async (t) => {
				const config = await createHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = await generateSigningKey("ES256");
				const wrongKeys = await generateSigningKey("ES256");
				const jwt = await buildRegistrationRequest(
					"https://rp.example.com",
					HANDLER_ENTITY_ID as string,
					wrongKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
				t.true(
					((await res.json()) as Record<string, string | undefined>).error_description!.includes(
						"signature",
					),
				);
			});

			test("validates trust_chain header — first entry must be subject's EC", async (t) => {
				const config = await createHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = await generateSigningKey("ES256");
				const otherKeys = await generateSigningKey("ES256");
				const rpId = "https://rp.example.com";
				const wrongEc = await signEntityStatement(
					{
						iss: "https://other.example.com",
						sub: "https://other.example.com",
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [otherKeys.publicKey] },
					},
					new SigningEntryFixture(otherKeys.privateKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const jwt = await signEntityStatement(
					{
						iss: rpId,
						sub: rpId,
						aud: HANDLER_ENTITY_ID,
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [rpKeys.publicKey] },
						...REQUIRED_FIELDS,
					},
					new SigningEntryFixture(rpKeys.privateKey),
					{ typ: JwtTyp.EntityStatement, extraHeaders: { trust_chain: [wrongEc] } },
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
				t.equal(((await res.json()) as Record<string, string>).error, "invalid_trust_chain");
			});

			test("calls registrationProtocolAdapter.validateClientMetadata when configured", async (t) => {
				const rejectingAdapter: RegistrationProtocolAdapter = {
					validateClientMetadata: () =>
						err(federationError(FederationErrorCode.InvalidMetadata, "Bad RP metadata")),
				};
				const { config, fed } = await createFederatedHandlerFixture({
					registrationProtocolAdapter: rejectingAdapter,
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
				t.equal(((await res.json()) as Record<string, string>).error, "invalid_metadata");
			});

			test("returns server_error when response metadata preparation is invalid", async (t) => {
				const invalidResponseAdapter: RegistrationProtocolAdapter = {
					validateClientMetadata: () => ({ ok: true, value: undefined }),
					enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
						const meta = responseMetadata[context.clientMetadataType] ?? {};
						return {
							...responseMetadata,
							[context.clientMetadataType]: {
								...meta,
								client_id: 123,
							},
						};
					},
				};
				const { config, fed } = await createFederatedHandlerFixture({
					registrationProtocolAdapter: invalidResponseAdapter,
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${String(HANDLER_ENTITY_ID)}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 500);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, FederationErrorCode.ServerError);
				t.false((body.error_description ?? "").includes("client_id"));
			});

			test("does not invalidate registration when adapter validation rejects metadata", async (t) => {
				let invalidated = false;
				const rejectingAdapter: RegistrationProtocolAdapter = {
					validateClientMetadata: () =>
						err(federationError(FederationErrorCode.InvalidMetadata, "Bad RP metadata")),
				};
				const { config, fed } = await createFederatedHandlerFixture({
					registrationProtocolAdapter: rejectingAdapter,
					onRegistrationInvalidation: async () => {
						invalidated = true;
					},
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
				t.equal(((await res.json()) as Record<string, string>).error, "invalid_metadata");
				t.false(invalidated);
			});

			test("succeeds without adapter (federation-only)", async (t) => {
				const { config, fed } = await createFederatedHandlerFixture();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
			});

			test("rejects request missing authority_hints", async (t) => {
				const config = await createHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = await generateSigningKey("ES256");
				const rpId = "https://rp.example.com";
				const jwt = await signEntityStatement(
					{
						iss: rpId,
						sub: rpId,
						aud: HANDLER_ENTITY_ID,
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [rpKeys.publicKey] },
						metadata: {
							openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] },
						},
					},
					new SigningEntryFixture(rpKeys.privateKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
			});

			test("rejects request without openid_relying_party in metadata", async (t) => {
				const config = await createHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = await generateSigningKey("ES256");
				const rpId = "https://rp.example.com";
				const jwt = await signEntityStatement(
					{
						iss: rpId,
						sub: rpId,
						aud: HANDLER_ENTITY_ID,
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [rpKeys.publicKey] },
						authority_hints: ["https://ta.example.com"],
						metadata: { federation_entity: { organization_name: "Test" } },
					},
					new SigningEntryFixture(rpKeys.privateKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
			});

			test("calls onRegistrationInvalidation before onRegistration on success", async (t) => {
				const events: string[] = [];
				const { config, fed } = await createFederatedHandlerFixture({
					onRegistrationInvalidation: async (sub) => {
						events.push(`invalidate:${sub}`);
					},
					onRegistration: async (sub) => {
						events.push(`register:${sub}`);
					},
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				t.deepEqual(events, [`invalidate:${LEAF_ID}`, `register:${LEAF_ID}`]);
			});

			test("replaces existing registration state on repeated success", async (t) => {
				const events: string[] = [];
				const registrations = new Map<string, Record<string, unknown>>();
				let secretCounter = 0;
				const { config, fed } = await createFederatedHandlerFixture({
					generateClientSecret: async () => `secret-${++secretCounter}`,
					onRegistrationInvalidation: async (sub) => {
						events.push(`invalidate:${sub}`);
						registrations.delete(sub);
					},
					onRegistration: async (sub, clientMetadata, clientSecret) => {
						events.push(`register:${sub}:${clientSecret ?? "public"}`);
						registrations.set(sub, { ...clientMetadata, clientSecret });
					},
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				for (const suffix of ["one", "two"]) {
					const jwt = await buildRegistrationRequest(
						LEAF_ID,
						HANDLER_ENTITY_ID as string,
						rpKeys.privateKey,
						rpKeys.publicKey as unknown as Record<string, unknown>,
						{
							metadata: {
								openid_relying_party: {
									redirect_uris: [`https://rp.example.com/${suffix}/callback`],
								},
							},
						},
					);
					const res = await handler(
						createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
							method: "POST",
							headers: { "Content-Type": MediaType.EntityStatement },
							body: jwt,
						}),
					);
					t.equal(res.status, 200, suffix);
				}

				t.deepEqual(events, [
					`invalidate:${LEAF_ID}`,
					`register:${LEAF_ID}:secret-1`,
					`invalidate:${LEAF_ID}`,
					`register:${LEAF_ID}:secret-2`,
				]);
				const current = registrations.get(LEAF_ID);
				t.ok(current);
				t.equal(current?.clientSecret, "secret-2");
				t.deepEqual(current?.redirect_uris, ["https://rp.example.com/two/callback"]);
			});

			test("does not call onRegistration when invalidation hook fails", async (t) => {
				let registered = false;
				const { config, fed } = await createFederatedHandlerFixture({
					onRegistrationInvalidation: async () => {
						throw new Error("secret invalidation failure");
					},
					onRegistration: async () => {
						registered = true;
					},
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 500);
				t.false(registered);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, FederationErrorCode.ServerError);
				t.false((body.error_description ?? "").includes("secret invalidation failure"));
			});

			test("returns sanitized server_error when registration hook fails", async (t) => {
				const { config, fed } = await createFederatedHandlerFixture({
					onRegistration: async () => {
						throw new Error("secret registration failure");
					},
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 500);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, FederationErrorCode.ServerError);
				t.false((body.error_description ?? "").includes("secret registration failure"));
			});
		});

		module("oidc / createExplicitRegistrationHandler — trust chain resolution", () => {
			test("resolves chain and sets trust_anchor, authority_hints, exp from chain", async (t) => {
				const fed = await createMockFederation();
				const config = await createHandlerConfig({
					trustAnchors: fed.trustAnchors,
					options: fed.options,
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				const decoded = decodeEntityStatement(await res.text());
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const payload = decoded.value.payload as Record<string, unknown>;
				t.equal(payload.trust_anchor, TA_ID);
				t.deepEqual(payload.authority_hints, [TA_ID]);
				const exp = payload.exp as number;
				const iat = payload.iat as number;
				t.true(exp > iat);
			});

			test("returns 400 when no valid chain can be resolved for RP", async (t) => {
				const fed = await createMockFederation();
				const config = await createHandlerConfig({
					trustAnchors: fed.trustAnchors,
					options: fed.options,
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const unknownRp = "https://unknown-rp.example.com";
				const jwt = await buildRegistrationRequest(
					unknownRp,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
				t.equal(
					((await res.json()) as Record<string, string>).error,
					FederationErrorCode.InvalidTrustChain,
				);
			});

			test("uses trust_chain JWT header when valid and present", async (t) => {
				const fed = await createMockFederation();
				const config = await createHandlerConfig({
					trustAnchors: fed.trustAnchors,
					options: {
						httpClient: async () => {
							throw new Error("discovery fetch should not run for supplied trust_chain");
						},
						engine: testEngine,
					},
				});
				const handler = createExplicitRegistrationHandler(config);
				const jwt = await signEntityStatement(
					{
						iss: LEAF_ID,
						sub: LEAF_ID,
						aud: HANDLER_ENTITY_ID,
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [fed.leafPublicKey as unknown as Record<string, unknown>] },
						...REQUIRED_FIELDS,
					},
					new SigningEntryFixture(fed.leafSigningKey),
					{
						typ: JwtTyp.EntityStatement,
						extraHeaders: {
							trust_chain: [fed.leafEcJwt, fed.taSubStatementForLeaf, fed.taEcJwt],
						},
					},
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				const decoded = decodeEntityStatement(await res.text());
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				t.equal((decoded.value.payload as Record<string, unknown>).trust_anchor, TA_ID);
			});

			test("rejects invalid trust_chain JWT header instead of falling back to discovery", async (t) => {
				const fed = await createMockFederation();
				const config = await createHandlerConfig({
					trustAnchors: fed.trustAnchors,
					options: fed.options,
				});
				const handler = createExplicitRegistrationHandler(config);
				const jwt = await signEntityStatement(
					{
						iss: LEAF_ID,
						sub: LEAF_ID,
						aud: HANDLER_ENTITY_ID,
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [fed.leafPublicKey as unknown as Record<string, unknown>] },
						...REQUIRED_FIELDS,
					},
					new SigningEntryFixture(fed.leafSigningKey),
					{
						typ: JwtTyp.EntityStatement,
						extraHeaders: { trust_chain: [fed.leafEcJwt] },
					},
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, FederationErrorCode.InvalidTrustChain);
				t.ok(body.error_description?.includes("trust_chain validation failed"));
			});

			test("invokes registrationProtocolAdapter.enrichResponseMetadata", async (t) => {
				const fed = await createMockFederation();
				let enrichCalled = false;
				const adapter: RegistrationProtocolAdapter = {
					validateClientMetadata: () => ({ ok: true, value: undefined }),
					enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
						const metadata = responseMetadata[context.clientMetadataType] ?? {};

						enrichCalled = true;
						return {
							...responseMetadata,
							[context.clientMetadataType]: { ...metadata, injected: true },
						};
					},
				};
				const config = await createHandlerConfig({
					trustAnchors: fed.trustAnchors,
					options: fed.options,
					registrationProtocolAdapter: adapter,
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				t.true(enrichCalled);
				const decoded = decodeEntityStatement(await res.text());
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const meta = (decoded.value.payload as Record<string, unknown>).metadata as Record<
					string,
					Record<string, unknown>
				>;
				t.equal(meta.openid_relying_party?.injected, true);
			});

			test("emits client_secret when generateClientSecret hook returns a value", async (t) => {
				const fed = await createMockFederation();
				let capturedClientSecret: string | undefined;
				const config = await createHandlerConfig({
					trustAnchors: fed.trustAnchors,
					options: fed.options,
					generateClientSecret: async () => "secret-abc",
					onRegistration: async (_sub, _metadata, clientSecret) => {
						capturedClientSecret = clientSecret;
					},
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				const decoded = decodeEntityStatement(await res.text());
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const payload = decoded.value.payload as Record<string, unknown>;
				const metadata = payload.metadata as Record<string, unknown>;
				const rpMeta = metadata.openid_relying_party as Record<string, unknown>;
				t.equal(payload.client_secret, undefined);
				t.equal(rpMeta.client_secret, "secret-abc");
				t.equal(capturedClientSecret, "secret-abc");
			});

			test("omits client_secret when hook returns undefined", async (t) => {
				const fed = await createMockFederation();
				const config = await createHandlerConfig({
					trustAnchors: fed.trustAnchors,
					options: fed.options,
					generateClientSecret: async () => undefined,
				});
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await buildRegistrationRequest(
					LEAF_ID,
					HANDLER_ENTITY_ID as string,
					rpKeys.privateKey,
					rpKeys.publicKey as unknown as Record<string, unknown>,
				);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				const decoded = decodeEntityStatement(await res.text());
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const payload = decoded.value.payload as Record<string, unknown>;
				const metadata = payload.metadata as Record<string, unknown>;
				const rpMeta = metadata.openid_relying_party as Record<string, unknown>;
				t.equal(payload.client_secret, undefined);
				t.equal(rpMeta.client_secret, undefined);
			});
		});

		module("oidc / createExplicitRegistrationHandler — peer_trust_chain", () => {
			async function buildPeerHandlerConfig(adapter?: RegistrationProtocolAdapter) {
				const fed = await createMockFederation();
				const overrides: HandlerConfigOverrides = {
					opEntityId: OP_ID,
					trustAnchors: fed.trustAnchors,
					options: fed.options,
					...(adapter ? { registrationProtocolAdapter: adapter } : {}),
				};
				const config = await createHandlerConfig(overrides);
				return { config, fed };
			}

			async function signRpRequest(opts: {
				fed: Awaited<ReturnType<typeof createMockFederation>>;
				rpKeys: { privateKey: JWK; publicKey: JWK };
				peerTrustChain: string[];
				includeRpTrustChain?: boolean;
			}) {
				const { fed, rpKeys, peerTrustChain, includeRpTrustChain = true } = opts;
				const trustChain = includeRpTrustChain
					? [fed.leafEcJwt, fed.taSubStatementForLeaf, fed.taEcJwt]
					: undefined;
				return signEntityStatement(
					{
						iss: LEAF_ID,
						sub: LEAF_ID,
						aud: OP_ID,
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [rpKeys.publicKey as unknown as Record<string, unknown>] },
						...REQUIRED_FIELDS,
					},
					new SigningEntryFixture(rpKeys.privateKey),
					{
						typ: JwtTyp.EntityStatement,
						extraHeaders: {
							...(trustChain ? { trust_chain: trustChain } : {}),
							peer_trust_chain: peerTrustChain,
						},
					},
				);
			}

			test("validates and exposes peer_trust_chain metadata to the adapter", async (t) => {
				let receivedPeerMetadata: Readonly<Record<string, unknown>> | undefined;
				const adapter: RegistrationProtocolAdapter = {
					validateClientMetadata: (_metadata, context) => {
						receivedPeerMetadata = context?.peerResolvedOpMetadata;
						return { ok: true, value: undefined };
					},
				};
				const { config, fed } = await buildPeerHandlerConfig(adapter);
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await signRpRequest({
					fed,
					rpKeys: { privateKey: rpKeys.privateKey, publicKey: rpKeys.publicKey },
					peerTrustChain: [fed.opEcJwt, fed.taSubStatementForOp, fed.taEcJwt],
				});
				const res = await handler(
					createFederationRequest(`${OP_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				t.ok(receivedPeerMetadata, "adapter received peerResolvedOpMetadata");
				t.equal(
					(receivedPeerMetadata as Record<string, unknown>).issuer,
					OP_ID,
					"peer chain resolved metadata has expected issuer",
				);
			});

			test("rejects peer_trust_chain that does not begin at OP", async (t) => {
				const { config, fed } = await buildPeerHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await signRpRequest({
					fed,
					rpKeys: { privateKey: rpKeys.privateKey, publicKey: rpKeys.publicKey },
					peerTrustChain: [fed.leafEcJwt, fed.taSubStatementForLeaf, fed.taEcJwt],
				});
				const res = await handler(
					createFederationRequest(`${OP_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, FederationErrorCode.InvalidTrustChain);
				t.ok(body.error_description?.includes("does not match expected subject"));
			});

			test("rejects peer_trust_chain whose TA differs from RP's trust_chain TA", async (t) => {
				const { config, fed } = await buildPeerHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };

				const { privateKey: otherTaKey, publicKey: otherTaPub } = await generateSigningKey("ES256");
				const otherTaId = "https://other-ta.example.com";
				const now = REG_NOW;
				const otherTaEc = await signEntityStatement(
					{
						iss: otherTaId,
						sub: otherTaId,
						iat: now,
						exp: now + 3600,
						jwks: { keys: [otherTaPub as unknown as Record<string, unknown>] },
					},
					new SigningEntryFixture(otherTaKey),
					{ typ: JwtTyp.EntityStatement },
				);

				const jwt = await signRpRequest({
					fed,
					rpKeys: { privateKey: rpKeys.privateKey, publicKey: rpKeys.publicKey },
					peerTrustChain: [fed.opEcJwt, otherTaEc],
				});
				const res = await handler(
					createFederationRequest(`${OP_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, FederationErrorCode.InvalidTrustChain);
				t.ok(body.error_description?.includes("peer_trust_chain validation failed"));
			});

			test("rejects peer_trust_chain when request body is a Trust Chain (trust-chain+json)", async (t) => {
				const { config, fed } = await buildPeerHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const leafEcWithPeer = await signEntityStatement(
					{
						iss: LEAF_ID,
						sub: LEAF_ID,
						aud: OP_ID,
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [rpKeys.publicKey as unknown as Record<string, unknown>] },
						...REQUIRED_FIELDS,
					},
					new SigningEntryFixture(rpKeys.privateKey),
					{
						typ: JwtTyp.EntityStatement,
						extraHeaders: {
							peer_trust_chain: [fed.opEcJwt, fed.taSubStatementForOp, fed.taEcJwt],
						},
					},
				);
				const chainBody = JSON.stringify([leafEcWithPeer, fed.taSubStatementForLeaf, fed.taEcJwt]);
				const res = await handler(
					createFederationRequest(`${OP_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.TrustChain },
						body: chainBody,
					}),
				);
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, "invalid_request");
				t.ok(body.error_description?.includes("Trust Chain"));
			});

			test("rejects an invalid RP header chain before using its peer chain", async (t) => {
				const { config, fed } = await buildPeerHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };

				const { privateKey: rogueTaKey, publicKey: rogueTaPub } = await generateSigningKey("ES256");
				const rogueTaId = "https://rogue-ta.example.com";
				const rogueTaEc = await signEntityStatement(
					{
						iss: rogueTaId,
						sub: rogueTaId,
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [rogueTaPub as unknown as Record<string, unknown>] },
					},
					new SigningEntryFixture(rogueTaKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const fakeRpChain = [fed.leafEcJwt, rogueTaEc];

				const jwt = await signEntityStatement(
					{
						iss: LEAF_ID,
						sub: LEAF_ID,
						aud: OP_ID,
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [rpKeys.publicKey as unknown as Record<string, unknown>] },
						...REQUIRED_FIELDS,
					},
					new SigningEntryFixture(rpKeys.privateKey),
					{
						typ: JwtTyp.EntityStatement,
						extraHeaders: {
							trust_chain: fakeRpChain,
							peer_trust_chain: [fed.opEcJwt, fed.taSubStatementForOp, fed.taEcJwt],
						},
					},
				);
				const res = await handler(
					createFederationRequest(`${OP_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, FederationErrorCode.InvalidTrustChain);
				t.ok(body.error_description?.includes("trust_chain validation failed"));
			});

			test("rejects peer_trust_chain rooted in a Trust Anchor not in the OP's trust set", async (t) => {
				const { config, fed } = await buildPeerHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };

				const { privateKey: foreignTaKey, publicKey: foreignTaPub } =
					await generateSigningKey("ES256");
				const foreignTaId = "https://foreign-ta.example.com";
				const foreignTaEc = await signEntityStatement(
					{
						iss: foreignTaId,
						sub: foreignTaId,
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [foreignTaPub as unknown as Record<string, unknown>] },
					},
					new SigningEntryFixture(foreignTaKey),
					{ typ: JwtTyp.EntityStatement },
				);

				const jwt = await signEntityStatement(
					{
						iss: LEAF_ID,
						sub: LEAF_ID,
						aud: OP_ID,
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [rpKeys.publicKey as unknown as Record<string, unknown>] },
						...REQUIRED_FIELDS,
					},
					new SigningEntryFixture(rpKeys.privateKey),
					{
						typ: JwtTyp.EntityStatement,
						extraHeaders: {
							trust_chain: [fed.leafEcJwt, fed.taSubStatementForLeaf, fed.taEcJwt],
							peer_trust_chain: [fed.opEcJwt, foreignTaEc],
						},
					},
				);
				const res = await handler(
					createFederationRequest(`${OP_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, FederationErrorCode.InvalidTrustChain);
				t.ok(body.error_description?.includes("peer_trust_chain validation failed"));
			});

			test("rejects an empty peer_trust_chain before invoking the adapter", async (t) => {
				let receivedPeerMetadata: Readonly<Record<string, unknown>> | undefined;
				const adapter: RegistrationProtocolAdapter = {
					validateClientMetadata: (_metadata, context) => {
						receivedPeerMetadata = context?.peerResolvedOpMetadata;
						return { ok: true, value: undefined };
					},
				};
				const { config, fed } = await buildPeerHandlerConfig(adapter);
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await signEntityStatement(
					{
						iss: LEAF_ID,
						sub: LEAF_ID,
						aud: OP_ID,
						iat: REG_NOW,
						exp: REG_NOW + 3600,
						jwks: { keys: [rpKeys.publicKey as unknown as Record<string, unknown>] },
						...REQUIRED_FIELDS,
					},
					new SigningEntryFixture(rpKeys.privateKey),
					{
						typ: JwtTyp.EntityStatement,
						extraHeaders: {
							trust_chain: [fed.leafEcJwt, fed.taSubStatementForLeaf, fed.taEcJwt],
							peer_trust_chain: [],
						},
					},
				);
				const res = await handler(
					createFederationRequest(`${OP_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 400, "an empty array is not a Trust Chain");
				t.equal(receivedPeerMetadata, undefined, "no peer metadata exposed for empty array");
			});

			test("response trust_anchor matches both RP header trust_chain TA and peer_trust_chain TA", async (t) => {
				const { config, fed } = await buildPeerHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const rpKeys = { privateKey: fed.leafSigningKey, publicKey: fed.leafPublicKey };
				const jwt = await signRpRequest({
					fed,
					rpKeys: { privateKey: rpKeys.privateKey, publicKey: rpKeys.publicKey },
					peerTrustChain: [fed.opEcJwt, fed.taSubStatementForOp, fed.taEcJwt],
				});
				const res = await handler(
					createFederationRequest(`${OP_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(res.status, 200);
				const decoded = decodeEntityStatement(await res.text());
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const payload = decoded.value.payload as Record<string, unknown>;
				t.equal(
					payload.trust_anchor,
					TA_ID,
					"response trust_anchor matches the shared TA root of both chains",
				);
			});
		});

		module("oidc / createExplicitRegistrationHandler — body size limits", () => {
			test("body exactly at 64KB boundary is not rejected with 413", async (t) => {
				const config = await createHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const body = "x".repeat(64 * 1024);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body,
					}),
				);
				t.notEqual(res.status, 413);
			});

			test("body 1 byte over 64KB is rejected with 413", async (t) => {
				const config = await createHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const body = "x".repeat(64 * 1024 + 1);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: { "Content-Type": MediaType.EntityStatement },
						body,
					}),
				);
				t.equal(res.status, 413);
				t.equal(((await res.json()) as Record<string, string>).error, "invalid_request");
			});

			test("spoofed Content-Length: 10 with 65KB actual body is rejected with 413", async (t) => {
				const config = await createHandlerConfig();
				const handler = createExplicitRegistrationHandler(config);
				const bigBody = "x".repeat(65 * 1024);
				const res = await handler(
					createFederationRequest(`${HANDLER_ENTITY_ID}/federation_registration`, {
						method: "POST",
						headers: {
							"Content-Type": MediaType.EntityStatement,
							"Content-Length": "10",
						},
						body: bigBody,
					}),
				);
				t.equal(res.status, 413);
			});
		});
	}
};
