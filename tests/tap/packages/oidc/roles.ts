import type { KeyringEntry } from "@oidfed/crypto";
import type QUnit from "qunit";
import {
	decodeEntityStatement,
	FederationErrorCode,
	type HttpClient,
	InternalErrorCode,
	isErr,
	isOk,
	MediaType,
	signEntityStatement,
	stripPrivateFields,
} from "../../../../packages/core/src/index.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import {
	OAuthAuthorizationServerRole,
	OAuthClientRole,
	OAuthResourceRole,
	OidcProviderRole,
	OidcRelyingPartyRole,
} from "../../../../packages/oidc/src/index.js";
import type { RegistrationProtocolAdapter } from "../../../../packages/oidc/src/registration/adapter-types.js";
import { replayStorage } from "../../../storage-fixtures.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureRoleContext,
	generateSigningKey,
	instrumentSigningEntry,
	PurposeBindingsFixture,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { createFederationSigningKey, createMockDiscovery } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("oidc / role composition", () => {
		test("OidcRelyingPartyRole role composition metadata and type", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const signing = new PurposeBindingsFixture({
				requestObjectSigner: new SigningEntryFixture(privateKey),
			});
			const role = new OidcRelyingPartyRole({
				signing,
				metadata: { client_name: "My OIDC RP" },
			});
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: "https://rp.example.com",
					crypto: FixtureCrypto.fromJWK((await generateSigningKey()).privateKey),
				}),
			);
			t.equal(role.type, "openid_relying_party");
			t.equal(role.metadata.client_name, "My OIDC RP");
		});

		test("OidcProviderRole role composition metadata and type", async (t) => {
			const role = new OidcProviderRole({
				registrationPath: "/my-reg",
				metadata: { op_name: "My OIDC OP" },
			});
			await t.rejects(
				(async () =>
					await role.initialize(
						fixtureRoleContext(role, {
							entityId: "https://op.example.com",
							crypto: FixtureCrypto.fromJWK((await generateSigningKey()).privateKey),
						}),
					))(),
				/Trust Anchor/,
			);
		});

		test("automatic-only OP does not publish or mount explicit registration", async (t) => {
			const fed = await createMockFederation();
			const role = new OidcProviderRole({
				registrationPath: false,
				metadata: { client_registration_types_supported: ["automatic"] },
			});
			const ctx = fixtureRoleContext(role, {
				entityId: OP_ID,
				crypto: FixtureCrypto.fromJWK(fed.leafSigningKey),
				trustAnchors: fed.trustAnchors,
			});
			role.initialize(ctx);
			const metadata = { client_registration_types_supported: ["automatic"] };
			role.validateMetadata(metadata, { ...ctx, storage: replayStorage(new MemoryReplayStore()) });
			t.throws(
				() => role.validateMetadata({ ...metadata, federation_registration_endpoint: OP_ID }, ctx),
				/automatic-only/,
			);
			t.equal(role.routes.size, 0);
			t.strictEqual(role.metadata.federation_registration_endpoint, undefined);
			t.throws(
				() =>
					role.validateMetadata(
						{ client_registration_types_supported: ["automatic", "explicit"] },
						ctx,
					),
				/automatic-only/,
			);
			await t.rejects(role.processExplicitRegistration(new Request(OP_ID)), /not mounted/);
		});

		test("OidcProviderRole role composition works with configured trust anchors", async (t) => {
			const fed = await createMockFederation();
			const trustAnchorConfig = fed.trustAnchors.get(TA_ID);
			t.ok(trustAnchorConfig, "fixture exposes TA config");
			if (!trustAnchorConfig) return;
			const trustAnchors = new Map([[TA_ID as string, trustAnchorConfig]]);
			const role = new OidcProviderRole({
				registrationPath: "/my-reg",
				metadata: { op_name: "My OIDC OP" },
			});
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: OP_ID,
					crypto: FixtureCrypto.fromJWK(fed.leafSigningKey),
					trustAnchors,
					options: fed.options,
				}),
			);
			t.equal(role.type, "openid_provider");
			t.equal(role.metadata.op_name, "My OIDC OP");
			t.ok(role.routes?.has("/my-reg"), "routes must map custom registration path");
		});

		test("OAuthClientRole role composition metadata and type", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const signing = new PurposeBindingsFixture({
				requestObjectSigner: new SigningEntryFixture(privateKey),
			});
			const role = new OAuthClientRole({
				signing,
				metadata: { client_name: "My OAuth Client" },
			});
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: "https://rp.example.com",
					crypto: FixtureCrypto.fromJWK((await generateSigningKey()).privateKey),
				}),
			);
			t.equal(role.type, "oauth_client");
			t.equal(role.metadata.client_name, "My OAuth Client");
		});

		test("OAuthAuthorizationServerRole role composition metadata and type", async (t) => {
			const role = new OAuthAuthorizationServerRole({
				registrationPath: "/oauth-reg",
				metadata: { auth_server_name: "My AS" },
			});
			await t.rejects(
				(async () =>
					await role.initialize(
						fixtureRoleContext(role, {
							entityId: "https://op.example.com",
							crypto: FixtureCrypto.fromJWK((await generateSigningKey()).privateKey),
						}),
					))(),
				/Trust Anchor/,
			);
		});

		test("OAuthAuthorizationServerRole role composition with all config options", async (t) => {
			const fed = await createMockFederation();
			const adapter: RegistrationProtocolAdapter = {
				validateClientMetadata: () => ({ ok: true, value: undefined }),
			};
			const role = new OAuthAuthorizationServerRole({
				registrationPath: "/oauth-reg",
				metadata: { auth_server_name: "My AS" },
				trustAnchors: fed.trustAnchors,
				registrationResponseTtlSeconds: 3600,
				registrationProtocolAdapter: adapter,
				generateClientSecret: async () => "secret",
				onRegistrationInvalidation: async () => {},
			});
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: OP_ID,
					crypto: FixtureCrypto.fromJWK(fed.leafSigningKey),
					options: fed.options,
				}),
			);
			t.equal(role.type, "oauth_authorization_server");
			t.equal(role.metadata.auth_server_name, "My AS");
			t.ok(role.routes?.has("/oauth-reg"));
		});

		test("OAuthResourceRole role composition metadata and type", async (t) => {
			const { publicKey } = await generateSigningKey("ES256");
			const jwks = { keys: [publicKey] };
			const role = new OAuthResourceRole({
				metadata: { resource_name: "My Resource" },
				jwks,
			});
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: "https://rs.example.com",
					crypto: FixtureCrypto.fromJWK((await generateSigningKey()).privateKey),
				}),
			);
			t.equal(role.type, "oauth_resource");
			t.equal(role.metadata.resource_name, "My Resource");
			t.deepEqual(role.metadata.jwks, jwks);
		});

		test("OidcRelyingPartyRole and OAuthClientRole createAuthorizationRequest", async (t) => {
			const fed = await createMockFederation({ includeOAuthClient: true });
			const privateKey = fed.leafProtocolSigningKey;
			const signing = new PurposeBindingsFixture({
				requestObjectSigner: new SigningEntryFixture(privateKey),
			});
			const role = new OidcRelyingPartyRole({
				signing,
				metadata: {
					client_name: "My OIDC RP",
					redirect_uris: ["https://rp.example.com/callback"],
					response_types: ["code"],
					client_registration_types: ["automatic"],
					jwks: { keys: [stripPrivateFields(privateKey)] },
				},
			});
			const oauthRole = new OAuthClientRole({
				signing,
				metadata: {
					client_name: "My OAuth Client",
					redirect_uris: ["https://rp.example.com/callback"],
					response_types: ["code"],
					client_registration_types: ["automatic"],
					jwks: { keys: [stripPrivateFields(privateKey)] },
				},
			});

			const discovery = await createMockDiscovery(OP_ID, fed);

			const context = {
				entityId: LEAF_ID,
				crypto: FixtureCrypto.fromJWK(fed.leafSigningKey),
				options: fed.options,
				authorityHints: [TA_ID],
			};

			await role.initialize(fixtureRoleContext(role, context));
			await oauthRole.initialize(fixtureRoleContext(oauthRole, context));

			const authzParams = {
				redirect_uri: "https://rp.example.com/callback",
				scope: "openid",
				response_type: "code",
			};

			const result1 = await role.createAuthorizationRequest(
				discovery,
				authzParams,
				fed.trustAnchors,
			);
			t.true(isOk(result1));

			const result2 = await oauthRole.createAuthorizationRequest(
				discovery,
				authzParams,
				fed.trustAnchors,
			);
			t.true(isOk(result2));
		});

		test("OidcRelyingPartyRole stops automatic registration when discovery fails", async (t) => {
			const { privateKey, publicKey } = await generateSigningKey("ES256");
			const federationKey = await generateSigningKey("ES256");
			const signing = new PurposeBindingsFixture({
				requestObjectSigner: new SigningEntryFixture(privateKey),
			});
			const role = new OidcRelyingPartyRole({
				signing,
				metadata: {
					redirect_uris: ["https://rp.example.com/callback"],
					response_types: ["code"],
					client_registration_types: ["automatic"],
					jwks: { keys: [publicKey] },
				},
			});

			const attemptedUrls: string[] = [];
			const httpClient: HttpClient = async (input) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				attemptedUrls.push(url);
				return new Response("Not Found", { status: 404 });
			};
			const fed = await createMockFederation();
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: LEAF_ID,
					crypto: new FixtureCrypto(createFederationSigningKey(federationKey.privateKey)),
					authorityHints: [TA_ID],
					trustAnchors: fed.trustAnchors,
					options: { engine: testEngine, httpClient },
				}),
			);

			const result = await role.automaticallyRegister({
				opEntityId: OP_ID,
				redirect_uri: "https://rp.example.com/callback",
				scope: "openid",
				requestDelivery: "par",
			});
			t.true(isErr(result));
			t.false(attemptedUrls.some((url) => url === `${OP_ID}/request`));
		});
	});

	module("oidc / automatic registration integration logging", () => {
		test("provider callback failures name the integration and preserve exceptions or rejection", async (t) => {
			const fed = await createMockFederation();
			const leaf = decodeEntityStatement(fed.leafEcJwt);
			if (!leaf.ok) throw new Error("fixture");
			const rp = new OidcRelyingPartyRole({
				signing: new PurposeBindingsFixture({
					requestObjectSigner: new SigningEntryFixture(fed.leafProtocolSigningKey),
				}),
				metadata: leaf.value.payload.metadata?.openid_relying_party,
			});
			await rp.initialize(
				fixtureRoleContext(rp, {
					entityId: LEAF_ID,
					authorityHints: [TA_ID],
					trustAnchors: fed.trustAnchors,
					crypto: FixtureCrypto.fromJWK(fed.leafSigningKey),
					options: fed.options,
				}),
			);
			const request = await rp.automaticallyRegister({
				opEntityId: OP_ID,
				redirect_uri: `${LEAF_ID}/callback`,
				scope: "openid",
			});
			if (!request.ok) throw new Error(JSON.stringify(request));
			for (const failure of ["validate", "reject", "persist", "none"] as const)
				for (const throwingLogger of [false, true]) {
					const original = new Error("private-callback-error");
					const messages: [string, unknown[]][] = [];
					const calls: string[] = [];
					const record =
						(level: string) =>
						(...args: unknown[]) => {
							messages.push([level, args]);
							if (throwingLogger) throw new Error("Logger failed");
						};
					const provider = new OidcProviderRole({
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
						},
						onRegistration: async () => {
							calls.push("persist");
							if (failure === "persist") throw original;
						},
					});
					await provider.initialize(
						fixtureRoleContext(provider, {
							storage: replayStorage(new MemoryReplayStore({ engine: testEngine })),
							entityId: OP_ID,
							trustAnchors: fed.trustAnchors,
							crypto: FixtureCrypto.fromJWK(fed.opSigningKey),
							options: {
								...fed.options,
								logger: {
									debug() {},
									info() {},
									warn() {},
									error() {
										throw new Error("Must use the operation logger");
									},
								},
							},
						}),
					);
					const run = () =>
						provider.processAutomaticRegistration(request.value.requestObjectJwt, {
							logger: {
								debug: record("debug"),
								info: record("info"),
								warn: record("warn"),
								error: record("error"),
							},
						});
					if (failure === "validate" || failure === "persist")
						await t.rejects(run(), (error: unknown) => error === original);
					else t.equal((await run()).ok, failure === "none");
					const expected = {
						validate: "RP metadata validation failed in registrationProtocolAdapter",
						reject: "RP metadata was rejected by registrationProtocolAdapter",
						persist: "Automatic Client Registration failed in onRegistration",
						none: "Automatic Client Registration completed",
					}[failure];
					t.true(
						messages.some(
							([level, args]) =>
								level === (failure === "none" ? "info" : failure === "reject" ? "warn" : "error") &&
								args[0] === expected,
						),
					);
					t.equal(
						messages.filter(([, args]) => args[0] === "Automatic Client Registration completed")
							.length,
						failure === "none" ? 1 : 0,
					);
					t.deepEqual(
						calls,
						failure === "none" || failure === "persist" ? ["validate", "persist"] : ["validate"],
					);
					t.true(messages.every(([, args]) => args.length === 1));
					t.false(JSON.stringify(messages).includes("private-"));
				}
		});
	});

	module("oidc / role operation context", () => {
		test("rejects policy-rebound OP issuers before Request Object signing or registration POSTs", async (t) => {
			const fed = await createMockFederation();
			const superior = decodeEntityStatement(fed.taSubStatementForOp);
			const leaf = decodeEntityStatement(fed.leafEcJwt);
			if (!superior.ok || !leaf.ok) throw new Error("Invalid fixture statements");
			const bad = await signEntityStatement(
				{
					...superior.value.payload,
					metadata_policy: { openid_provider: { issuer: { value: "https://other.example" } } },
				},
				new SigningEntryFixture(fed.taSigningKey),
			);
			let hostilePolicy = true;
			let posts = 0;
			const httpClient: HttpClient = async (input, init) => {
				const method = init?.method ?? (input instanceof Request ? input.method : "GET");
				if (method.toUpperCase() === "POST") {
					posts++;
					return new Response("", { status: 400 });
				}
				const url = new URL(
					typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
				);
				if (hostilePolicy && url.origin === TA_ID && url.searchParams.get("sub") === OP_ID)
					return new Response(bad, { headers: { "content-type": MediaType.EntityStatement } });
				return fed.httpClient(input, init);
			};
			const protocolSigner = new SigningEntryFixture(fed.leafProtocolSigningKey);
			let requestObjectSignatures = 0;
			const signer: KeyringEntry = instrumentSigningEntry(protocolSigner, (...args) => {
				requestObjectSignatures++;
				return protocolSigner.signJwt(...args);
			});
			const role = new OidcRelyingPartyRole({
				signing: new PurposeBindingsFixture({ requestObjectSigner: signer }),
				metadata: leaf.value.payload.metadata?.openid_relying_party,
			});
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: LEAF_ID,
					authorityHints: [TA_ID],
					trustAnchors: fed.trustAnchors,
					crypto: FixtureCrypto.fromJWK(fed.leafSigningKey),
					options: { ...fed.options, httpClient },
				}),
			);
			const params = {
				opEntityId: OP_ID,
				redirect_uri: "https://rp.example.com/callback",
				scope: "openid",
			};
			t.false((await role.automaticallyRegister(params)).ok);
			t.equal(posts, 0, "automatic registration rejects before any POST");
			t.false((await role.explicitlyRegister(OP_ID)).ok);
			t.equal(requestObjectSignatures, 0);
			t.equal(posts, 0, "explicit registration rejects before any POST");
			hostilePolicy = false;
			const valid = await role.automaticallyRegister(params);
			t.true(valid.ok, JSON.stringify(valid));
			t.equal(
				requestObjectSignatures,
				1,
				"the same configuration signs when the issuer remains bound",
			);
			const explicit = await role.explicitlyRegister(OP_ID);
			t.false(explicit.ok, "the mock registration endpoint returns HTTP 400");
			if (!explicit.ok) {
				t.equal(explicit.error.code, InternalErrorCode.Network);
				t.ok(explicit.error.description.includes("HTTP 400"), explicit.error.description);
			}
			t.equal(posts, 1, "the observer counts the actual explicit-registration Request POST");
			t.equal(requestObjectSignatures, 1, "explicit registration does not sign a Request Object");
			await httpClient(`${OP_ID}/federation_registration`, { method: "post" });
			t.equal(posts, 2, "the observer also counts POSTs supplied through init.method");
		});
		test("honors authorization overrides while retaining host HTTP and clock options", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			let fetches = 0;
			const now = Math.floor(Date.now() / 1000) - 10;
			const role = new OidcRelyingPartyRole({
				signing: new PurposeBindingsFixture({
					requestObjectSigner: new SigningEntryFixture(fed.leafProtocolSigningKey),
				}),
				includePeerTrustChain: true,
				metadata: { jwks: { keys: [fed.leafProtocolPublicKey] } },
			});
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: LEAF_ID,
					crypto: FixtureCrypto.fromJWK(fed.leafSigningKey),
					authorityHints: [TA_ID],
					options: {
						...fed.options,
						clock: { now: () => now },
						httpClient: async (...args) => {
							fetches++;
							return fed.httpClient(...args);
						},
					},
				}),
			);
			const params = { redirect_uri: `${LEAF_ID}/callback`, response_type: "code" };
			const result = await role.createAuthorizationRequest(discovery, params, fed.trustAnchors, {
				requestDelivery: "request_uri",
				requestUri: `${LEAF_ID}/request.jwt`,
				requestObjectTtlSeconds: 42,
				includePeerTrustChain: false,
			});
			t.true(result.ok, JSON.stringify(result));
			t.true(fetches > 0, "partial overrides preserve the host HTTP client");
			if (!result.ok) return;
			t.equal(result.value.delivery, "request_uri");
			if (result.value.delivery === "request_uri")
				t.equal(result.value.requestUri, `${LEAF_ID}/request.jwt`);
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (decoded.ok) {
				t.equal(decoded.value.payload.iat, now);
				t.equal(decoded.value.payload.exp! - decoded.value.payload.iat!, 42);
				t.strictEqual(decoded.value.header.peer_trust_chain, undefined);
			}
			const provider = new OidcProviderRole({});
			await provider.initialize(
				fixtureRoleContext(provider, {
					storage: replayStorage(new MemoryReplayStore({ engine: testEngine })),
					entityId: OP_ID,
					crypto: FixtureCrypto.fromJWK(fed.opSigningKey),
					trustAnchors: fed.trustAnchors,
					options: fed.options,
				}),
			);
			t.true(
				(
					await provider.processAutomaticRegistration(result.value.requestObjectJwt, {
						clockSkewSeconds: 60,
					})
				).ok,
				"provider partial options preserve host discovery settings",
			);
		});
		test("uses detached composed RP and OAuth client metadata for requests", async (t) => {
			const fed = await createMockFederation({ includeOAuthClient: true });
			const discovery = await createMockDiscovery(OP_ID, fed);
			for (const Role of [OidcRelyingPartyRole, OAuthClientRole]) {
				const role = new Role({
					signing: new PurposeBindingsFixture({
						requestObjectSigner: new SigningEntryFixture(fed.leafProtocolSigningKey),
					}),
				});
				await role.initialize(
					fixtureRoleContext(role, {
						entityId: LEAF_ID,
						crypto: FixtureCrypto.fromJWK(fed.leafSigningKey),
						authorityHints: [TA_ID],
						options: fed.options,
					}),
				);
				const composed = { jwks: { keys: [structuredClone(fed.leafProtocolPublicKey)] } };
				role.validateMetadata(composed);
				composed.jwks.keys.length = 0;
				const result = await role.createAuthorizationRequest(
					discovery,
					{ redirect_uri: `${LEAF_ID}/callback`, response_type: "code" },
					fed.trustAnchors,
				);
				t.true(result.ok, JSON.stringify(result));
			}
		});
		test("stateful roles reject a second host without changing their first owner", async (t) => {
			const fed = await createMockFederation();
			const signing = new PurposeBindingsFixture({
				requestObjectSigner: new SigningEntryFixture(fed.leafProtocolSigningKey),
			});
			const context = {
				entityId: LEAF_ID,
				crypto: FixtureCrypto.fromJWK(fed.leafSigningKey),
				authorityHints: [TA_ID],
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			};
			const rp = new OidcRelyingPartyRole({ signing });
			for (const role of [
				rp,
				new OAuthClientRole({ signing }),
				new OidcProviderRole({}),
				new OAuthAuthorizationServerRole({}),
			]) {
				await role.initialize(fixtureRoleContext(role, context));
				await role.initialize(fixtureRoleContext(role, context));
				await t.rejects(
					(async () =>
						await role.initialize(
							fixtureRoleContext(role, { ...context, entityId: "https://another.example" }),
						))(),
					/separate.*instance/,
				);
			}
			const jwt = await rp.createClientAssertion(OP_ID);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (decoded.ok) t.equal(decoded.value.payload.iss, LEAF_ID);
			const assigned = decodeEntityStatement(
				await rp.createClientAssertion(OP_ID, { clientId: "assigned-id" }),
			);
			t.true(assigned.ok);
			if (assigned.ok) {
				t.equal(assigned.value.payload.iss, "assigned-id");
				t.equal(assigned.value.payload.sub, "assigned-id");
				t.equal(assigned.value.payload.aud, OP_ID);
			}
		});
	});
};
