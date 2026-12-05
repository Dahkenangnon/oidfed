import { createFederationRequest } from "@oidfed/core";
import type { KeyringEntry } from "@oidfed/crypto";
import type QUnit from "qunit";
import * as CoreVerify from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	FederationErrorCode,
	type HttpClient,
	InternalErrorCode,
	type JWK,
	JwtTyp,
	MediaType,
	signEntityStatement,
	validateTrustChain,
} from "../../../../packages/core/src/index.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import type * as OidcPublic from "../../../../packages/oidc/src/index.js";
import {
	OAuthAuthorizationServerRole,
	OAuthClientRole,
	OAuthResourceRole,
	OidcProviderRole,
	OidcRelyingPartyRole,
} from "../../../../packages/oidc/src/index.js";
import { automaticRegistration } from "../../../../packages/oidc/src/registration/automatic-client.js";
import { processAutomaticRegistration } from "../../../../packages/oidc/src/registration/automatic-server.js";
import { RequestObjectTyp } from "../../../../packages/oidc/src/registration/constants.js";
import { explicitRegistration } from "../../../../packages/oidc/src/registration/explicit-client.js";
import { processExplicitRegistration } from "../../../../packages/oidc/src/registration/explicit-server.js";
import { OpenIDRelyingPartyRegistrationResponseMetadataSchema } from "../../../../packages/oidc/src/schemas/metadata.js";
import { replayStorage } from "../../../storage-fixtures.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import { signProtocolFixture } from "../../fixtures/protocol-jwt.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	fixtureRoleContext,
	generateSigningKey,
	instrumentSigningEntry,
	PurposeBindingsFixture,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { trustChainPaths } from "../../fixtures/trust-chain-paths.js";
import {
	createDualAnchorRegistrationFixture,
	createMockDiscovery,
	type RpConfig,
	validProviderMetadata,
} from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("oidc / protocol metadata boundaries", () => {
		test("role parsers distinguish effective metadata from partial publications", (t) => {
			for (const Role of [
				OidcRelyingPartyRole,
				OidcProviderRole,
				OAuthAuthorizationServerRole,
				OAuthClientRole,
			]) {
				t.true(Role.parsePublicationMetadata({}).success, Role.name);
				t.false(Role.parseMetadata({}).success, Role.name);
			}
			t.true(OAuthResourceRole.parseMetadata({ organization_name: "Example" }).success);
			t.false(OAuthResourceRole.parseMetadata({}, { profile: "rfc9728" }).success);
			t.true(
				OAuthResourceRole.parseMetadata(
					{ resource: "https://resource.example?tenant=one" },
					{ profile: "rfc9728" },
				).success,
			);
			for (const resource of ["http://resource.example", "https://resource.example#", "not a URL"])
				t.false(OAuthResourceRole.parseMetadata({ resource }).success, resource);
			t.false(
				OAuthResourceRole.parseMetadata({ resource_signing_alg_values_supported: ["none"] })
					.success,
			);
			t.true(OAuthResourceRole.parsePublicationMetadata({}).success);
			const partialNative = {
				redirect_uris: ["com.example:/callback"],
				response_types: ["id_token"],
			};
			t.true(OidcRelyingPartyRole.parsePublicationMetadata(partialNative).success);
			t.true(
				OidcRelyingPartyRole.parseMetadata({
					...partialNative,
					application_type: "native",
					grant_types: ["implicit"],
				}).success,
			);
		});

		test("publication can defer a required capability and effective RP relationships are enforced", (t) => {
			t.true(
				OidcProviderRole.parsePublicationMetadata({
					id_token_signing_alg_values_supported: ["ES256"],
				}).success,
			);
			t.false(
				OidcProviderRole.parseMetadata({
					...validProviderMetadata,
					id_token_signing_alg_values_supported: ["ES256"],
				}).success,
			);
			const base = { redirect_uris: [`${LEAF_ID}/callback`] };
			for (const [plural, singular, values, choice] of [
				["subject_types_supported", "subject_type", ["pairwise"], "public"],
				[
					"id_token_signing_alg_values_supported",
					"id_token_signed_response_alg",
					["ES256"],
					"RS256",
				],
				[
					"token_endpoint_auth_methods_supported",
					"token_endpoint_auth_method",
					["private_key_jwt"],
					"none",
				],
				[
					"authorization_signing_alg_values_supported",
					"authorization_signed_response_alg",
					["ES256"],
					"RS256",
				],
				[
					"introspection_signing_alg_values_supported",
					"introspection_signed_response_alg",
					["ES256"],
					"RS256",
				],
			] as const) {
				t.false(
					OidcRelyingPartyRole.parseMetadata({ ...base, [plural]: [...values], [singular]: choice })
						.success,
					plural,
				);
				t.true(
					OidcRelyingPartyRole.parseMetadata({
						...base,
						[plural]: [...values],
						[singular]: values[0],
					}).success,
					plural,
				);
			}
			t.false(
				OidcRelyingPartyRole.parseMetadata({ ...base, id_token_encrypted_response_enc: "A256GCM" })
					.success,
			);
			t.true(
				OidcRelyingPartyRole.parsePublicationMetadata({
					id_token_encrypted_response_enc: "A256GCM",
				}).success,
			);
			t.false(
				OidcRelyingPartyRole.parseMetadata({
					...base,
					grant_types: ["implicit"],
					response_types: ["code"],
				}).success,
			);
			t.true(
				OidcRelyingPartyRole.parseMetadata({
					grant_types: ["urn:openid:params:grant-type:ciba"],
					response_types: [],
					backchannel_token_delivery_mode: "poll",
				}).success,
			);
			t.false(
				OAuthClientRole.parseMetadata({ ...base, token_endpoint_auth_method: "tls_client_auth" })
					.success,
			);
			t.true(
				OAuthClientRole.parseMetadata({
					...base,
					token_endpoint_auth_method: "tls_client_auth",
					tls_client_auth_subject_dn: "CN=client",
				}).success,
			);
			const response = { ...base, client_id: LEAF_ID, subject_types_supported: ["public"] };
			t.false(
				OpenIDRelyingPartyRegistrationResponseMetadataSchema.safeParse(response).success,
				"RP choices are inputs only",
			);
			const jwks = { keys: [{ kty: "RSA", alg: "RS256" }], future: { retained: true } };
			const parsed = OAuthClientRole.parseMetadata({ ...base, jwks });
			t.true(parsed.success);
			if (parsed.success) t.deepEqual(parsed.data.jwks, jwks);
		});

		test("URL and CIBA requirements follow the metadata field's own rules", (t) => {
			t.true(
				OidcProviderRole.parseMetadata({
					...validProviderMetadata,
					userinfo_endpoint: `${OP_ID}/userinfo#view`,
					check_session_iframe: `${OP_ID}/session#frame`,
					end_session_endpoint: `${OP_ID}/logout#view`,
				}).success,
			);
			const base = { redirect_uris: [`${LEAF_ID}/callback`] };
			t.true(
				OidcRelyingPartyRole.parseMetadata({ ...base, initiate_login_uri: `${LEAF_ID}/login#view` })
					.success,
			);
			t.false(
				OidcRelyingPartyRole.parseMetadata({
					...base,
					initiate_login_uri: `http://rp.example/login`,
				}).success,
			);
			t.true(
				OidcRelyingPartyRole.parsePublicationMetadata({ backchannel_token_delivery_mode: "ping" })
					.success,
			);
			const ciba = {
				grant_types: ["urn:openid:params:grant-type:ciba"],
				response_types: [],
				backchannel_token_delivery_mode: "ping",
				backchannel_client_notification_endpoint: `${LEAF_ID}/notify`,
			};
			t.true(OidcRelyingPartyRole.parseMetadata(ciba).success);
			for (const patch of [
				{ backchannel_token_delivery_mode: undefined },
				{ backchannel_token_delivery_mode: "unknown" },
				{ backchannel_client_notification_endpoint: undefined },
				{ backchannel_client_notification_endpoint: `http://rp.example/notify` },
			])
				t.false(
					OidcRelyingPartyRole.parseMetadata({ ...ciba, ...patch }).success,
					JSON.stringify(patch),
				);
			t.true(
				OidcRelyingPartyRole.parseMetadata({
					grant_types: [],
					response_types: [],
					backchannel_token_delivery_mode: "push",
					backchannel_client_notification_endpoint: `${LEAF_ID}/notify`,
				}).success,
			);
		});

		test("known extension fields are checked while unknown metadata and extension values survive", (t) => {
			const extension = { nested: ["retained", { future: true }] };
			const metadata = {
				...validProviderMetadata,
				future_extension: extension,
				client_registration_types_supported: ["automatic", "urn:example:registration"],
				require_signed_request_object: true,
				require_pushed_authorization_requests: true,
				authorization_details_types_supported: ["openid_credential"],
				mtls_endpoint_aliases: {
					token_endpoint: `${OP_ID}/mtls/token`,
					future: { retained: true },
				},
				introspection_signing_alg_values_supported: ["RS256"],
				check_session_iframe: `${OP_ID}/session`,
			};
			const parsed = OidcProviderRole.parseMetadata(metadata);
			t.true(parsed.success);
			if (parsed.success) {
				t.deepEqual(parsed.data.future_extension, extension);
				t.deepEqual(parsed.data, metadata);
			}
			for (const patch of [
				{ require_signed_request_object: 1 },
				{ require_pushed_authorization_requests: "true" },
				{ authorization_details_types_supported: 42 },
				{ mtls_endpoint_aliases: { token_endpoint: 17 } },
				{ introspection_signing_alg_values_supported: ["none"] },
				{ check_session_iframe: false },
				{ authorization_endpoint: "http://op.example/auth" },
				{ token_endpoint: 17 },
			])
				t.false(
					OidcProviderRole.parseMetadata({ ...metadata, ...patch }).success,
					JSON.stringify(patch),
				);
			for (const Role of [OidcRelyingPartyRole, OAuthClientRole]) {
				const client = {
					redirect_uris: [`${LEAF_ID}/callback`],
					software_statement: "signed-software-statement",
					future_extension: extension,
					dpop_bound_access_tokens: true,
				};
				t.true(Role.parseMetadata(client).success);
				for (const patch of [
					{ software_statement: 1 },
					{ dpop_bound_access_tokens: "true" },
					{ frontchannel_logout_uri: 42 },
					{ authorization_details_types: 17 },
				])
					t.false(
						Role.parsePublicationMetadata({ ...client, ...patch }).success,
						`${Role.name}: ${JSON.stringify(patch)}`,
					);
				for (const field of [
					"registration_access_token",
					"registration_client_uri",
					"client_secret",
					"client_id",
				])
					t.false(
						Role.parsePublicationMetadata({ ...client, [field]: "response-only" }).success,
						field,
					);
			}
		});

		test("malformed effective OP metadata stops both registration flows before signing or POSTs", async (t) => {
			for (const patch of [
				{ response_types_supported: 42 },
				{ subject_types_supported: undefined },
				{ id_token_signing_alg_values_supported: undefined },
				{ authorization_endpoint: "http://op.example/auth" },
			]) {
				const metadata = {
					...validProviderMetadata,
					client_registration_types_supported: ["automatic", "explicit"],
					federation_registration_endpoint: `${OP_ID}/federation_registration`,
					...patch,
				};
				const f = await createMockFederation({ opMetadata: { openid_provider: metadata } });
				const discovery = await createMockDiscovery(OP_ID, f);
				t.true(
					(
						await validateTrustChain(
							[f.opEcJwt, f.taSubStatementForOp, f.taEcJwt],
							f.trustAnchors,
							f.options,
						)
					).valid,
					"generic federation validation does not replace protocol validation",
				);
				let signatures = 0,
					posts = 0;
				const counted = (key: JWK): KeyringEntry => {
					const signer = new SigningEntryFixture(key);
					return instrumentSigningEntry(signer, (...args) => {
						signatures++;
						return signer.signJwt(...args);
					});
				};
				const config: RpConfig = fixtureHostConfig({
					entityId: LEAF_ID,
					authorityHints: [TA_ID],
					crypto: new FixtureCrypto({
						signer: counted(f.leafSigningKey),
						publicJwk: f.leafPublicKey,
					}),
					signing: new PurposeBindingsFixture({
						requestObjectSigner: counted(f.leafProtocolSigningKey),
					}),
					metadata: {
						openid_relying_party: {
							redirect_uris: [`${LEAF_ID}/callback`],
							jwks: { keys: [f.leafProtocolPublicKey] },
						},
					},
				});
				const options = {
					...f.options,
					httpClient: (async (input, init) => {
						if ((init?.method ?? (input instanceof Request ? input.method : "GET")) === "POST")
							posts++;
						return f.httpClient(input, init);
					}) as HttpClient,
				};
				for (const result of [
					await automaticRegistration(
						discovery,
						config,
						{ response_type: "code" },
						f.trustAnchors,
						options,
					),
					await explicitRegistration(discovery, config, f.trustAnchors, options),
				]) {
					t.false(result.ok, JSON.stringify(patch));
					if (!result.ok) t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
				}
				t.equal(signatures, 0);
				t.equal(posts, 0);
			}
		});

		test("a Superior can complete missing OP requirements through metadata or policy before use", async (t) => {
			for (const mode of ["metadata", "metadata_policy"] as const) {
				const f = await createMockFederation({
					opMetadata: {
						openid_provider: { issuer: OP_ID, client_registration_types_supported: ["automatic"] },
					},
				});
				const superior = decodeEntityStatement(f.taSubStatementForOp);
				if (!superior.ok) throw new Error("fixture");
				const completion = Object.fromEntries(
					Object.entries(validProviderMetadata)
						.filter(([key]) => key !== "issuer")
						.map(([key, value]) => [key, mode === "metadata_policy" ? { value } : value]),
				);
				const statement = await signEntityStatement(
					{ ...superior.value.payload, [mode]: { openid_provider: completion } },
					new SigningEntryFixture(f.taSigningKey),
				);
				const httpClient: HttpClient = async (input, init) => {
					const url = new URL(input instanceof Request ? input.url : String(input));
					if (url.origin === TA_ID && url.searchParams.get("sub") === OP_ID)
						return new Response(statement, {
							headers: { "content-type": MediaType.EntityStatement },
						});
					return f.httpClient(input, init);
				};
				const role = new OidcRelyingPartyRole({
					signing: new PurposeBindingsFixture({
						requestObjectSigner: new SigningEntryFixture(f.leafProtocolSigningKey),
					}),
					metadata: {
						redirect_uris: [`${LEAF_ID}/callback`],
						jwks: { keys: [f.leafProtocolPublicKey] },
					},
				});
				await role.initialize(
					fixtureRoleContext(role, {
						entityId: LEAF_ID,
						authorityHints: [TA_ID],
						trustAnchors: f.trustAnchors,
						crypto: FixtureCrypto.fromJWK(f.leafSigningKey),
						options: { engine: testEngine, httpClient },
					}),
				);
				const result = await role.automaticallyRegister({
					opEntityId: OP_ID,
					redirect_uri: `${LEAF_ID}/callback`,
				});
				t.true(result.ok, JSON.stringify(result));
			}
		});

		test("explicit registration checks peer metadata against the local provider role", async (t) => {
			const valid = {
				issuer: OP_ID,
				authorization_endpoint: `${OP_ID}/authorize`,
				token_endpoint: `${OP_ID}/token`,
				response_types_supported: ["code"],
				client_registration_types_supported: ["explicit"],
				federation_registration_endpoint: `${OP_ID}/registration`,
			};
			for (const malformed of [false, true]) {
				const f = await createMockFederation({
					includeOAuthClient: true,
					opMetadata: {
						oauth_authorization_server: {
							...valid,
							...(malformed ? { response_types_supported: 42 } : {}),
						},
					},
				});
				const leaf = decodeEntityStatement(f.leafEcJwt);
				if (!leaf.ok) throw new Error("fixture");
				const request = await signEntityStatement(
					{ ...leaf.value.payload, aud: OP_ID },
					new SigningEntryFixture(f.leafSigningKey),
					{
						extraHeaders: {
							trust_chain: [f.leafEcJwt, f.taSubStatementForLeaf, f.taEcJwt],
							peer_trust_chain: [f.opEcJwt, f.taSubStatementForOp, f.taEcJwt],
						},
					},
				);
				for (const Role of [OAuthAuthorizationServerRole, OidcProviderRole]) {
					const role = new Role({ metadata: valid });
					await role.initialize(
						fixtureRoleContext(role, {
							entityId: OP_ID,
							crypto: FixtureCrypto.fromJWK(f.opSigningKey),
							trustAnchors: f.trustAnchors,
							options: f.options,
						}),
					);
					const res = await role.routes.get("/registration")!(
						createFederationRequest(`${OP_ID}/registration`, {
							method: "POST",
							headers: { "content-type": MediaType.EntityStatement },
							body: request,
						}),
					);
					t.equal(
						res.status,
						Role === OAuthAuthorizationServerRole && !malformed ? 200 : 400,
						`${Role.name}: ${malformed}: ${await res.clone().text()}`,
					);
				}
			}
		});

		test("the OP fixture serves keys that can sign with every advertised ID Token algorithm", async (t) => {
			const f = await createMockFederation();
			const ec = decodeEntityStatement(f.opEcJwt);
			if (!ec.ok) throw new Error("fixture");
			const metadata = ec.value.payload.metadata!.openid_provider!;
			const response = await f.httpClient(metadata.jwks_uri as string);
			t.equal(response.status, 200);
			const keys = (await response.json()) as { keys: JWK[] };
			for (const alg of metadata.id_token_signing_alg_values_supported as string[]) {
				const key = f.opProtocolSigningKeys.find((key) => key.alg === alg)!;
				const jwt = await signEntityStatement(
					{ iss: OP_ID, sub: "test-subject" },
					new SigningEntryFixture(key),
				);
				const checked = await CoreVerify.verifyEntityStatement(
					jwt,
					{ keys: keys.keys },
					{ engine: testEngine },
				);
				t.true(checked.ok, alg);
			}
		});
	});

	test("role-driven discovery selects a conformant alternative while supplied invalid discovery remains an error", async (t) => {
		const f = await createDualAnchorRegistrationFixture(true);
		const role = new OidcRelyingPartyRole({
			signing: f.rpConfig.signing,
			metadata: f.rpConfig.metadata.openid_relying_party,
		});
		await role.initialize(
			fixtureRoleContext(role, {
				entityId: LEAF_ID,
				authorityHints: [f.taB],
				trustAnchors: f.trustAnchors,
				crypto: f.rpConfig.crypto,
				options: { engine: testEngine, httpClient: f.httpClient },
			}),
		);
		const supplied = await role.createAuthorizationRequest(
			f.discovery,
			{ response_type: "code", redirect_uri: `${LEAF_ID}/callback` },
			f.trustAnchors,
		);
		t.false(supplied.ok);
		if (!supplied.ok) t.equal(supplied.error.code, FederationErrorCode.InvalidMetadata);
		const result = await role.automaticallyRegister({
			opEntityId: OP_ID,
			redirect_uri: `${LEAF_ID}/callback`,
		});
		t.true(result.ok, JSON.stringify(result));
		if (result.ok) t.equal(result.value.trustChain.trustAnchorId, f.taB);
	});

	test("required fields supplied by a Superior are checked after resolution for each client and server type", async (t) => {
		const cases = [
			{
				type: "openid_provider",
				Role: OidcProviderRole,
				complete: { ...validProviderMetadata, issuer: LEAF_ID },
			},
			{
				type: "oauth_authorization_server",
				Role: OAuthAuthorizationServerRole,
				complete: {
					issuer: LEAF_ID,
					response_types_supported: ["code"],
					authorization_endpoint: `${LEAF_ID}/authorize`,
					token_endpoint: `${LEAF_ID}/token`,
				},
			},
			{
				type: "openid_relying_party",
				Role: OidcRelyingPartyRole,
				complete: { redirect_uris: [`${LEAF_ID}/callback`] },
			},
			{
				type: "oauth_client",
				Role: OAuthClientRole,
				complete: { redirect_uris: [`${LEAF_ID}/callback`] },
			},
		];
		for (const { type, Role, complete } of cases) {
			const f = await createMockFederation({ leafMetadata: { [type]: {} } });
			t.true(Role.parsePublicationMetadata({}).success);
			t.false(Role.parseMetadata({}).success);
			const superior = decodeEntityStatement(f.taSubStatementForLeaf);
			if (!superior.ok) throw new Error("fixture");
			for (const mode of ["metadata", "metadata_policy"] as const) {
				const supplied =
					mode === "metadata"
						? complete
						: Object.fromEntries(Object.entries(complete).map(([key, value]) => [key, { value }]));
				const ss = await signEntityStatement(
					{ ...superior.value.payload, [mode]: { [type]: supplied } },
					new SigningEntryFixture(f.taSigningKey),
				);
				const result = await validateTrustChain(
					[f.leafEcJwt, ss, f.taEcJwt],
					f.trustAnchors,
					f.options,
				);
				t.true(result.valid, `${type}: ${mode}`);
				if (result.valid)
					t.true(
						Role.parseMetadata(result.chain.resolvedMetadata[type]).success,
						`${type}: ${mode}`,
					);
			}
		}
	});

	module("oidc / injected logging", () => {
		test("registration uses message-only host logging and tolerates sink failures", async (t) => {
			const f = await createMockFederation();
			const leaf = decodeEntityStatement(f.leafEcJwt);
			if (!leaf.ok) throw new Error("fixture");
			const messages: unknown[][] = [];
			const record = (...args: unknown[]) => {
				messages.push(args);
			};
			const logger = { debug: record, info: record, warn: record, error: record };
			const role = new OidcRelyingPartyRole({
				signing: new PurposeBindingsFixture({
					requestObjectSigner: new SigningEntryFixture(f.leafProtocolSigningKey),
				}),
				metadata: leaf.value.payload.metadata?.openid_relying_party,
			});
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: LEAF_ID,
					authorityHints: [TA_ID],
					trustAnchors: f.trustAnchors,
					crypto: FixtureCrypto.fromJWK(f.leafSigningKey),
					options: { ...f.options, logger },
				}),
			);
			const params = {
				opEntityId: OP_ID,
				redirect_uri: "https://rp.example.com/callback",
				scope: "openid",
			};
			t.true((await role.automaticallyRegister(params)).ok);
			t.true(messages.some((args) => String(args[0]).includes("Automatic Client Registration")));
			t.true(messages.every((args) => args.length === 1));
			const fail = () => {
				throw new Error("Logger failed");
			};
			t.true(
				(
					await role.automaticallyRegister(params, {
						logger: { debug: fail, info: fail, warn: fail, error: fail },
					})
				).ok,
			);
		});
	});

	test("named OIDC and OAuth publication types share the public parser contract", (t) => {
		const rp: OidcPublic.OpenIDRelyingPartyPublicationMetadata = {};
		const op: OidcPublic.OpenIDProviderPublicationMetadata = {
			client_registration_types_supported: ["explicit"],
		};
		const server: OidcPublic.OAuthAuthorizationServerPublicationMetadata = {};
		const client: OidcPublic.OAuthClientPublicationMetadata = { client_name: "Example" };
		const resource: OidcPublic.OAuthResourcePublicationMetadata = { organization_name: "Example" };
		t.true(OidcRelyingPartyRole.parsePublicationMetadata(rp).success);
		t.true(OidcProviderRole.parsePublicationMetadata(op).success);
		t.true(OAuthAuthorizationServerRole.parsePublicationMetadata(server).success);
		t.true(OAuthClientRole.parsePublicationMetadata(client).success);
		t.true(OAuthResourceRole.parsePublicationMetadata(resource).success);
		const shared: CoreVerify.OAuthAuthorizationServerPublicationMetadata = server;
		t.true(CoreVerify.parseOAuthAuthorizationServerPublicationMetadata(shared).success);
		const publication: OidcPublic.OIDCFederationPublicationMetadata = {
			openid_relying_party: rp,
			openid_provider: op,
			oauth_authorization_server: server,
			oauth_client: client,
			oauth_resource: resource,
		};
		t.equal(Object.keys(publication).length, 5);
		// @ts-expect-error A supplied publication issuer is still a string.
		const invalid: OidcPublic.OpenIDProviderPublicationMetadata = { issuer: 42 };
		t.false(OidcProviderRole.parsePublicationMetadata(invalid).success);
		const credentials: OidcPublic.OpenIDRelyingPartyPublicationMetadata = {
			// @ts-expect-error Registration credentials do not belong in an RP publication.
			client_id: "response-only",
		};
		t.false(OidcRelyingPartyRole.parsePublicationMetadata(credentials).success);
	});

	test("publication types allow superior completion without relaxing effective schemas", (t) => {
		const publication: OidcPublic.OIDCFederationPublicationMetadata = {
			openid_provider: {},
			oauth_authorization_server: {},
			oauth_resource: {},
		};
		t.false(OidcProviderRole.parseMetadata(publication.openid_provider).success);
		t.deepEqual(publication.openid_provider, {});
	});
	module("oidc / publication and endpoint validation", () => {
		test("installed registration handlers require an explicit capability in composed metadata", async (t) => {
			const graph = await trustChainPaths();
			for (const role of [new OidcProviderRole({}), new OAuthAuthorizationServerRole({})]) {
				const context = fixtureRoleContext(role, {
					entityId: graph.ids.a,
					crypto: FixtureCrypto.fromJWK(graph.keys.a.privateKey),
					storage: replayStorage(new MemoryReplayStore({ engine: testEngine })),
				});
				for (const methods of [undefined, [], ["automatic"], ["explicit", 1]])
					t.throws(
						() => role.validateMetadata({ client_registration_types_supported: methods }, context),
						/explicit/,
					);
				const metadata = {
					client_registration_types_supported: ["automatic", "custom", "explicit"],
				};
				role.validateMetadata(metadata, context);
				t.deepEqual(metadata.client_registration_types_supported, [
					"automatic",
					"custom",
					"explicit",
				]);
			}
		});
		test("explicit registration rejects invalid effective endpoints before posting", async (t) => {
			for (const endpoint of [
				"http://op.example/register",
				"https://op.example/register#",
				"https://op.example/register#part",
				"not a URL",
				"https://op.example:8443/register?tenant=one",
			]) {
				const fed = await createMockFederation();
				const discovery = await createMockDiscovery(OP_ID, fed);
				// Exercise the registration helper's defensive endpoint guard independently of discovery.
				const suppliedDiscovery = {
					...discovery,
					trustChain: {
						...discovery.trustChain,
						resolvedMetadata: {
							...discovery.trustChain.resolvedMetadata,
							openid_provider: {
								...validProviderMetadata,
								...discovery.trustChain.resolvedMetadata.openid_provider,
								federation_registration_endpoint: endpoint,
							},
						},
					},
				};
				const leaf = decodeEntityStatement(fed.leafEcJwt);
				if (!leaf.ok) throw new Error("fixture");
				let posts = 0;
				const result = await explicitRegistration(
					suppliedDiscovery,
					{
						entityId: LEAF_ID,
						crypto: FixtureCrypto.fromJWK(fed.leafSigningKey),
						authorityHints: [TA_ID],
						metadata: leaf.value.payload.metadata!,
					},
					fed.trustAnchors,
					{
						...fed.options,
						httpClient: async (input, init) => {
							if (input instanceof Request && input.method === "POST") {
								posts++;
								t.equal(input.url, endpoint);
								return new Response("", { status: 400 });
							}
							return fed.httpClient(input, init);
						},
					},
				);
				t.false(result.ok);
				if (!result.ok)
					t.equal(
						result.error.code,
						endpoint.includes("tenant=")
							? InternalErrorCode.Network
							: FederationErrorCode.InvalidMetadata,
					);
				t.equal(posts, endpoint.includes("tenant=") ? 1 : 0);
			}
		});
	});

	module("oidc / protocol key identifiers", () => {
		test("accepts optional identifiers in OIDC and OAuth metadata", async (t) => {
			const pair = await generateSigningKey();
			const anonymous = { ...pair.publicKey };
			delete anonymous.kid;
			for (const keys of [[anonymous], [pair.publicKey, pair.publicKey]]) {
				const jwks = { keys };
				t.true(
					OidcRelyingPartyRole.parseMetadata({
						redirect_uris: [`${LEAF_ID}/callback`],
						jwks,
					}).success,
				);
				t.true(
					OidcProviderRole.parseMetadata({
						...validProviderMetadata,
						issuer: OP_ID,
						authorization_endpoint: `${OP_ID}/authorize`,
						response_types_supported: ["code"],
						subject_types_supported: ["public"],
						id_token_signing_alg_values_supported: ["RS256", "ES256"],
						jwks,
					}).success,
				);
				t.true(
					OAuthAuthorizationServerRole.parseMetadata({
						authorization_endpoint: `${OP_ID}/authorize`,
						token_endpoint: `${OP_ID}/token`,
						issuer: OP_ID,
						response_types_supported: ["code"],
						jwks,
					}).success,
				);
				t.true(
					OAuthClientRole.parseMetadata({ jwks, redirect_uris: [`${LEAF_ID}/callback`] }).success,
				);
				t.true(OAuthResourceRole.parseMetadata({ resource: LEAF_ID, jwks }).success);
			}
		});

		for (const source of ["jwks", "jwks_uri", "signed_jwks_uri"] as const) {
			test(`registers single-key clients without identifiers using ${source}`, async (t) => {
				const protocol = await generateSigningKey();
				const key = { ...protocol.publicKey };
				delete key.kid;
				const uri = `${LEAF_ID}/protocol-keys`;
				const metadata = {
					redirect_uris: [`${LEAF_ID}/callback`],
					response_types: ["code"],
					[source]: source === "jwks" ? { keys: [key] } : uri,
				};
				const f = await createMockFederation({ leafMetadata: { openid_relying_party: metadata } });
				const signedKeys = await signEntityStatement(
					{ iss: LEAF_ID, sub: LEAF_ID, keys: [key] },
					new SigningEntryFixture(f.leafSigningKey),
					{ typ: JwtTyp.JwkSet },
				);
				const options = {
					...f.options,
					opEntityId: OP_ID,
					storage: replayStorage(new MemoryReplayStore({ engine: testEngine })),
					httpClient: async (...args: Parameters<HttpClient>) => {
						if (String(args[0]) === uri)
							return new Response(
								source === "signed_jwks_uri" ? signedKeys : JSON.stringify({ keys: [key] }),
								{
									headers: {
										"content-type":
											source === "signed_jwks_uri" ? "application/jwk-set+jwt" : "application/json",
									},
								},
							);
						return f.httpClient(...args);
					},
				};
				const now = Math.floor(Date.now() / 1000);
				const request = await signProtocolFixture(
					{
						iss: LEAF_ID,
						client_id: LEAF_ID,
						aud: OP_ID,
						iat: now,
						exp: now + 300,
						jti: `kidless-${source}`,
						scope: "openid",
						response_type: "code",
						redirect_uri: `${LEAF_ID}/callback`,
					},
					new SigningEntryFixture(protocol.privateKey),
					{ typ: RequestObjectTyp, extraHeaders: { kid: undefined } },
				);
				const automatic = await processAutomaticRegistration(request, f.trustAnchors, options);
				t.true(automatic.ok, automatic.ok ? source : automatic.error.description);
				if (automatic.ok) t.deepEqual(automatic.value.resolvedRpMetadata, metadata);
				const replay = await processAutomaticRegistration(request, f.trustAnchors, options);
				t.false(replay.ok, "accepted requests remain single-use");
				if (!replay.ok) t.true(replay.error.description.includes("replay"));

				const decoded = decodeEntityStatement(f.leafEcJwt);
				if (!decoded.ok) throw new Error(decoded.error.description);
				const registration = await signEntityStatement(
					{ ...decoded.value.payload, aud: OP_ID },
					new SigningEntryFixture(f.leafSigningKey),
				);
				const explicit = await processExplicitRegistration(
					registration,
					MediaType.EntityStatement,
					f.trustAnchors,
					options,
				);
				t.true(explicit.ok, explicit.ok ? source : explicit.error.description);
			});
		}
	});
};
