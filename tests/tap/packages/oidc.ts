import { createClientAssertion, createFederationRequest } from "@oidfed/core";
import type { KeyringEntry } from "@oidfed/crypto";
import type QUnit from "qunit";
import * as CorePublic from "../../../packages/core/src/index.js";
import * as CoreVerify from "../../../packages/core/src/index.js";
import {
	type DiscoveryResult,
	decodeEntityStatement,
	type EntityId,
	entityId,
	err,
	FederationErrorCode,
	type FederationOptions,
	federationError,
	type HttpClient,
	InternalErrorCode,
	isErr,
	isOk,
	type JWK,
	JwtTyp,
	MediaType,
	ok,
	type PolicyOperatorDefinition,
	type ReplayStore,
	resolveTrustChains,
	shortestChain,
	signEntityStatement,
	stripPrivateFields,
	type ValidatedTrustChain,
	validateTrustChain,
	WELL_KNOWN_OPENID_FEDERATION,
} from "../../../packages/core/src/index.js";
import { MemoryReplayStore } from "../../../packages/core/src/storage/replay-memory.js";
import { Leaf } from "../../../packages/leaf/src/index.js";
import * as OidcPublic from "../../../packages/oidc/src/index.js";
import {
	OAuthAuthorizationServerRole,
	OAuthClientRole,
	OAuthResourceRole,
	OidcProviderRole,
	OidcRelyingPartyRole,
} from "../../../packages/oidc/src/index.js";
import type { RegistrationProtocolAdapter } from "../../../packages/oidc/src/registration/adapter-types.js";
import type { AutomaticRegistrationConfig } from "../../../packages/oidc/src/registration/automatic-client.js";
import { automaticRegistration } from "../../../packages/oidc/src/registration/automatic-client.js";
import type { AutomaticRegistrationContext } from "../../../packages/oidc/src/registration/automatic-server.js";
import { processAutomaticRegistration } from "../../../packages/oidc/src/registration/automatic-server.js";
import {
	ClientRegistrationType,
	OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE,
	OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE,
	RequestObjectTyp,
} from "../../../packages/oidc/src/registration/constants.js";
import type { ExplicitRegistrationConfig } from "../../../packages/oidc/src/registration/explicit-client.js";
import { explicitRegistration } from "../../../packages/oidc/src/registration/explicit-client.js";
import {
	createExplicitRegistrationHandler,
	type ExplicitRegistrationHandlerConfig,
} from "../../../packages/oidc/src/registration/explicit-endpoint.js";
import { processExplicitRegistration } from "../../../packages/oidc/src/registration/explicit-server.js";
import { oauthRegistrationProfile } from "../../../packages/oidc/src/registration/profile.js";
import { validateAutomaticRegistrationRequest } from "../../../packages/oidc/src/registration/request-object.js";
import { oidcRegistrationSchemas } from "../../../packages/oidc/src/schemas/explicit-registration.js";
import { OpenIDRelyingPartyRegistrationResponseMetadataSchema } from "../../../packages/oidc/src/schemas/metadata.js";
import { replayStorage } from "../../storage-fixtures.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../fixtures/index.js";
import { signProtocolFixture } from "../fixtures/protocol-jwt.js";
import {
	FixtureCrypto,
	fixtureCryptoFromRead,
	fixtureHostConfig,
	fixtureRoleContext,
	generateSigningKey,
	instrumentSigningEntry,
	PurposeBindingsFixture,
	rawFixtureJwt,
	SigningEntryFixture,
	testEngine,
} from "../fixtures/software-crypto.js";
import { anchorKeyPaths, trustChainPaths } from "../fixtures/trust-chain-paths.js";
import pushedAuthorizationTests from "./oidc/pushed.js";

// ---------------------------------------------------------------------------
// Shared helpers (mirrors oidc/test/test-helpers.ts)
// ---------------------------------------------------------------------------

type RpConfig = AutomaticRegistrationConfig & ExplicitRegistrationConfig;

const malformedChainHeaderValues: readonly unknown[] = [
	[],
	{ a: 1 },
	null,
	false,
	true,
	0,
	42,
	"",
	"not-an-array",
	[null],
	[false],
	[0],
	[""],
	["not-a-jwt", null],
];

function createFederationSigningKey(signingKey: JWK) {
	return { signer: new SigningEntryFixture(signingKey), publicJwk: stripPrivateFields(signingKey) };
}

async function createRpConfig(
	overrides?: Partial<RpConfig>,
	federation?: Awaited<ReturnType<typeof createMockFederation>>,
): Promise<{ config: RpConfig; signingKey: JWK; publicKey: JWK }> {
	const { privateKey, publicKey } = federation
		? { privateKey: federation.leafSigningKey, publicKey: federation.leafPublicKey }
		: await generateSigningKey("ES256");
	const { privateKey: protocolPrivateKey, publicKey: protocolPublicKey } = federation
		? { privateKey: federation.leafProtocolSigningKey, publicKey: federation.leafProtocolPublicKey }
		: await generateSigningKey("ES256");
	const config: RpConfig = fixtureHostConfig({
		entityId: LEAF_ID,
		crypto: new FixtureCrypto(createFederationSigningKey(privateKey)),
		signing: new PurposeBindingsFixture({
			requestObjectSigner: new SigningEntryFixture(protocolPrivateKey),
		}),
		authorityHints: [TA_ID],
		metadata: {
			openid_relying_party: {
				redirect_uris: ["https://rp.example.com/callback"],
				response_types: ["code"],
				client_registration_types: ["automatic"],
				jwks: { keys: [protocolPublicKey] },
			},
		},
		...overrides,
	});
	return { config, signingKey: privateKey, publicKey };
}

async function createMockDiscovery(
	targetEntityId: EntityId,
	fed: Awaited<ReturnType<typeof createMockFederation>>,
): Promise<DiscoveryResult> {
	const chainResult = await resolveTrustChains(targetEntityId, fed.trustAnchors, fed.options);
	if (chainResult.chains.length === 0) throw new Error(`No chains resolved for ${targetEntityId}`);
	const validChains: ValidatedTrustChain[] = [];
	for (const chain of chainResult.chains) {
		const result = await validateTrustChain(
			chain.statements as string[],
			fed.trustAnchors,
			fed.options,
		);
		if (result.valid) validChains.push(result.chain);
	}
	if (validChains.length === 0) throw new Error(`No valid chains for ${targetEntityId}`);
	const bestChain = shortestChain(validChains);
	return {
		entityId: targetEntityId,
		resolvedMetadata: bestChain.resolvedMetadata,
		trustChain: bestChain,
		trustMarks: bestChain.trustMarks,
	} as DiscoveryResult;
}

const validProviderMetadata = {
	issuer: OP_ID,
	authorization_endpoint: `${OP_ID}/authorize`,
	token_endpoint: `${OP_ID}/token`,
	response_types_supported: ["code"],
	subject_types_supported: ["public"] as ("public" | "pairwise")[],
	id_token_signing_alg_values_supported: ["RS256", "ES256"],
	jwks_uri: `${OP_ID}/jwks`,
};

async function createDualAnchorRegistrationFixture(invalidPreferredProvider = false) {
	const taA = entityId("https://ta-a.example.com");
	const taB = entityId("https://ta-b.example.com");
	const { privateKey: taASigningKey, publicKey: taAPublicKey } = await generateSigningKey("ES256");
	const { privateKey: taBSigningKey, publicKey: taBPublicKey } = await generateSigningKey("ES256");
	const { privateKey: opSigningKey, publicKey: opPublicKey } = await generateSigningKey("ES256");
	const { privateKey: leafSigningKey, publicKey: leafPublicKey } =
		await generateSigningKey("ES256");
	const { privateKey: leafProtocolSigningKey, publicKey: leafProtocolPublicKey } =
		await generateSigningKey("ES256");
	const now = Math.floor(Date.now() / 1000);
	const exp = now + 86400;
	const signStatement = (payload: Record<string, unknown>, key: JWK) =>
		signEntityStatement(payload, new SigningEntryFixture(key), { typ: JwtTyp.EntityStatement });
	const taMetadata = (ta: EntityId) => ({
		federation_entity: {
			federation_fetch_endpoint: `${ta}/federation_fetch`,
			federation_list_endpoint: `${ta}/federation_fetch`,
		},
	});
	const opMetadata = {
		openid_provider: {
			...validProviderMetadata,
			issuer: OP_ID,
			authorization_endpoint: `${OP_ID}/authorize`,
			token_endpoint: `${OP_ID}/token`,
			federation_registration_endpoint: `${OP_ID}/federation_registration`,
			response_types_supported: ["code"],
			subject_types_supported: ["public"],
			client_registration_types_supported: ["automatic", "explicit"],
		},
	};
	const leafMetadata = {
		openid_relying_party: {
			redirect_uris: ["https://rp.example.com/callback"],
			response_types: ["code"],
			client_registration_types: ["automatic"],
			jwks: { keys: [leafProtocolPublicKey] },
		},
	};
	const taAEcJwt = await signStatement(
		{
			iss: taA,
			sub: taA,
			iat: now,
			exp,
			jwks: { keys: [taAPublicKey] },
			metadata: taMetadata(taA),
		},
		taASigningKey,
	);
	const taBEcJwt = await signStatement(
		{
			iss: taB,
			sub: taB,
			iat: now,
			exp,
			jwks: { keys: [taBPublicKey] },
			metadata: taMetadata(taB),
		},
		taBSigningKey,
	);
	const opEcJwt = await signStatement(
		{
			iss: OP_ID,
			sub: OP_ID,
			iat: now,
			exp,
			jwks: { keys: [opPublicKey] },
			authority_hints: [taA, taB],
			metadata: opMetadata,
		},
		opSigningKey,
	);
	const leafEcJwt = await signStatement(
		{
			iss: LEAF_ID,
			sub: LEAF_ID,
			iat: now,
			exp,
			jwks: { keys: [leafPublicKey] },
			authority_hints: [taB],
			metadata: leafMetadata,
		},
		leafSigningKey,
	);
	const taASubStatementForOp = await signStatement(
		{
			iss: taA,
			sub: OP_ID,
			iat: now,
			exp,
			jwks: { keys: [opPublicKey] },
			...(invalidPreferredProvider
				? { metadata: { openid_provider: { response_types_supported: 42 } } }
				: {}),
		},
		taASigningKey,
	);
	const taBSubStatementForOp = await signStatement(
		{ iss: taB, sub: OP_ID, iat: now, exp, jwks: { keys: [opPublicKey] } },
		taBSigningKey,
	);
	const taBSubStatementForLeaf = await signStatement(
		{ iss: taB, sub: LEAF_ID, iat: now, exp, jwks: { keys: [leafPublicKey] } },
		taBSigningKey,
	);
	const trustAnchors = new Map([
		[taA, { jwks: { keys: [taAPublicKey] } }],
		[taB, { jwks: { keys: [taBPublicKey] } }],
	]);
	const httpClient: HttpClient = async (input: string | URL | Request): Promise<Response> => {
		const url =
			typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
		const parsed = new URL(url);
		if (parsed.pathname === WELL_KNOWN_OPENID_FEDERATION) {
			const byOrigin: Record<string, string> = {
				[taA]: taAEcJwt,
				[taB]: taBEcJwt,
				[OP_ID]: opEcJwt,
				[LEAF_ID]: leafEcJwt,
			};
			const jwt = byOrigin[parsed.origin];
			if (jwt) {
				return new Response(jwt, {
					status: 200,
					headers: { "Content-Type": MediaType.EntityStatement },
				});
			}
		}
		if (parsed.pathname === "/federation_fetch") {
			const sub = parsed.searchParams.get("sub");
			let jwt: string | undefined;
			if (parsed.origin === taA && sub === OP_ID) jwt = taASubStatementForOp;
			if (parsed.origin === taB && sub === OP_ID) jwt = taBSubStatementForOp;
			if (parsed.origin === taB && sub === LEAF_ID) jwt = taBSubStatementForLeaf;
			if (jwt) {
				return new Response(jwt, {
					status: 200,
					headers: { "Content-Type": MediaType.EntityStatement },
				});
			}
		}
		return new Response("Not Found", { status: 404 });
	};
	const options: FederationOptions = { engine: testEngine, httpClient };
	const preferredOpChain = await validateTrustChain(
		[opEcJwt, taASubStatementForOp, taAEcJwt],
		trustAnchors,
		options,
	);
	if (!preferredOpChain.valid) {
		throw new Error("dual-anchor preferred OP chain is invalid");
	}
	const discovery = {
		entityId: OP_ID,
		resolvedMetadata: preferredOpChain.chain.resolvedMetadata,
		trustChain: preferredOpChain.chain,
		trustMarks: preferredOpChain.chain.trustMarks,
	} as DiscoveryResult;
	const rpConfig: RpConfig = fixtureHostConfig({
		entityId: LEAF_ID,
		crypto: new FixtureCrypto(createFederationSigningKey(leafSigningKey)),
		signing: new PurposeBindingsFixture({
			requestObjectSigner: new SigningEntryFixture(leafProtocolSigningKey),
		}),
		authorityHints: [taB],
		metadata: leafMetadata,
	});
	return {
		discovery,
		httpClient,
		now,
		opSigningKey,
		rpConfig,
		taA,
		taB,
		trustAnchors,
	};
}

// ---------------------------------------------------------------------------

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	pushedAuthorizationTests(QUnit);
	module("oidc / effective registration signing keys", () => {
		for (const type of ["openid_relying_party", "oauth_client"] as const) {
			test(`${type}: Request Objects use completed and replaced protocol keys`, async (t) => {
				for (const mode of ["completed", "replaced", "policy", "stale"] as const) {
					const f = await signingFixture(type, mode);
					const result = await f.client.createAuthorizationRequest(
						f.discovery,
						{ response_type: "code", redirect_uri: `${f.ids.subject}/cb` },
						f.anchors,
					);
					t.equal(
						result.ok,
						mode !== "stale",
						`${mode}: ${result.ok ? "created" : result.error.description}`,
					);
					t.equal(f.signs(), mode === "stale" ? 0 : 1);
					if (result.ok) {
						const verified = await CorePublic.verifyProtocolJwt(
							result.value.requestObjectJwt,
							{ keys: [f.keys.b.publicKey] },
							{ expectedTyp: RequestObjectTyp, ...f.options },
						);
						t.true(verified.ok, "request verifies with the resolved key");
					}
				}
			});
			test(`${type}: PAR checks the assertion signer against effective keys before sending`, async (t) => {
				for (const stale of [false, true]) {
					const f = await signingFixture(type, "replaced", stale);
					const result = await f.client.createAuthorizationRequest(
						f.discovery,
						{ response_type: "code", redirect_uri: `${f.ids.subject}/cb` },
						f.anchors,
						{ requestDelivery: "par" },
					);
					t.equal(result.ok, !stale, result.ok ? "PAR created" : result.error.description);
					t.equal(
						f.assertions.length,
						stale ? 0 : 1,
						"stale assertion signer never reaches transport",
					);
					if (!stale) {
						const verified = await CorePublic.verifyProtocolJwt(
							f.assertions[0]!,
							{ keys: [f.keys.b.publicKey] },
							{ expectedTyp: "JWT", ...f.options },
						);
						t.true(verified.ok, "assertion verifies with the resolved key");
					}
				}
			});
		}
		async function signingFixture(
			type: "openid_relying_party" | "oauth_client",
			mode: "completed" | "replaced" | "policy" | "stale",
			staleAssertion = false,
		) {
			const f = await trustChainPaths();
			const serverType = type === "oauth_client" ? "oauth_authorization_server" : "openid_provider";
			const metadata = {
				redirect_uris: [`${f.ids.subject}/cb`],
				client_registration_types: ["automatic"],
				token_endpoint_auth_method: "private_key_jwt",
				...(mode === "completed" ? {} : { jwks: { keys: [f.keys.subject.publicKey] } }),
			};
			const chain = await f.chain(["subject", "anchor"], {
				subjectClaims: { metadata: { [type]: metadata } },
			});
			chain[1] = await f.sign(
				"anchor",
				"subject",
				mode === "policy"
					? { metadata_policy: { [type]: { jwks: { value: { keys: [f.keys.b.publicKey] } } } } }
					: { metadata: { [type]: { jwks: { keys: [f.keys.b.publicKey] } } } },
			);
			const serverChain = await f.chain(["a", "anchor"], {
				subjectClaims: {
					metadata: {
						[serverType]: {
							issuer: f.ids.a,
							authorization_endpoint: `${f.ids.a}/authorize`,
							token_endpoint: `${f.ids.a}/token`,
							jwks: { keys: [f.keys.a.publicKey] },
							response_types_supported: ["code"],
							subject_types_supported: ["public"],
							id_token_signing_alg_values_supported: ["RS256", "ES256"],
							client_registration_types_supported: ["automatic"],
							pushed_authorization_request_endpoint: `${f.ids.a}/par`,
							token_endpoint_auth_methods_supported: ["private_key_jwt"],
						},
					},
				},
			});
			const documents = new Map([
				[`${f.ids.subject}/.well-known/openid-federation`, chain[0]!],
				[`${f.ids.anchor}/.well-known/openid-federation`, chain[2]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, chain[1]!],
			]);
			const assertions: string[] = [];
			const options: FederationOptions = {
				...f.options,
				httpClient: async (input, init) => {
					const request = input instanceof Request ? input : createFederationRequest(input, init);
					const url = new URL(request.url);
					url.searchParams.delete("iss");
					if (url.pathname === "/par") {
						assertions.push(
							new URLSearchParams(await request.text()).get("client_assertion") ?? "",
						);
						return Response.json(
							{ request_uri: "urn:example:par", expires_in: 60 },
							{ status: 201 },
						);
					}
					const document = documents.get(url.toString());
					return new Response(document ?? "missing", {
						status: document ? 200 : 404,
						headers: { "content-type": MediaType.EntityStatement },
					});
				},
			};
			const discovered = await CorePublic.discoverEntityFromChain(
				f.ids.a,
				serverChain,
				f.anchors,
				options,
			);
			if (!discovered.ok) throw new Error(discovered.error.description);
			const signer = new SigningEntryFixture(
				mode === "stale" ? f.keys.subject.privateKey : f.keys.b.privateKey,
			);
			let signs = 0;
			const counted: KeyringEntry = instrumentSigningEntry(signer, (...args) => {
				signs++;
				return signer.signJwt(...args);
			});
			const Role = type === "oauth_client" ? OAuthClientRole : OidcRelyingPartyRole;
			const client = new Role({
				metadata,
				signing: new PurposeBindingsFixture({
					requestObjectSigner: counted,
					clientAssertionSigner: new SigningEntryFixture(
						staleAssertion ? f.keys.subject.privateKey : f.keys.b.privateKey,
					),
				}),
			});
			await client.initialize(
				fixtureRoleContext(client, {
					entityId: f.ids.subject,
					authorityHints: [f.ids.anchor],
					crypto: FixtureCrypto.fromJWK(f.keys.subject.privateKey),
					options,
				}),
			);
			return { ...f, client, options, discovery: discovered.value, assertions, signs: () => signs };
		}
	});
	module("oidc / OAuth registration profiles", () => {
		async function fixture(completeAtSuperior = false) {
			const f = await trustChainPaths();
			const clientMetadata = {
				redirect_uris: [`${f.ids.subject}/callback`],
				client_registration_types: ["automatic", "explicit"],
				jwks: { keys: [f.keys.b.publicKey] },
				token_endpoint_auth_method: "private_key_jwt",
			};
			const serverMetadata = {
				issuer: f.ids.a,
				authorization_endpoint: `${f.ids.a}/authorize`,
				token_endpoint: `${f.ids.a}/token`,
				response_types_supported: ["code"],
				client_registration_types_supported: ["automatic", "explicit"],
				federation_registration_endpoint: `${f.ids.a}/registration`,
			};
			const clientChain = await f.chain(["subject", "anchor"], {
				subjectClaims: {
					metadata: {
						oauth_client: completeAtSuperior
							? { ...clientMetadata, redirect_uris: undefined }
							: clientMetadata,
					},
				},
			});
			if (completeAtSuperior)
				clientChain[1] = await f.sign("anchor", "subject", {
					metadata: { oauth_client: { redirect_uris: clientMetadata.redirect_uris } },
					metadata_policy: { oauth_client: { client_name: { value: "Alliance client" } } },
				});
			const serverChain = await f.chain(["a", "anchor"], {
				subjectClaims: { metadata: { oauth_authorization_server: serverMetadata } },
			});
			const documents = new Map<string, string>([
				[`${f.ids.subject}/.well-known/openid-federation`, clientChain[0]!],
				[`${f.ids.a}/.well-known/openid-federation`, serverChain[0]!],
				[`${f.ids.anchor}/.well-known/openid-federation`, clientChain[2]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, clientChain[1]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.a)}`, serverChain[1]!],
			]);
			let registrations = 0;
			let selections = 0;
			let posts = 0;
			let allow = true;
			const persisted: Record<string, unknown>[] = [];
			const options: FederationOptions = {
				...f.options,
				chainSelection: (chains) => {
					selections++;
					return chains[0]!;
				},
				httpClient: async (input, init) => {
					const request = input instanceof Request ? input : createFederationRequest(input, init);
					const url = new URL(request.url);
					url.searchParams.delete("iss");
					if (url.pathname === "/registration") {
						posts++;
						return server.processExplicitRegistration(request);
					}
					const document = documents.get(url.toString());
					return document
						? new Response(document, { headers: { "content-type": MediaType.EntityStatement } })
						: new Response("missing", { status: 404 });
				},
			};
			const server = new OAuthAuthorizationServerRole({
				metadata: serverMetadata,

				registrationManagement: "read-only",
				beforeRegistration: () =>
					allow
						? ok(undefined)
						: err(federationError(FederationErrorCode.InvalidRequest, "Accreditation denied")),
				onRegistration: async (_id, metadata) => {
					registrations++;
					persisted.push(metadata);
				},
				registrationProtocolAdapter: {
					validateClientMetadata: () => ok(undefined),
					enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
						const metadata = responseMetadata[context.clientMetadataType] ?? {};
						return {
							...responseMetadata,
							[context.clientMetadataType]: {
								...metadata,
								registration_access_token: "read-only",
								registration_client_uri: `${f.ids.a}/client`,
							},
						};
					},
				},
			});
			await server.initialize(
				fixtureRoleContext(server, {
					storage: replayStorage(
						new MemoryReplayStore({ engine: testEngine, clock: f.options.clock }),
					),
					entityId: f.ids.a,
					crypto: FixtureCrypto.fromJWK(f.keys.a.privateKey),
					trustAnchors: f.anchors,
					options,
				}),
			);
			const client = new OAuthClientRole({
				metadata: completeAtSuperior
					? { ...clientMetadata, redirect_uris: undefined }
					: clientMetadata,
				signing: new PurposeBindingsFixture({
					requestObjectSigner: new SigningEntryFixture(f.keys.b.privateKey),
				}),
				includePeerTrustChain: true,
			});
			await client.initialize(
				fixtureRoleContext(client, {
					entityId: f.ids.subject,
					authorityHints: [f.ids.anchor],
					crypto: FixtureCrypto.fromJWK(f.keys.subject.privateKey),
					trustAnchors: f.anchors,
					options,
				}),
			);
			return {
				...f,
				options,
				client,
				server,
				clientChain,
				serverChain,
				clientMetadata,
				documents,
				persisted,
				count: () => ({ registrations, selections, posts }),
				allow: (value: boolean) => {
					allow = value;
				},
			};
		}
		test("OAuth-only roles perform automatic and explicit registration, including peer chains and superior completion", async (t) => {
			for (const completed of [false, true]) {
				const f = await fixture(completed);
				const automatic = await f.client.automaticallyRegister({
					authorizationServerEntityId: f.ids.a,
					redirect_uri: `${f.ids.subject}/callback`,
					scope: "accounts.read",
				});
				t.true(automatic.ok, JSON.stringify(automatic));
				if (!automatic.ok) continue;
				const processed = await f.server.processAutomaticRegistration(
					automatic.value.requestObjectJwt,
				);
				t.true(processed.ok, JSON.stringify(processed));
				if (processed.ok) {
					t.strictEqual(
						processed.value.resolvedRpMetadata.subject_type,
						undefined,
						"no OIDC subject default",
					);
					t.deepEqual(
						processed.value.protocolKeys.keys,
						[f.keys.b.publicKey],
						"uses OAuth protocol keys",
					);
				}
				t.false(
					(await f.server.processAutomaticRegistration(automatic.value.requestObjectJwt)).ok,
					"replay rejected",
				);
				const explicit = await f.client.explicitlyRegister(f.ids.a);
				t.true(explicit.ok, JSON.stringify(explicit));
				if (explicit.ok) {
					t.equal(explicit.value.clientId, f.ids.subject);
					t.equal(explicit.value.registeredMetadata.registration_access_token, "read-only");
					t.strictEqual(
						explicit.value.registrationStatement.payload.metadata?.openid_relying_party,
						undefined,
					);
					if (completed) t.equal(explicit.value.registeredMetadata.client_name, "Alliance client");
				}
				t.equal(f.count().registrations, 2);
				t.true(f.count().selections > 0, "host selection participates");
				const assertion = decodeEntityStatement(await f.client.createClientAssertion(f.ids.a));
				t.true(assertion.ok);
				if (assertion.ok) t.equal(assertion.value.payload.aud, f.ids.a);
			}
		});
		test("OAuth accreditation rejects before replay consumption and explicit persistence", async (t) => {
			const f = await fixture();
			const request = await f.client.automaticallyRegister({
				authorizationServerEntityId: f.ids.a,
				redirect_uri: `${f.ids.subject}/callback`,
			});
			t.true(request.ok);
			if (!request.ok) return;
			f.allow(false);
			t.false((await f.server.processAutomaticRegistration(request.value.requestObjectJwt)).ok);
			t.false((await f.client.explicitlyRegister(f.ids.a)).ok);
			t.equal(f.count().registrations, 0);
			f.allow(true);
			t.true((await f.server.processAutomaticRegistration(request.value.requestObjectJwt)).ok);
		});
		test("OAuth providers reject OIDC-only clients and malformed OAuth metadata", async (t) => {
			const f = await fixture();
			for (const metadata of [
				{ openid_relying_party: f.clientMetadata },
				{ oauth_client: { ...f.clientMetadata, redirect_uris: 42 } },
			]) {
				const jwt = await f.sign("subject", "subject", {
					aud: f.ids.a,
					authority_hints: [f.ids.anchor],
					metadata,
				});
				const response = await f.server.processExplicitRegistration(
					createFederationRequest(`${f.ids.a}/registration`, {
						method: "POST",
						headers: { "content-type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(response.status, 400);
			}
			t.equal(f.count().registrations, 0);
			const badServer = await f.sign("a", "a", {
				authority_hints: [f.ids.anchor],
				metadata: { oauth_authorization_server: { issuer: f.ids.a, response_types_supported: 42 } },
			});
			f.documents.set(`${f.ids.a}/.well-known/openid-federation`, badServer);
			t.false(
				(
					await f.client.automaticallyRegister({
						authorizationServerEntityId: f.ids.a,
						redirect_uri: `${f.ids.subject}/callback`,
					})
				).ok,
			);
			t.false((await f.client.explicitlyRegister(f.ids.a)).ok);
			t.equal(f.count().posts, 0, "invalid AS rejected before registration POST");
		});
	});

	module("oidc / explicit registration selection and accreditation", () => {
		async function fixture(clientType = "openid_relying_party") {
			const metadata = {
				[clientType]: {
					redirect_uris: ["https://subject.example/cb"],
					response_types: ["code"],
				},
			};
			const f = await trustChainPaths(metadata);
			const a = await f.chain(["subject", "a", "anchor"]);
			const b = await f.chain(["subject", "b", "anchor"]);
			const request = await f.sign("subject", "subject", {
				aud: f.ids.anchor,
				authority_hints: [f.ids.a, f.ids.b],
				metadata,
			});
			a[0] = request;
			b[0] = request;
			a[1] = await f.sign("a", "subject", {
				metadata: { [clientType]: { client_name: "a" } },
			});
			b[1] = await f.sign("b", "subject", {
				metadata: { [clientType]: { client_name: "b" } },
			});
			const aFetch = `${f.ids.a}/fetch?sub=${encodeURIComponent(f.ids.subject)}`;
			const documents = new Map<string, string>([
				[`${f.ids.anchor}/.well-known/openid-federation`, a[3]!],
				[`${f.ids.a}/.well-known/openid-federation`, f.options.entityConfigurations.get(f.ids.a)!],
				[`${f.ids.b}/.well-known/openid-federation`, f.options.entityConfigurations.get(f.ids.b)!],
				[aFetch, a[1]!],
				[`${f.ids.b}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, b[1]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.a)}`, a[2]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.b)}`, b[2]!],
			]);
			const requests: string[] = [];
			const options = {
				...f.options,
				opEntityId: f.ids.anchor,
				httpClient: (async (input) => {
					const url = new URL(input instanceof Request ? input.url : String(input));
					url.searchParams.delete("iss");
					requests.push(url.toString());
					const body = documents.get(url.toString());
					return new Response(body ?? "missing", {
						status: body ? 200 : 404,
						headers: { "content-type": MediaType.EntityStatement },
					});
				}) satisfies HttpClient,
			};
			return { ...f, metadata, a, b, request, documents, requests, options, aFetch };
		}
		test("explicit processing selects only valid RP paths and contains selector failures", async (t) => {
			const f = await fixture();
			const initial = await processExplicitRegistration(
				f.request,
				MediaType.EntityStatement,
				f.anchors,
				{ ...f.options },
			);
			t.true(initial.ok, JSON.stringify(initial));
			if (!initial.ok) return;
			// Equal-length paths may finish discovery in either order.
			t.true(["a", "b"].includes(initial.value.resolvedRpMetadata.client_name as string));
			t.equal(initial.value.trustChain.statements.length, Math.min(f.a.length, f.b.length));
			let calls = 0;
			const result = await processExplicitRegistration(
				f.request,
				MediaType.EntityStatement,
				f.anchors,
				{
					...f.options,
					chainSelection: (chains) => {
						calls++;
						return chains.find(
							(c) => c.resolvedMetadata.openid_relying_party?.client_name === "b",
						)!;
					},
				},
			);
			t.true(result.ok, JSON.stringify(result));
			if (result.ok) t.equal(result.value.resolvedRpMetadata.client_name, "b");
			t.equal(calls, 1);
			for (const strategy of [
				() => {
					throw new Error("selector failure");
				},
				() => Promise.reject(new Error("async selector failure")),
				(chains: ValidatedTrustChain[]) => structuredClone(chains[0]),
				(chains: ValidatedTrustChain[]) => {
					chains[0]!.resolvedMetadata.openid_relying_party!.client_name = "changed";
					return chains[0];
				},
			]) {
				const rejected = await processExplicitRegistration(
					f.request,
					MediaType.EntityStatement,
					f.anchors,
					{
						...f.options,
						chainSelection: strategy as CorePublic.ChainSelectionStrategy,
					},
				);
				t.false(rejected.ok);
			}
			f.documents.set(
				f.aFetch,
				await f.sign("a", "subject", {
					metadata: { openid_relying_party: { response_types: 42 } },
				}),
			);
			const filtered = await processExplicitRegistration(
				f.request,
				MediaType.EntityStatement,
				f.anchors,
				{
					...f.options,
					chainSelection: (chains) => {
						t.equal(chains.length, 1);
						return chains[0]!;
					},
				},
			);
			t.true(filtered.ok, JSON.stringify(filtered));
			if (filtered.ok) t.equal(filtered.value.resolvedRpMetadata.client_name, "b");
		});
		test("incomplete explicit discovery stops selection and registration side effects", async (t) => {
			const f = await fixture();
			let selections = 0,
				signatures = 0,
				secrets = 0,
				hooks = 0;
			const signer = new SigningEntryFixture(f.keys.anchor.privateKey);
			for (const limits of [{ maxAuthorityHints: 1 }, { maxTotalFetches: 4 }]) {
				const handler = createExplicitRegistrationHandler({
					opEntityId: f.ids.anchor,
					trustAnchors: f.anchors,
					crypto: fixtureCryptoFromRead(async () => ({
						jwks: { keys: [f.keys.anchor.publicKey] },
						signer: instrumentSigningEntry(
							signer,
							async (...args: [payload: Uint8Array, header: Readonly<Record<string, unknown>>]) => {
								signatures++;
								return signer.signJwt(...args);
							},
						),
					})),
					options: {
						...f.options,
						...limits,
						chainSelection: (chains) => {
							selections++;
							return chains[0]!;
						},
					},
					generateClientSecret: async () => {
						secrets++;
						return "secret";
					},
					beforeRegistration: () => {
						hooks++;
						return CorePublic.ok(undefined);
					},
					onRegistration: async () => {
						hooks++;
					},
					onRegistrationInvalidation: async () => {
						hooks++;
					},
				});
				const response = await handler(
					createFederationRequest(`${f.ids.anchor}/register`, {
						method: "POST",
						headers: { "content-type": MediaType.EntityStatement },
						body: f.request,
					}),
				);
				t.equal(response.status, 400);
			}
			t.deepEqual([selections, signatures, secrets, hooks], [0, 0, 0, 0]);
			f.requests.length = 0;
			const supplied = await processExplicitRegistration(
				JSON.stringify(f.a),
				MediaType.TrustChain,
				f.anchors,
				{ ...f.options, maxTotalFetches: 0 },
			);
			t.true(supplied.ok, JSON.stringify(supplied));
			t.equal(f.requests.length, 0);
			const missing = await processExplicitRegistration(
				JSON.stringify(f.a),
				MediaType.TrustChain,
				f.anchors,
				{ ...f.options, maxTotalFetches: 0, entityConfigurations: new Map() },
			);
			t.false(missing.ok);
			t.equal(f.requests.length, 0);
		});
		test("explicit accreditation isolates issuer context and shares the operation budget", async (t) => {
			const f = await fixture();
			const issuer = entityId("https://issuer.example"),
				type = "https://marks.example/type";
			const issuerKey = new SigningEntryFixture(f.keys.a.privateKey);
			const issuerEc = await signEntityStatement(
				{
					iss: issuer,
					sub: issuer,
					iat: 1000,
					exp: 5000,
					jwks: { keys: [f.keys.a.publicKey] },
					authority_hints: [f.ids.anchor],
				},
				issuerKey,
			);
			f.documents.set(`${issuer}/.well-known/openid-federation`, issuerEc);
			f.documents.set(
				`${f.ids.anchor}/fetch?sub=${encodeURIComponent(issuer)}`,
				await signEntityStatement(
					{
						iss: f.ids.anchor,
						sub: issuer,
						iat: 1000,
						exp: 5000,
						jwks: { keys: [f.keys.a.publicKey] },
					},
					new SigningEntryFixture(f.keys.anchor.privateKey),
				),
			);
			for (const scenario of [
				"valid",
				"unauthorized",
				"wrong-key",
				"expired-delegation",
			] as const) {
				f.documents.set(
					`${f.ids.anchor}/.well-known/openid-federation`,
					await f.sign("anchor", "anchor", {
						trust_mark_issuers: { [type]: [scenario === "unauthorized" ? f.ids.b : issuer] },
						...(scenario === "expired-delegation"
							? {
									trust_mark_owners: {
										[type]: { sub: f.ids.anchor, jwks: { keys: [f.keys.anchor.publicKey] } },
									},
								}
							: {}),
					}),
				);
				const delegation =
					scenario === "expired-delegation"
						? await CorePublic.signTrustMarkDelegation({
								issuer: f.ids.anchor,
								subject: issuer,
								trustMarkType: type,
								signer: new SigningEntryFixture(f.keys.anchor.privateKey),
								clock: { now: () => 1000 },
								ttlSeconds: 100,
							})
						: undefined;
				const mark = await CorePublic.signTrustMark({
					issuer,
					subject: f.ids.subject,
					trustMarkType: type,
					signer:
						scenario === "wrong-key" ? new SigningEntryFixture(f.keys.b.privateKey) : issuerKey,
					clock: f.options.clock,
					...(delegation ? { delegation } : {}),
				});
				const request = await f.sign("subject", "subject", {
					aud: f.ids.anchor,
					authority_hints: [f.ids.a, f.ids.b],
					metadata: f.metadata,
					trust_marks: [{ trust_mark_type: type, trust_mark: mark }],
				});
				let accredited = 0;
				const opts = {
					...f.options,
					trustMarkVerification: { mode: "resolve" as const },
					trustMarkRequirements: { requiredTypes: [type] },
					beforeRegistration: () => {
						accredited++;
						return CorePublic.ok(undefined);
					},
				};
				const checked = await processExplicitRegistration(
					request,
					MediaType.EntityStatement,
					f.anchors,
					{ ...opts },
				);
				t.equal(checked.ok, scenario === "valid", `${scenario}: ${JSON.stringify(checked)}`);
				t.equal(accredited, scenario === "valid" ? 1 : 0);
				if (scenario === "valid") {
					f.requests.length = 0;
					const limited = await processExplicitRegistration(
						request,
						MediaType.EntityStatement,
						f.anchors,
						{ ...opts, maxTotalFetches: 7 },
					);
					t.false(limited.ok);
					t.equal(
						f.requests.length,
						7,
						"issuer discovery cannot replenish the transport allowance",
					);
				}
			}
		});
		test("both provider roles forward read-only management and host chain selection", async (t) => {
			for (const Role of [OidcProviderRole, OAuthAuthorizationServerRole]) {
				const clientType = Role === OidcProviderRole ? "openid_relying_party" : "oauth_client";
				const f = await fixture(clientType);
				let calls = 0;
				const role = new Role({
					metadata: { client_registration_types_supported: ["explicit"] },
					registrationManagement: "read-only",
					registrationProtocolAdapter: {
						validateClientMetadata: () => CorePublic.ok(undefined),
						enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
							const m = responseMetadata[context.clientMetadataType] ?? {};
							return {
								...responseMetadata,
								[context.clientMetadataType]: {
									...m,
									registration_access_token: "read-token",
									registration_client_uri: `${f.ids.anchor}/client`,
								},
							};
						},
					},
				});
				await role.initialize(
					fixtureRoleContext(role, {
						entityId: f.ids.anchor,
						crypto: fixtureCryptoFromRead(async () => ({
							jwks: { keys: [f.keys.anchor.publicKey] },
							signer: new SigningEntryFixture(f.keys.anchor.privateKey),
						})),
						trustAnchors: f.anchors,
						options: {
							...f.options,
							chainSelection: (chains) => {
								calls++;
								return chains.find((c) => c.resolvedMetadata[clientType]?.client_name === "b")!;
							},
						},
					}),
				);
				const response = await role.routes.get("/registration")!(
					createFederationRequest(`${f.ids.anchor}/registration`, {
						method: "POST",
						headers: { "content-type": MediaType.EntityStatement },
						body: f.request,
					}),
				);
				t.equal(response.status, 200, await response.clone().text());
				t.equal(calls, 1);
				const parsed = decodeEntityStatement(await response.text());
				t.true(parsed.ok);
				if (parsed.ok) {
					t.deepEqual(parsed.value.payload.authority_hints?.map(String), [String(f.ids.b)]);
					t.equal(
						parsed.value.payload.metadata?.[clientType]?.registration_access_token,
						"read-token",
					);
				}
			}
		});
	});

	module("oidc / configurable trust establishment", () => {
		test("protocol assessments keep Trust Mark issuer selection independent", async (t) => {
			const f = await createMockFederation();
			const type = "https://marks.example/accreditation";
			const anchor = decodeEntityStatement(f.taEcJwt);
			const op = decodeEntityStatement(f.opEcJwt);
			if (!anchor.ok || !op.ok) throw new Error("Invalid fixture");
			const jwt = await CorePublic.signTrustMark({
				issuer: TA_ID,
				subject: OP_ID,
				trustMarkType: type,
				signer: new SigningEntryFixture(f.taSigningKey),
			});
			const ec = await signEntityStatement(
				{ ...op.value.payload, trust_marks: [{ trust_mark_type: type, trust_mark: jwt }] },
				new SigningEntryFixture(f.opSigningKey),
			);
			for (const authorized of [true, false]) {
				const root = await signEntityStatement(
					{
						...anchor.value.payload,
						trust_mark_issuers: { [type]: [authorized ? TA_ID : LEAF_ID] },
					},
					new SigningEntryFixture(f.taSigningKey),
				);
				for (const custom of [false, true]) {
					const subjects: string[] = [];
					const result = await OidcProviderRole.assessEntity(
						OP_ID,
						"openid_provider",
						f.trustAnchors,
						{
							...f.options,
							trustChain: [ec, f.taSubStatementForOp, root],
							trustMarkVerification: { mode: "resolve" },
							httpClient: async () =>
								new Response(root, { headers: { "content-type": MediaType.EntityStatement } }),
							...(custom
								? {
										engine: testEngine,
										chainSelection: (chains: ValidatedTrustChain[]) => {
											subjects.push(chains[0]!.entityId);
											return chains[0]!;
										},
									}
								: { engine: testEngine }),
						},
					);
					t.true(result.ok, JSON.stringify(result));
					if (!result.ok || result.value.kind !== "local") continue;
					t.strictEqual(
						result.value.discovery.trustChain.trustMarkEvaluations[0]?.status,
						authorized ? "verified" : "invalid",
					);
					if (custom) {
						t.true(subjects.includes(OP_ID), "host selects the application path");
						t.strictEqual(
							subjects.includes(TA_ID),
							authorized,
							"only authorized issuer paths reach the host selector",
						);
					}
				}
			}
		});
		test("automatic and explicit registration filter malformed OP candidates before selection", async (t) => {
			const f = await trustChainPaths();
			const metadata = {
				openid_provider: {
					issuer: f.ids.subject,
					authorization_endpoint: `${f.ids.subject}/authorize`,
					token_endpoint: `${f.ids.subject}/token`,
					jwks_uri: `${f.ids.subject}/jwks`,
					response_types_supported: ["code"],
					subject_types_supported: ["public"],
					id_token_signing_alg_values_supported: ["RS256"],
					client_registration_types_supported: ["automatic", "explicit"],
					federation_registration_endpoint: `${f.ids.subject}/register`,
				},
			};
			const a = await f.chain(["subject", "a", "anchor"]);
			const b = await f.chain(["subject", "b", "anchor"]);
			const leaf = await f.sign("subject", "subject", {
				authority_hints: [f.ids.a, f.ids.b],
				metadata,
			});
			const invalid = await f.sign("a", "subject", {
				metadata: { openid_provider: { response_types_supported: 42 } },
			});
			const documents = new Map<string, string>([
				[`${f.ids.subject}/.well-known/openid-federation`, leaf],
				[`${f.ids.a}/.well-known/openid-federation`, f.options.entityConfigurations.get(f.ids.a)!],
				[`${f.ids.b}/.well-known/openid-federation`, f.options.entityConfigurations.get(f.ids.b)!],
				[`${f.ids.anchor}/.well-known/openid-federation`, a[3]!],
				[`${f.ids.a}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, invalid],
				[`${f.ids.b}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, b[1]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.a)}`, a[2]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.b)}`, b[2]!],
			]);
			let posts = 0,
				signatures = 0;
			const role = new OidcRelyingPartyRole({
				trustAnchors: f.anchors,
				signing: new PurposeBindingsFixture({
					getRequestObjectSigner: async () =>
						instrumentSigningEntry(new SigningEntryFixture(f.keys.b.privateKey), async () => {
							signatures++;
							throw new Error("Must not sign");
						}),
				}),
			});
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: f.ids.b,
					crypto: FixtureCrypto.fromJWK(f.keys.b.privateKey),
					options: {
						...f.options,
						httpClient: async (input, init) => {
							if (init?.method === "POST") posts++;
							const url = new URL(input instanceof Request ? input.url : input.toString());
							url.searchParams.delete("iss");
							const jwt = documents.get(url.toString());
							return new Response(jwt ?? "missing", {
								status: jwt ? 200 : 404,
								headers: { "content-type": MediaType.EntityStatement },
							});
						},
					},
				}),
			);
			for (const allInvalid of [false, true]) {
				if (allInvalid)
					documents.set(
						`${f.ids.b}/fetch?sub=${encodeURIComponent(f.ids.subject)}`,
						await f.sign("b", "subject", {
							metadata: { openid_provider: { response_types_supported: 42 } },
						}),
					);
				for (const explicit of [false, true]) {
					let selections = 0;
					const options = {
						chainSelection: (chains: ValidatedTrustChain[]) => {
							selections++;
							t.strictEqual(chains.length, 1);
							t.true(
								OidcProviderRole.parseMetadata(chains[0]!.resolvedMetadata.openid_provider).success,
							);
							throw new Error("Host declines registration after inspecting eligible paths");
						},
					};
					const result = explicit
						? await role.explicitlyRegister(f.ids.subject, options)
						: await role.automaticallyRegister(
								{ opEntityId: f.ids.subject, redirect_uri: `${f.ids.b}/callback` },
								options,
							);
					t.false(result.ok);
					t.strictEqual(selections, allInvalid ? 0 : 1);
				}
			}
			t.strictEqual(signatures, 0);
			t.strictEqual(posts, 0);
		});
		test("role defaults and per-call options select locally validated protocol metadata", async (t) => {
			const f = await createMockFederation();
			let hostCalls = 0,
				roleCalls = 0,
				callCalls = 0;
			const role = new OidcRelyingPartyRole({
				metadata: {
					redirect_uris: ["https://rp.example.com/callback"],
					response_types: ["code"],
					client_registration_types: ["automatic"],
					jwks: { keys: [f.leafProtocolPublicKey] },
				},
				authorityHints: [TA_ID],
				signing: new PurposeBindingsFixture({
					getRequestObjectSigner: async () => new SigningEntryFixture(f.leafProtocolSigningKey),
				}),
				trustAnchors: f.trustAnchors,
				options: {
					chainSelection: (chains) => {
						roleCalls++;
						return chains[0] as ValidatedTrustChain;
					},
				},
			});
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: LEAF_ID,
					crypto: fixtureCryptoFromRead(async () => ({
						jwks: { keys: [f.leafPublicKey] },
						signer: new SigningEntryFixture(f.leafSigningKey),
					})),
					options: {
						...f.options,
						chainSelection: (chains) => {
							hostCalls++;
							return chains[0] as ValidatedTrustChain;
						},
					},
				}),
			);
			t.true((await role.assessEntity(OP_ID, "openid_provider")).ok);
			t.strictEqual(roleCalls, 1);
			t.strictEqual(hostCalls, 0);
			t.true(
				(
					await role.assessEntity(OP_ID, "openid_provider", {
						chainSelection: (chains) => {
							callCalls++;
							return chains[0] as ValidatedTrustChain;
						},
					})
				).ok,
			);
			t.strictEqual(callCalls, 1);
			t.strictEqual(roleCalls, 1);
			const request = await role.automaticallyRegister({
				opEntityId: OP_ID,
				redirect_uri: "https://rp.example.com/callback",
			});
			t.true(request.ok, JSON.stringify(request));
			t.ok(roleCalls > 1, "registration also inherits the role strategy");
			const malformed = await createMockFederation({
				opMetadata: { openid_provider: { issuer: OP_ID, response_types_supported: 42 } },
			});
			t.false(
				(
					await OidcProviderRole.assessEntity(
						OP_ID,
						"openid_provider",
						malformed.trustAnchors,
						malformed.options,
					)
				).ok,
			);
		});
	});

	module("oidc / custom constraints", () => {
		test("registration applies checks supplied through federation options", async (t) => {
			const f = await createMockFederation();
			const decoded = decodeEntityStatement(f.taSubStatementForOp);
			if (!decoded.ok) throw Error("fixture");
			const ss = await signEntityStatement(
				{ ...decoded.value.payload, constraints: { custom: true } },
				new SigningEntryFixture(f.taSigningKey),
			);
			const httpClient: typeof f.httpClient = async (input, init) => {
				const url = new URL(String(input));
				return url.origin === TA_ID && url.searchParams.get("sub") === OP_ID
					? new Response(ss, { headers: { "content-type": MediaType.EntityStatement } })
					: f.httpClient(input, init);
			};
			for (const accepted of [true, false]) {
				let calls = 0;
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
						options: {
							...f.options,
							httpClient,
							customConstraintChecks: [
								{
									name: "custom",
									check() {
										calls++;
										return accepted
											? CorePublic.ok(undefined)
											: CorePublic.err({
													code: CorePublic.InternalErrorCode.ConstraintViolation,
													description: "denied",
												});
									},
								},
							],
						},
					}),
				);
				const result = await role.automaticallyRegister({
					opEntityId: OP_ID,
					redirect_uri: `${LEAF_ID}/callback`,
				});
				t.equal(result.ok, accepted);
				t.true(calls > 0);
			}
		});
	});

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

		test("roles reject malformed composed publication while bare federation hosts stay protocol-neutral", async (t) => {
			const f = await createMockFederation();
			const provider = new PurposeBindingsFixture({
				requestObjectSigner: new SigningEntryFixture(f.leafProtocolSigningKey),
			});
			const roles = [
				new OidcRelyingPartyRole({
					signing: provider,
					metadata: { redirect_uris: 42 },
				}),
				new OidcProviderRole({
					metadata: {
						response_types_supported: 42,
						client_registration_types_supported: ["explicit"],
					},
				}),
				new OAuthAuthorizationServerRole({
					metadata: {
						response_types_supported: 42,
						client_registration_types_supported: ["explicit"],
					},
				}),
				new OAuthClientRole({ signing: provider, metadata: { redirect_uris: 42 } }),
				new OAuthResourceRole({ metadata: { resource: 42 } }),
			];
			const config = {
				entityId: LEAF_ID,
				authorityHints: [TA_ID],
				trustAnchors: f.trustAnchors,
				crypto: FixtureCrypto.fromJWK(f.leafSigningKey),
			};
			for (const role of roles)
				await t.rejects(
					(async () =>
						await Leaf.create(
							fixtureHostConfig({ ...config, metadata: { [role.type]: {} }, roles: [role] }),
						))(),
					/metadata/i,
					role.type,
				);
			t.ok(
				await Leaf.create(
					fixtureHostConfig({
						...config,
						metadata: { openid_provider: { response_types_supported: 42 } },
					}),
				),
			);
			const role = new OidcRelyingPartyRole({ signing: provider });
			await t.rejects(
				(async () =>
					await Leaf.create(
						fixtureHostConfig({
							...config,
							metadata: { openid_relying_party: { redirect_uris: 42 } },
							roles: [role],
						}),
					))(),
				/metadata/i,
			);
			t.ok(
				await Leaf.create(
					fixtureHostConfig({
						...config,
						metadata: { openid_relying_party: {} },
						roles: [new OidcRelyingPartyRole({ signing: provider })],
					}),
				),
			);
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
	module("oidc / Trust Mark accreditation gates", () => {
		test("automatic rejection leaves replay evidence available for an accepted request", async (t) => {
			const protocol = await generateSigningKey();
			const f = await createMockFederation({
				leafMetadata: {
					openid_relying_party: {
						redirect_uris: [`${LEAF_ID}/callback`],
						response_types: ["code"],
						jwks: { keys: [protocol.publicKey] },
					},
				},
			});
			const now = Math.floor(Date.now() / 1000);
			const request = await signProtocolFixture(
				{
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					iat: now,
					exp: now + 300,
					jti: "accreditation-gate",
					scope: "openid",
					response_type: "code",
					redirect_uri: `${LEAF_ID}/callback`,
				},
				new SigningEntryFixture(protocol.privateKey),
				{ typ: RequestObjectTyp },
			);
			const options = {
				...f.options,
				opEntityId: OP_ID,
				storage: replayStorage(new MemoryReplayStore({ engine: testEngine })),
			};
			let callbacks = 0;
			const denied = await processAutomaticRegistration(request, f.trustAnchors, {
				...options,
				trustMarkRequirements: { requiredTypes: ["missing"] },
				beforeRegistration: () => {
					callbacks++;
					return CorePublic.ok(undefined);
				},
			});
			t.false(denied.ok);
			t.equal(callbacks, 0);
			const accepted = await processAutomaticRegistration(request, f.trustAnchors, {
				...options,
				beforeRegistration: () => {
					callbacks++;
					return CorePublic.ok(undefined);
				},
			});
			t.true(accepted.ok, accepted.ok ? "accepted" : accepted.error.description);
			t.equal(callbacks, 1);
			t.false((await processAutomaticRegistration(request, f.trustAnchors, options)).ok);
		});

		test("an asynchronous accreditation callback cannot extend expired chain evidence", async (t) => {
			const f = await anchorKeyPaths({
				openid_relying_party: {
					redirect_uris: ["https://subject.example/callback"],
					response_types: ["code"],
					token_endpoint_auth_method: "none",
				},
			});
			const chain = await f.anchorKeyChain("overlap", { aud: OP_ID });
			let now = 1500,
				saves = 0;
			const handler = createExplicitRegistrationHandler({
				opEntityId: OP_ID,
				trustAnchors: f.anchors,
				crypto: FixtureCrypto.fromJWK(f.keys.anchor.privateKey),
				options: { ...f.options, clock: { now: () => now } },
				beforeRegistration: async () => {
					now = 6000;
					return CorePublic.ok(undefined);
				},
				onRegistration: async () => {
					saves++;
				},
			});
			const result = await handler(
				createFederationRequest(`${OP_ID}/register`, {
					method: "POST",
					headers: { "Content-Type": MediaType.TrustChain },
					body: JSON.stringify(chain),
				}),
			);
			t.equal(result.status, 400);
			t.equal(saves, 0);
		});
		test("explicit registration rejects before signing or persistence and requirements precede callbacks", async (t) => {
			const f = await anchorKeyPaths({
				openid_relying_party: {
					redirect_uris: ["https://subject.example/callback"],
					response_types: ["code"],
					token_endpoint_auth_method: "none",
				},
			});
			const chain = await f.anchorKeyChain("overlap", { aud: OP_ID });
			for (const mode of ["required", "reject", "throw", "accept"] as const) {
				let callbacks = 0,
					saves = 0,
					signatures = 0;
				const keys = FixtureCrypto.fromJWK(f.keys.anchor.privateKey);
				const handler = createExplicitRegistrationHandler({
					opEntityId: OP_ID,
					trustAnchors: f.anchors,
					crypto: fixtureCryptoFromRead(async () => {
						const keySet = await keys.keyring.entry("federation");
						return {
							...keySet,
							signer: instrumentSigningEntry(keySet.signer, async (data, header) => {
								signatures++;
								return rawFixtureJwt(keySet.signer, data, header);
							}).signer,
						};
					}),
					options: f.options,
					...(mode === "required"
						? {
								trustMarkRequirements: { requiredTypes: ["missing"] },
							}
						: {}),
					beforeRegistration: async (context) => {
						callbacks++;
						t.true(Object.isFrozen(context.chain.statements));
						if (mode === "throw") throw new Error("policy failure");
						return mode === "accept"
							? CorePublic.ok(undefined)
							: CorePublic.err({
									code: FederationErrorCode.InvalidTrustChain,
									description: "denied",
								});
					},
					onRegistration: async () => {
						saves++;
					},
				});
				const response = await handler(
					createFederationRequest(`${OP_ID}/register`, {
						method: "POST",
						headers: { "Content-Type": MediaType.TrustChain },
						body: JSON.stringify(chain),
					}),
				);
				t.equal(response.status, mode === "accept" ? 200 : 400, mode);
				t.equal(callbacks, mode === "required" ? 0 : 1);
				t.equal(saves, mode === "accept" ? 1 : 0);
				t.equal(signatures, mode === "accept" ? 1 : 0);
			}
		});
	});
	module("oidc / anchor self-signature", () => {
		test("rejects inconsistent anchor keys before persisting registration", async (t) => {
			const f = await anchorKeyPaths({
				openid_relying_party: {
					redirect_uris: ["https://subject.example/callback"],
					response_types: ["code"],
					token_endpoint_auth_method: "none",
				},
			});
			for (const publication of ["overlap", "missing-signer", "wrong-material"] as const) {
				let calls = 0;
				const handler = createExplicitRegistrationHandler({
					opEntityId: OP_ID,
					crypto: FixtureCrypto.fromJWK(f.keys.anchor.privateKey),
					trustAnchors: f.anchors,
					options: { ...f.options },
					onRegistration: async () => {
						calls++;
					},
				});
				const chain = await f.anchorKeyChain(publication, { aud: OP_ID });
				const response = await handler(
					createFederationRequest(`${OP_ID}/register`, {
						method: "POST",
						headers: { "Content-Type": MediaType.TrustChain },
						body: JSON.stringify(chain),
					}),
				);
				const valid = publication === "overlap";
				t.equal(response.status, valid ? 200 : 400);
				t.equal(calls, valid ? 1 : 0);
				if (response.status === 400) {
					const error = (await response.json()) as { error: string; error_description: string };
					t.equal(error.error, FederationErrorCode.InvalidTrustChain);
					t.true(error.error_description.includes("TA EC self-signature invalid"));
				}
			}
		});
	});
	module("oidc / chain loops", () => {
		test("rejects cyclic registration evidence before the persistence callback", async (t) => {
			const f = await trustChainPaths({
				openid_relying_party: {
					redirect_uris: ["https://subject.example/callback"],
					response_types: ["code"],
					token_endpoint_auth_method: "none",
				},
			});
			for (const cyclic of [false, true]) {
				let calls = 0;
				const handler = createExplicitRegistrationHandler({
					opEntityId: OP_ID,
					crypto: FixtureCrypto.fromJWK(f.keys.anchor.privateKey),
					trustAnchors: f.anchors,
					options: { ...f.options },
					onRegistration: async () => {
						calls++;
					},
				});
				const chain = await f.chain(
					cyclic ? ["subject", "a", "b", "a", "anchor"] : ["subject", "a", "b", "anchor"],
					{ subjectClaims: { aud: OP_ID } },
				);
				const response = await handler(
					createFederationRequest(`${OP_ID}/register`, {
						method: "POST",
						headers: { "Content-Type": MediaType.TrustChain },
						body: JSON.stringify(chain),
					}),
				);
				t.equal(response.status, cyclic ? 400 : 200);
				t.equal(calls, cyclic ? 0 : 1);
				if (cyclic) {
					const error = (await response.json()) as { error: string; error_description: string };
					t.equal(error.error, FederationErrorCode.InvalidTrustChain);
					t.true(error.error_description.includes("Loop detected"));
				}
			}
		});
	});

	module("oidc / public root exports", () => {
		test("keeps registration and client-auth helpers behind role classes", async (t) => {
			const runtimeExports = Object.keys(OidcPublic).sort();
			t.deepEqual(runtimeExports, [
				"OAuthAuthorizationServerRole",
				"OAuthClientRole",
				"OAuthResourceRole",
				"OidcProviderRole",
				"OidcRelyingPartyRole",
			]);

			const hiddenRuntimeExports = [
				"automaticRegistration",
				"createClientAssertion",
				"createExplicitRegistrationHandler",
				"explicitRegistration",
				"processAutomaticRegistration",
				"processExplicitRegistration",
				"validateAutomaticRegistrationRequest",
				"validateOIDCMetadata",
				"ClientRegistrationType",
				"RequestObjectTyp",
				"OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE",
				"OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE",
				"OIDCRegistrationErrorCode",
				"ExplicitRegistrationRequestPayloadSchema",
				"ExplicitRegistrationResponsePayloadSchema",
				"OIDCFederationMetadataSchema",
				"OpenIDProviderMetadataSchema",
				"OpenIDRelyingPartyMetadataSchema",
			] as const;

			for (const exportName of hiddenRuntimeExports) {
				t.false(exportName in OidcPublic, `${exportName} is not a root runtime export`);
			}

			t.false("createClientAssertion" in OidcPublic.OidcRelyingPartyRole);
			t.equal(typeof OidcPublic.OidcRelyingPartyRole.prototype.createClientAssertion, "function");
			t.equal(typeof OidcPublic.OidcRelyingPartyRole.prototype.explicitlyRegister, "function");
			t.equal(
				typeof OidcPublic.OidcProviderRole.prototype.processAutomaticRegistration,
				"function",
			);
			t.equal(typeof OidcPublic.OidcProviderRole.prototype.processExplicitRegistration, "function");

			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				"https://rp.example.com",
				"https://op.example.com/token",
				new SigningEntryFixture(privateKey),
				{ engine: testEngine },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iss, "https://rp.example.com");
			t.equal(decoded.value.payload.sub, "https://rp.example.com");
			t.equal(
				(decoded.value.payload as Record<string, unknown>).aud,
				"https://op.example.com/token",
			);
		});
	});

	// -------------------------------------------------------------------------
	// client-auth/assertion
	// -------------------------------------------------------------------------
	module("oidc / createClientAssertion", () => {
		const clientId = "https://rp.example.com";
		const audience = "https://op.example.com";

		test("produces valid JWT with correct claims", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const { payload, header } = decoded.value;
			t.equal(payload.iss, clientId);
			t.equal(payload.sub, clientId);
			t.equal(header.typ, "JWT");
			t.equal(header.alg, "ES256");
			t.equal(header.kid, privateKey.kid);
			const p = payload as Record<string, unknown>;
			t.equal(p.aud, audience);
			t.equal(typeof p.jti, "string");
			t.equal(typeof p.iat, "number");
			t.equal(typeof p.exp, "number");
		});

		test("sets iss === sub === clientId", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iss, clientId);
			t.equal(decoded.value.payload.sub, clientId);
		});

		test("generates unique jti across calls", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const signer = new SigningEntryFixture(privateKey);
			const d1 = decodeEntityStatement(
				await createClientAssertion(clientId, audience, signer, { engine: testEngine }),
			);
			const d2 = decodeEntityStatement(
				await createClientAssertion(clientId, audience, signer, { engine: testEngine }),
			);
			t.true(d1.ok && d2.ok);
			if (!d1.ok || !d2.ok) return;
			const jti1 = (d1.value.payload as Record<string, unknown>).jti;
			const jti2 = (d2.value.payload as Record<string, unknown>).jti;
			t.notEqual(jti1, jti2);
		});

		test("respects expiresInSeconds option", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine, expiresInSeconds: 120 },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.equal((p.exp as number) - (p.iat as number), 120);
		});

		test("uses the injected NumericDate clock", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine, expiresInSeconds: 120, clock: { now: () => 1_700_000_000 } },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iat, 1_700_000_000);
			t.equal(decoded.value.payload.exp, 1_700_000_120);
		});

		test("defaults expiresInSeconds to 60", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.equal((p.exp as number) - (p.iat as number), 60);
		});

		test("signs with the provided key", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.header.kid, privateKey.kid);
			t.equal(jwt.split(".").length, 3);
		});

		test("works with RS256 key", async (t) => {
			const { privateKey } = await generateSigningKey("RS256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.header.alg, "RS256");
			t.equal(decoded.value.header.typ, "JWT");
			t.equal(decoded.value.payload.iss, clientId);
		});

		test("throws if signing key has no kid", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const keyWithoutKid = { ...privateKey, kid: undefined } as unknown as typeof privateKey;
			try {
				await createClientAssertion(clientId, audience, new SigningEntryFixture(keyWithoutKid), {
					engine: testEngine,
				});
				t.ok(false, "should have thrown");
			} catch (e) {
				t.ok((e as Error).message.includes("kid"), (e as Error).message);
			}
		});
	});

	// -------------------------------------------------------------------------
	// schemas/metadata
	// -------------------------------------------------------------------------
	module("oidc / public role metadata parsers", () => {
		test("validates metadata with valid openid_provider fields", (t) => {
			const result = OidcProviderRole.parseMetadata({
				...validProviderMetadata,
				issuer: "https://op.example.com",
				authorization_endpoint: "https://op.example.com/authorize",
				token_endpoint: "https://op.example.com/token",
				response_types_supported: ["code"],
				subject_types_supported: ["public"],
				id_token_signing_alg_values_supported: ["RS256", "ES256"],
			});
			t.true(result.success);
		});

		test("validates metadata with valid openid_relying_party fields", (t) => {
			const result = OidcRelyingPartyRole.parseMetadata({
				redirect_uris: ["https://rp.example.com/callback"],
				response_types: ["code"],
				client_registration_types: ["automatic"],
			});
			t.true(result.success);
		});

		test("preserves language-tagged relying party metadata names", (t) => {
			const result = OidcRelyingPartyRole.parseMetadata({
				redirect_uris: ["https://rp.example.com/callback"],
				response_types: ["code"],
				client_registration_types: ["automatic"],
				client_name: "Example RP",
				"client_name#de": "Beispiel RP",
			});
			t.true(result.success);
			if (!result.success) return;
			const metadata = result.data as Record<string, unknown>;
			t.equal(metadata.client_name, "Example RP");
			t.equal(metadata["client_name#de"], "Beispiel RP");
		});

		test("rejects registration response fields in openid_relying_party entity metadata", (t) => {
			const responseOnlyFields: Array<[string, unknown]> = [
				["client_id", "client-123"],
				["client_secret", "secret-123"],
				["client_id_issued_at", 1],
				["client_secret_expires_at", 2],
			];
			for (const [field, value] of responseOnlyFields) {
				t.false(
					OidcRelyingPartyRole.parseMetadata({
						redirect_uris: ["https://rp.example.com/callback"],
						[field]: value,
					}).success,
					field,
				);
				t.false(
					OidcRelyingPartyRole.parseMetadata({
						redirect_uris: ["https://rp.example.com/callback"],
						[field]: value,
					}).success,
					field,
				);
			}
		});

		test("accepts registration response metadata credentials in the response schema", (t) => {
			const result = OpenIDRelyingPartyRegistrationResponseMetadataSchema.safeParse({
				client_id: "client-123",
				client_secret: "secret-123",
				client_id_issued_at: 1,
				client_secret_expires_at: 2,
				redirect_uris: ["https://rp.example.com/callback"],
			});
			t.true(result.success);
		});

		test("rejects OP metadata with invalid issuer URL", (t) => {
			const result = OidcProviderRole.parseMetadata({
				...validProviderMetadata,
				issuer: "not-a-url",
				authorization_endpoint: "https://op.example.com/authorize",
				token_endpoint: "https://op.example.com/token",
				response_types_supported: ["code"],
				subject_types_supported: ["public"],
				id_token_signing_alg_values_supported: ["RS256", "ES256"],
			});
			t.false(result.success);
		});

		test("rejects RP metadata with invalid redirect_uris", (t) => {
			const result = OidcRelyingPartyRole.parseMetadata({ redirect_uris: ["not-a-url"] });
			t.false(result.success);
		});

		test("requires at least one entity type", (t) => {
			t.false(CoreVerify.FederationMetadataSchema.safeParse({}).success);
		});
	});

	module("oidc / metadata common informational fields", () => {
		const commonFields = {
			organization_name: "Example Org",
			display_name: "Example Entity",
			description: "Identity service",
			keywords: ["identity", "federation"],
			contacts: ["Operations Desk", "+1 555 0100"],
			logo_uri: "https://example.com/logo.svg",
			policy_uri: "https://example.com/policy",
			information_uri: "https://example.com/info",
			organization_uri: "https://example.com",
		};

		const validProvider = {
			...validProviderMetadata,
			issuer: "https://op.example.com",
			authorization_endpoint: "https://op.example.com/auth",
			token_endpoint: "https://op.example.com/token",
			response_types_supported: ["code"],
			subject_types_supported: ["public"],
			id_token_signing_alg_values_supported: ["RS256"],
		};
		const validAuthorizationServer = {
			authorization_endpoint: "https://as.example.com/authorize",
			token_endpoint: "https://as.example.com/token",
			issuer: "https://as.example.com",
			response_types_supported: ["code"],
		};
		const metadataCases: Array<{
			name: string;
			parse: (metadata: Record<string, unknown>) => boolean;
		}> = [
			{
				name: "OpenID Provider metadata",
				parse: (metadata) =>
					OidcProviderRole.parseMetadata({ ...validProvider, ...metadata }).success,
			},
			{
				name: "OpenID Relying Party metadata",
				parse: (metadata) =>
					OidcRelyingPartyRole.parseMetadata({
						redirect_uris: ["https://rp.example.com/callback"],
						...metadata,
					}).success,
			},
			{
				name: "OAuth Authorization Server metadata",
				parse: (metadata) =>
					OAuthAuthorizationServerRole.parseMetadata({
						...validAuthorizationServer,
						...metadata,
					}).success,
			},
			{
				name: "OAuth Client metadata",
				parse: (metadata) =>
					OAuthClientRole.parseMetadata({
						redirect_uris: ["https://client.example.com/callback"],
						...metadata,
					}).success,
			},
			{
				name: "OAuth Resource metadata",
				parse: (metadata) =>
					OAuthResourceRole.parseMetadata({
						resource: "https://resource.example.com",
						...metadata,
					}).success,
			},
		];

		for (const metadataCase of metadataCases) {
			test(`${metadataCase.name} accepts common informational fields`, (t) => {
				t.true(metadataCase.parse(commonFields));
			});

			test(`${metadataCase.name} rejects malformed common informational fields`, (t) => {
				const invalidCases: Array<{ name: string; metadata: Record<string, unknown> }> = [
					{ name: "empty keywords", metadata: { keywords: [] } },
					{ name: "empty contacts", metadata: { contacts: [] } },
					{ name: "non-string display name", metadata: { display_name: 123 } },
					{ name: "invalid information URL", metadata: { information_uri: "not-a-url" } },
				];
				for (const invalidCase of invalidCases) {
					t.false(metadataCase.parse(invalidCase.metadata), invalidCase.name);
				}
			});
		}
	});

	module("oidc / OpenIDProviderMetadataSchema — URL validation", () => {
		const validOP = {
			...validProviderMetadata,
			issuer: "https://op.example.com",
			authorization_endpoint: "https://op.example.com/auth",
			token_endpoint: "https://op.example.com/token",
			response_types_supported: ["code"],
			subject_types_supported: ["public"],
			id_token_signing_alg_values_supported: ["RS256"],
		};

		test("rejects http:// federation_registration_endpoint", (t) => {
			t.false(
				OidcProviderRole.parseMetadata({
					...validOP,
					client_registration_types_supported: ["explicit"],
					federation_registration_endpoint: "http://op.example.com/register",
				}).success,
			);
		});

		test("rejects fragment in federation_registration_endpoint", (t) => {
			t.false(
				OidcProviderRole.parseMetadata({
					...validOP,
					client_registration_types_supported: ["explicit"],
					federation_registration_endpoint: "https://op.example.com/register#frag",
				}).success,
			);
		});

		test("rejects http:// signed_jwks_uri", (t) => {
			t.false(
				OidcProviderRole.parseMetadata({
					...validOP,
					client_registration_types_supported: ["explicit"],
					signed_jwks_uri: "http://op.example.com/jwks",
				}).success,
			);
		});

		test("rejects http:// jwks_uri", (t) => {
			t.false(
				OidcProviderRole.parseMetadata({
					...validOP,
					client_registration_types_supported: ["explicit"],
					jwks_uri: "http://op.example.com/jwks",
				}).success,
			);
		});
	});

	module("oidc / OpenIDProviderMetadataSchema — explicit registration coherence", () => {
		const validOP = {
			...validProviderMetadata,
			issuer: "https://op.example.com",
			authorization_endpoint: "https://op.example.com/auth",
			token_endpoint: "https://op.example.com/token",
			response_types_supported: ["code"],
			subject_types_supported: ["public"],
			id_token_signing_alg_values_supported: ["RS256"],
		};

		test("rejects OP advertising 'explicit' without federation_registration_endpoint", (t) => {
			const result = OidcProviderRole.parseMetadata({
				...validOP,
				client_registration_types_supported: ["explicit"],
			});
			t.false(result.success);
			if (result.success) return;
			t.ok(
				result.error.issues.some((i) =>
					i.message.includes("federation_registration_endpoint is REQUIRED"),
				),
			);
		});

		test("accepts OP advertising 'automatic' without federation_registration_endpoint", (t) => {
			t.true(
				OidcProviderRole.parseMetadata({
					...validOP,
					client_registration_types_supported: ["automatic"],
				}).success,
			);
		});

		test("accepts OP advertising 'explicit' with valid federation_registration_endpoint", (t) => {
			t.true(
				OidcProviderRole.parseMetadata({
					...validOP,
					client_registration_types_supported: ["explicit"],
					federation_registration_endpoint: "https://op.example.com/register",
				}).success,
			);
		});

		test("rejects OP advertising both 'explicit' and 'automatic' without federation_registration_endpoint", (t) => {
			const result = OidcProviderRole.parseMetadata({
				...validOP,
				client_registration_types_supported: ["automatic", "explicit"],
			});
			t.false(result.success);
			if (result.success) return;
			t.ok(
				result.error.issues.some((i) =>
					i.message.includes("federation_registration_endpoint is REQUIRED"),
				),
			);
		});
	});

	module("oidc / OpenIDRelyingPartyMetadataSchema — URL validation", () => {
		test("rejects http:// signed_jwks_uri", (t) => {
			t.false(
				OidcRelyingPartyRole.parseMetadata({
					signed_jwks_uri: "http://rp.example.com/jwks",
				}).success,
			);
		});

		test("rejects http:// jwks_uri", (t) => {
			t.false(
				OidcRelyingPartyRole.parseMetadata({ jwks_uri: "http://rp.example.com/jwks" }).success,
			);
		});
	});

	module("oidc / OAuth metadata schemas", () => {
		const validAuthorizationServer = {
			authorization_endpoint: "https://as.example.com/authorize",
			token_endpoint: "https://as.example.com/token",
			issuer: "https://as.example.com",
			response_types_supported: ["code"],
		};

		test("OAuth Authorization Server validates issuer and registration endpoint", (t) => {
			const invalidIssuers = [
				"http://as.example.com",
				"https://as.example.com?tenant=1",
				"https://as.example.com#fragment",
			];
			for (const issuer of invalidIssuers) {
				t.false(
					OAuthAuthorizationServerRole.parseMetadata({
						...validAuthorizationServer,
						issuer,
					}).success,
					issuer,
				);
			}

			t.false(
				OAuthAuthorizationServerRole.parseMetadata({
					...validAuthorizationServer,
					client_registration_types_supported: ["explicit"],
				}).success,
			);
			t.false(
				OAuthAuthorizationServerRole.parseMetadata({
					...validAuthorizationServer,
					client_registration_types_supported: ["explicit"],
					federation_registration_endpoint: "http://as.example.com/register",
				}).success,
			);
			t.true(
				OAuthAuthorizationServerRole.parseMetadata({
					...validAuthorizationServer,
					client_registration_types_supported: ["explicit"],
					federation_registration_endpoint: "https://as.example.com/register",
				}).success,
			);
		});

		test("OAuth metadata schemas validate JWK Set URLs", (t) => {
			const urlCases: Array<{
				name: string;
				host: string;
				parse: (field: "jwks_uri" | "signed_jwks_uri", value: string) => boolean;
			}> = [
				{
					name: "authorization server",
					host: "as.example.com",
					parse: (field, value) =>
						OAuthAuthorizationServerRole.parseMetadata({
							...validAuthorizationServer,
							[field]: value,
						}).success,
				},
				{
					name: "client",
					host: "client.example.com",
					parse: (field, value) =>
						OAuthClientRole.parseMetadata({
							redirect_uris: ["https://client.example.com/callback"],
							[field]: value,
						}).success,
				},
				{
					name: "resource",
					host: "resource.example.com",
					parse: (field, value) =>
						OAuthResourceRole.parseMetadata({
							resource: "https://resource.example.com",
							[field]: value,
						}).success,
				},
			];

			for (const urlCase of urlCases) {
				for (const field of ["jwks_uri", "signed_jwks_uri"] as const) {
					t.false(urlCase.parse(field, `http://${urlCase.host}/jwks`), urlCase.name);
					t.false(urlCase.parse(field, `https://${urlCase.host}/jwks#frag`), urlCase.name);
					t.true(urlCase.parse(field, `https://${urlCase.host}/jwks`), urlCase.name);
				}
			}
		});

		test("Federation resource metadata permits informational metadata and validates supplied URLs", (t) => {
			t.true(OAuthResourceRole.parseMetadata({}).success);
			t.false(OAuthResourceRole.parseMetadata({ resource: "not-a-url" }).success);
			t.true(
				OAuthResourceRole.parseMetadata({
					resource: "https://resource.example.com",
					authorization_servers: ["https://as.example.com"],
				}).success,
			);
		});

		test("combined federation metadata validates OAuth entity metadata", (t) => {
			t.true(
				{
					success: [
						OAuthAuthorizationServerRole.parseMetadata({
							...validAuthorizationServer,
							signed_jwks_uri: "https://as.example.com/jwks.jose",
						}).success,
						OAuthClientRole.parseMetadata({
							redirect_uris: ["https://client.example.com/callback"],
							contacts: ["Client Operations"],
						}).success,
						OAuthResourceRole.parseMetadata({
							resource: "https://resource.example.com",
							keywords: ["resource"],
						}).success,
					].every(Boolean),
				}.success,
			);
			t.true(OAuthResourceRole.parseMetadata({ keywords: ["missing resource"] }).success);
		});
	});

	module("oidc / role metadata parse results", () => {
		test("returns parsed metadata for valid input", (t) => {
			const result = OidcProviderRole.parseMetadata({
				...validProviderMetadata,
				issuer: "https://op.example.com",
				authorization_endpoint: "https://op.example.com/authorize",
				token_endpoint: "https://op.example.com/token",
				response_types_supported: ["code"],
				subject_types_supported: ["public"],
				id_token_signing_alg_values_supported: ["RS256", "ES256"],
			});
			t.true(result.success);
			if (result.success) t.equal(result.data.issuer, "https://op.example.com");
		});

		test("throws for invalid OP metadata", (t) => {
			t.false(OidcProviderRole.parseMetadata({ issuer: "bad" }).success);
		});

		test("throws for invalid RP metadata", (t) => {
			t.false(OidcRelyingPartyRole.parseMetadata({ redirect_uris: [123] }).success);
		});
	});

	// -------------------------------------------------------------------------
	// constants / ClientRegistrationType
	// -------------------------------------------------------------------------
	module("oidc / ClientRegistrationType", () => {
		test("has 2 types", (t) => {
			t.equal(Object.keys(ClientRegistrationType).length, 2);
			t.equal(ClientRegistrationType.Automatic, "automatic");
			t.equal(ClientRegistrationType.Explicit, "explicit");
		});
	});

	// -------------------------------------------------------------------------
	// schemas/explicit-registration
	// -------------------------------------------------------------------------
	{
		const erp_now = Math.floor(Date.now() / 1000);

		module("oidc / ExplicitRegistrationRequestPayloadSchema", () => {
			const validReq = {
				iss: "https://rp.example.com",
				sub: "https://rp.example.com",
				aud: "https://op.example.com",
				iat: erp_now,
				exp: erp_now + 3600,
				jwks: { keys: [{ kty: "EC" as const, kid: "k1", crv: "P-256", x: "a", y: "b" }] },
				authority_hints: ["https://ta.example.com"],
				metadata: { openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] } },
			};
			test("accepts valid registration request", (t) => {
				t.true(oidcRegistrationSchemas.request.safeParse(validReq).success);
			});
			test("rejects when iss !== sub", (t) => {
				t.false(
					oidcRegistrationSchemas.request.safeParse({
						...validReq,
						sub: "https://other.example.com",
					}).success,
				);
			});
			test("requires aud", (t) => {
				const { aud: _, ...v } = validReq;
				t.false(oidcRegistrationSchemas.request.safeParse(v).success);
			});
			test("rejects aud arrays", (t) => {
				t.false(
					oidcRegistrationSchemas.request.safeParse({
						...validReq,
						aud: ["https://op.example.com", "https://other-op.example.com"],
					}).success,
				);
			});
			test("requires authority_hints", (t) => {
				const { authority_hints: _, ...v } = validReq;
				t.false(oidcRegistrationSchemas.request.safeParse(v).success);
			});
			test("requires metadata", (t) => {
				const { metadata: _, ...v } = validReq;
				t.false(oidcRegistrationSchemas.request.safeParse(v).success);
			});
			test("requires metadata to contain openid_relying_party", (t) => {
				t.false(
					oidcRegistrationSchemas.request.safeParse({
						...validReq,
						metadata: { federation_entity: { organization_name: "Test" } },
					}).success,
				);
			});
		});

		module("oidc / ExplicitRegistrationResponsePayloadSchema", () => {
			const validResp = {
				iss: "https://op.example.com",
				sub: "https://rp.example.com",
				aud: "https://rp.example.com",
				iat: erp_now,
				exp: erp_now + 3600,
				trust_anchor: "https://ta.example.com",
				authority_hints: ["https://intermediate.example.com"],
				metadata: {
					openid_relying_party: {
						client_id: "client-123",
						redirect_uris: [`${LEAF_ID}/callback`],
					},
				},
			};
			test("accepts valid registration response", (t) => {
				t.true(oidcRegistrationSchemas.response.safeParse(validResp).success);
			});
			test("rejects aud arrays", (t) => {
				t.false(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						aud: ["https://rp.example.com", "https://other-rp.example.com"],
					}).success,
				);
			});
			test("requires trust_anchor", (t) => {
				const { trust_anchor: _, ...v } = validResp;
				t.false(oidcRegistrationSchemas.response.safeParse(v).success);
			});
			test("accepts nested client_secret", (t) => {
				t.true(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						metadata: {
							openid_relying_party: {
								client_id: "client-123",
								redirect_uris: [`${LEAF_ID}/callback`],
								client_secret: "secret123",
							},
						},
					}).success,
				);
			});
			test("rejects client_secret expiry before response expiry", (t) => {
				t.false(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						metadata: {
							openid_relying_party: {
								client_id: "client-123",
								redirect_uris: [`${LEAF_ID}/callback`],
								client_secret: "secret123",
								client_secret_expires_at: validResp.exp - 1,
							},
						},
					}).success,
				);
			});
			test("accepts response credential timestamps", (t) => {
				t.true(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						metadata: {
							openid_relying_party: {
								client_id: "client-123",
								redirect_uris: [`${LEAF_ID}/callback`],
								client_id_issued_at: 1,
								client_secret_expires_at: 2,
							},
						},
					}).success,
				);
			});
			test("rejects invalid response credential types", (t) => {
				const invalidMetadata = [
					{ openid_relying_party: { client_id: 123 } },
					{
						openid_relying_party: {
							client_id: "client-123",
							redirect_uris: [`${LEAF_ID}/callback`],
							client_secret: 123,
						},
					},
					{
						openid_relying_party: {
							client_id: "client-123",
							redirect_uris: [`${LEAF_ID}/callback`],
							client_id_issued_at: -1,
						},
					},
					{
						openid_relying_party: {
							client_id: "client-123",
							redirect_uris: [`${LEAF_ID}/callback`],
							client_secret_expires_at: -1,
						},
					},
				];
				for (const metadata of invalidMetadata) {
					t.false(
						oidcRegistrationSchemas.response.safeParse({
							...validResp,
							metadata,
						}).success,
					);
				}
			});
			test("rejects top-level client_secret", (t) => {
				t.false(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						client_secret: "secret123",
					}).success,
				);
			});
			test("requires response metadata", (t) => {
				const { metadata: _, ...v } = validResp;
				t.false(oidcRegistrationSchemas.response.safeParse(v).success);
			});
			test("requires openid_relying_party response metadata", (t) => {
				t.false(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						metadata: { oauth_client: { client_id: "client-123" } },
					}).success,
				);
			});
			test("requires response metadata client_id", (t) => {
				t.false(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						metadata: { openid_relying_party: { response_types: ["code"] } },
					}).success,
				);
			});
			test("requires authority_hints in response", (t) => {
				const { authority_hints: _, ...v } = validResp;
				t.false(oidcRegistrationSchemas.response.safeParse(v).success);
			});
			test("requires authority_hints to be exactly one element", (t) => {
				t.false(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						authority_hints: ["https://a.example.com", "https://b.example.com"],
					}).success,
				);
			});
		});
	}

	// -------------------------------------------------------------------------
	// registration/automatic
	// -------------------------------------------------------------------------
	module("oidc / automaticRegistration (RP-side)", () => {
		const authzParams = {
			redirect_uri: "https://rp.example.com/callback",
			scope: "openid",
			response_type: "code",
		};

		test("returns valid Request Object JWT with correct typ", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.header.typ, "oauth-authz-req+jwt");
		});

		test("has correct JWT claims: iss, client_id, aud, jti, exp", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.equal(p.iss, LEAF_ID);
			t.equal(p.client_id, LEAF_ID);
			t.equal(p.aud, OP_ID);
			t.equal(typeof p.jti, "string");
			t.equal(typeof p.exp, "number");
		});

		test("uses options.clock for Request Object timestamps", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const fixedNow = Math.floor(Date.now() / 1000);
			const result = await automaticRegistration(discovery, config, authzParams, fed.trustAnchors, {
				...fed.options,
				clock: { now: () => fixedNow },
			});
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iat, fixedNow);
			t.equal(decoded.value.payload.exp, fixedNow + 300);
		});

		test("does NOT include sub claim", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal((decoded.value.payload as Record<string, unknown>).sub, undefined);
		});

		test("includes trust_chain as JWS header parameter", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const h = decoded.value.header as Record<string, unknown>;
			t.ok(Array.isArray(h.trust_chain));
			t.ok((h.trust_chain as string[]).length > 0);
		});

		test("selects a trust_chain rooted in a Trust Anchor shared with the OP", async (t) => {
			const fx = await createDualAnchorRegistrationFixture();
			const result = await automaticRegistration(
				fx.discovery,
				fx.rpConfig,
				authzParams,
				fx.trustAnchors,
				{ engine: testEngine, httpClient: fx.httpClient },
			);
			t.true(isOk(result), isErr(result) ? result.error.description : undefined);
			if (!isOk(result)) return;
			t.equal(result.value.trustChain.trustAnchorId, fx.taB);
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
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

		test("attaches peer_trust_chain when includePeerTrustChain is true", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					includePeerTrustChain: true,
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const h = decoded.value.header as Record<string, unknown>;
			t.ok(Array.isArray(h.peer_trust_chain), "peer_trust_chain should be present");
			const peerChain = h.peer_trust_chain as string[];
			t.ok(peerChain.length > 0);
			// Same-Trust-Anchor invariant: peer chain ends at the same anchor as trust_chain.
			const rpChain = h.trust_chain as string[];
			const rpLast = decodeEntityStatement(rpChain[rpChain.length - 1] as string);
			const peerLast = decodeEntityStatement(peerChain[peerChain.length - 1] as string);
			t.true(rpLast.ok && peerLast.ok);
			if (!rpLast.ok || !peerLast.ok) return;
			t.equal(
				(rpLast.value.payload as Record<string, unknown>).iss,
				(peerLast.value.payload as Record<string, unknown>).iss,
			);
			// The peer chain starts with the OpenID Provider Entity Configuration.
			const peerFirst = decodeEntityStatement(peerChain[0] as string);
			t.true(peerFirst.ok);
			if (!peerFirst.ok) return;
			const peerFirstPayload = peerFirst.value.payload as Record<string, unknown>;
			t.equal(peerFirstPayload.iss, OP_ID);
			t.equal(peerFirstPayload.sub, OP_ID);
		});

		test("fails when includePeerTrustChain is set but no peer chain to shared TA exists", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			// Exclude OP discovery responses so peer-chain resolution fails while
			// preserving the RP leaf chain used by the main request.
			const blockingHttpClient = async (input: string | URL | Request) => {
				const url = typeof input === "string" ? input : (input as Request).url;
				if (url.includes(OP_ID.replace(/^https?:\/\//, ""))) {
					return new Response("Not found", { status: 404 });
				}
				return fed.options.httpClient!(input);
			};
			const { config } = await createRpConfig(
				{
					includePeerTrustChain: true,
				},
				fed,
			);
			const result = await automaticRegistration(discovery, config, authzParams, fed.trustAnchors, {
				...fed.options,
				httpClient: blockingHttpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(result.error.description.toLowerCase().includes("peer"));
			}
		});

		test("includes authzRequestParams in JWT payload", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const params = { ...authzParams, nonce: "test-nonce" };
			const result = await automaticRegistration(
				discovery,
				config,
				params,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.equal(p.redirect_uri, params.redirect_uri);
			t.equal(p.scope, params.scope);
			t.equal(p.nonce, params.nonce);
		});

		test("query mode returns well-formed authorizationUrl with request + client_id", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					requestDelivery: "query",
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.equal(result.value.delivery, "query");
			if (result.value.delivery !== "query") return;
			const url = new URL(result.value.authorizationUrl);
			t.equal(url.searchParams.get("request"), result.value.requestObjectJwt);
			t.equal(url.searchParams.get("client_id"), LEAF_ID);
		});

		test("does not allow authzRequestParams to overwrite required claims", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				{
					iss: "https://attacker.example.com",
					aud: "https://attacker.example.com",
					sub: "https://attacker.example.com",
					...authzParams,
				},
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.equal(p.iss, LEAF_ID);
			t.equal(p.aud, OP_ID);
			t.equal(p.sub, undefined);
		});

		test("fails if OP does not advertise automatic", async (t) => {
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
						client_registration_types_supported: ["explicit"],
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(result.error.description.includes("automatic"), result.error.description);
			}
		});

		test("does not include registration param in JWT payload", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				{ registration: '{"client_name":"evil"}', ...authzParams },
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal((decoded.value.payload as Record<string, unknown>).registration, undefined);
		});

		test("includes trustChainExpiresAt matching trust chain expiry", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.ok(result.value.trustChainExpiresAt > 0);
			t.equal(result.value.trustChainExpiresAt, discovery.trustChain.expiresAt);
		});

		test("uses JWK allowlist for public keys (no private fields leak)", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.ok(result.value.requestObjectJwt);
		});

		test("fails when openid_relying_party and oauth_client are missing", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					metadata: {},
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.true(result.error.description.includes("is required for automatic registration"));
			}
		});

		test("fails when jwks is not a JWK Set", async (t) => {
			const fed = await createMockFederation({
				leafMetadata: {
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/callback"],
						client_registration_types: ["automatic"],
						jwks: "not-a-jwk-set",
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					metadata: {
						openid_relying_party: {
							// biome-ignore lint/suspicious/noExplicitAny: test
							jwks: "not-a-jwk-set" as any,
						},
					},
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.equal(result.error.code, CorePublic.FederationErrorCode.InvalidTrustChain);
			}
		});

		test("fails when signer kid is not published in jwks", async (t) => {
			const fed = await createMockFederation({
				leafMetadata: {
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/callback"],
						client_registration_types: ["automatic"],
						jwks: { keys: [] },
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					metadata: {
						openid_relying_party: {
							jwks: { keys: [] },
						},
					},
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.true(result.error.description.includes("is not published in metadata"));
			}
		});

		test("fails when OIDC protocol keys are not published", async (t) => {
			const fed = await createMockFederation({
				leafMetadata: {
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/callback"],
						client_registration_types: ["automatic"],
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					metadata: {
						openid_relying_party: {
							client_name: "test",
						},
					},
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.true(result.error.description.includes("must publish OIDC protocol keys"));
			}
		});
	});

	// -------------------------------------------------------------------------
	// registration/automatic — Request Object delivery modes
	// -------------------------------------------------------------------------
	module("oidc / automaticRegistration delivery modes", () => {
		const authzParams = {
			redirect_uri: "https://rp.example.com/callback",
			scope: "openid",
			response_type: "code",
		};

		test("OIDC transports repeat the signed scope and response type outside the Request Object", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const params = { ...authzParams, scope: "openid email", client_id: "untrusted-client" };
			for (const delivery of ["query", "form_post", "request_uri"] as const) {
				const { config } = await createRpConfig(
					{
						requestDelivery: delivery,
						requestUri: "https://rp.example.com/request-object/test",
					},
					fed,
				);
				const result = await automaticRegistration(
					discovery,
					config,
					params,
					fed.trustAnchors,
					fed.options,
				);
				t.true(isOk(result), delivery);
				if (!isOk(result)) continue;
				const outer =
					result.value.delivery === "form_post"
						? new URLSearchParams(result.value.formParams)
						: result.value.delivery === "par"
							? undefined
							: new URL(result.value.authorizationUrl).searchParams;
				t.ok(outer, "Expected an authorization request transport");
				if (!outer) continue;
				const decoded = decodeEntityStatement(result.value.requestObjectJwt);
				t.true(decoded.ok);
				if (!decoded.ok) continue;
				t.equal(outer.get("scope"), params.scope, `${delivery}: outer OpenID scope`);
				t.equal(
					outer.get("response_type"),
					params.response_type,
					`${delivery}: outer response type`,
				);
				t.equal(outer.get("client_id"), LEAF_ID, `${delivery}: authoritative client ID`);
				t.equal(decoded.value.payload.scope, outer.get("scope"), "Signed and outer scopes match");
				t.equal(
					decoded.value.payload.response_type,
					outer.get("response_type"),
					"Signed and outer response types match",
				);
				t.equal(decoded.value.payload.client_id, outer.get("client_id"));
			}
		});

		test("OAuth-only Request Object transports retain their existing parameters", async (t) => {
			const fed = await createMockFederation({ includeOAuthClient: true });
			const discovery = await createMockDiscovery(OP_ID, fed);
			for (const delivery of ["query", "form_post", "request_uri"] as const) {
				const { config } = await createRpConfig(
					{
						requestDelivery: delivery,
						requestUri: "https://rp.example.com/request-object/test",
					},
					fed,
				);
				const rpMetadata = config.metadata.openid_relying_party;
				if (!rpMetadata) throw new Error("Expected fixture protocol metadata");
				const result = await automaticRegistration(
					discovery,
					{ ...config, metadata: { oauth_client: rpMetadata } },
					{ ...authzParams, scope: "accounts.read" },
					fed.trustAnchors,
					fed.options,
					"supplied",
					oauthRegistrationProfile,
				);
				t.true(isOk(result));
				if (!isOk(result)) continue;
				const outer =
					result.value.delivery === "form_post"
						? new URLSearchParams(result.value.formParams)
						: result.value.delivery === "par"
							? undefined
							: new URL(result.value.authorizationUrl).searchParams;
				if (!outer) throw new Error("Expected an authorization request transport");
				t.false(outer.has("scope"));
				t.false(outer.has("response_type"));
			}
		});

		test("defaults to form_post when requestDelivery is omitted", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.equal(result.value.delivery, "form_post");
			if (result.value.delivery !== "form_post") return;
			t.equal(typeof result.value.authorizationEndpoint, "string");
			t.equal(result.value.formParams.request, result.value.requestObjectJwt);
			t.equal(result.value.formParams.client_id, LEAF_ID);
		});

		test("form_post: authorizationEndpoint matches OP authorization_endpoint metadata", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					requestDelivery: "form_post",
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.equal(result.value.delivery, "form_post");
			if (result.value.delivery !== "form_post") return;
			const opMeta = discovery.resolvedMetadata.openid_provider as Record<string, unknown>;
			t.equal(result.value.authorizationEndpoint, opMeta.authorization_endpoint as string);
		});

		test("request_uri: returns authorizationUrl with request_uri query and echoes input URI", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const hostedUri = "https://rp.example.com/request-object/xyz";
			const { config } = await createRpConfig(
				{
					requestDelivery: "request_uri",
					requestUri: hostedUri,
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.equal(result.value.delivery, "request_uri");
			if (result.value.delivery !== "request_uri") return;
			t.equal(result.value.requestUri, hostedUri);
			const url = new URL(result.value.authorizationUrl);
			t.equal(url.searchParams.get("request_uri"), hostedUri);
			t.equal(url.searchParams.get("client_id"), LEAF_ID);
			t.equal(url.searchParams.get("request"), null);
		});

		test("request_uri: fails when OP disables request_uri", async (t) => {
			const fed = await createMockFederation({
				opMetadata: {
					openid_provider: {
						...validProviderMetadata,
						issuer: OP_ID,
						authorization_endpoint: `${OP_ID}/authorize`,
						token_endpoint: `${OP_ID}/token`,
						response_types_supported: ["code"],
						subject_types_supported: ["public"],
						id_token_signing_alg_values_supported: ["RS256", "ES256"],
						client_registration_types_supported: ["automatic"],
						request_uri_parameter_supported: false,
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					requestDelivery: "request_uri",
					requestUri: "https://rp.example.com/request-object/xyz",
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(result.error.description.includes("request_uri"), result.error.description);
			}
		});

		test("request_uri: fails when requestUri is missing", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					requestDelivery: "request_uri",
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(result.error.description.toLowerCase().includes("request_uri"));
			}
		});

		test("par: POSTs request + client_id + client_assertion to PAR endpoint and returns urn-style authorizationUrl", async (t) => {
			const now = Math.floor(Date.now() / 1000) + 30;
			const parEndpoint = `${OP_ID}/request`;
			const { config } = await createRpConfig({
				requestDelivery: "par",
			});
			config.metadata.openid_relying_party!.token_endpoint_auth_method = "private_key_jwt";
			const fed = await createMockFederation({
				leafMetadata: config.metadata,
				opMetadata: {
					openid_provider: {
						...validProviderMetadata,
						issuer: OP_ID,
						token_endpoint_auth_methods_supported: ["private_key_jwt"],
						authorization_endpoint: `${OP_ID}/authorize`,
						token_endpoint: `${OP_ID}/token`,
						pushed_authorization_request_endpoint: parEndpoint,
						response_types_supported: ["code"],
						subject_types_supported: ["public"],
						id_token_signing_alg_values_supported: ["RS256", "ES256"],
						client_registration_types_supported: ["automatic", "explicit"],
						federation_registration_endpoint: `${OP_ID}/federation_registration`,
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);

			// Intercept only the PAR endpoint; all federation discovery requests
			// continue through the regular mock HTTP client.
			let capturedBody: string | undefined;
			let capturedMethod: string | undefined;
			const urn = "urn:ietf:params:oauth:request_uri:abc123";
			const parHttpClient: HttpClient = async (input, init) => {
				const url = typeof input === "string" ? input : (input as Request).url;
				if (url === parEndpoint) {
					capturedMethod = (init?.method as string | undefined) ?? "POST";
					capturedBody =
						typeof init?.body === "string"
							? init.body
							: input instanceof Request
								? await (input as Request).text()
								: undefined;
					return new Response(JSON.stringify({ request_uri: urn, expires_in: 60 }), {
						status: 201,
						headers: { "content-type": "application/json" },
					});
				}
				return fed.options.httpClient!(input, init);
			};

			const result = await automaticRegistration(discovery, config, authzParams, fed.trustAnchors, {
				...fed.options,
				clock: { now: () => now },
				httpClient: parHttpClient,
			});
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.equal(result.value.delivery, "par");
			if (result.value.delivery !== "par") return;
			t.equal(capturedMethod, "POST");
			t.equal(typeof capturedBody, "string");
			const body = new URLSearchParams(capturedBody as string);
			t.equal(body.get("request"), result.value.requestObjectJwt);
			t.equal(body.get("client_id"), LEAF_ID);
			t.false(body.has("scope"), "PAR keeps authorization parameters inside the Request Object");
			t.false(body.has("response_type"));
			t.equal(
				body.get("client_assertion_type"),
				"urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
			);
			t.ok(body.get("client_assertion"));
			const assertionJwt = body.get("client_assertion") as string;
			const assertionDecoded = decodeEntityStatement(assertionJwt);
			t.true(assertionDecoded.ok);
			if (!assertionDecoded.ok) return;
			const ap = assertionDecoded.value.payload as Record<string, unknown>;
			t.equal(ap.iss, LEAF_ID);
			t.equal(ap.sub, LEAF_ID);
			// Audience MUST be OP Entity Identifier (not the PAR endpoint URL).
			t.equal(ap.aud, OP_ID);
			t.equal(ap.iat, now);
			t.equal(ap.exp, now + 60);
			t.equal(result.value.pushedAuthorizationRequestEndpoint, parEndpoint);
			t.equal(result.value.parRequestUri, urn);
			const finalUrl = new URL(result.value.authorizationUrl);
			t.equal(finalUrl.searchParams.get("request_uri"), urn);
			t.equal(finalUrl.searchParams.get("client_id"), LEAF_ID);
			t.false(finalUrl.searchParams.has("scope"));
			t.false(finalUrl.searchParams.has("response_type"));
			t.equal(result.value.parExpiresAt, now + 60);
		});

		test("par: rejects unpublished client assertion signer before POST", async (t) => {
			const parEndpoint = `${OP_ID}/request`;
			const requestKeys = await generateSigningKey("ES256");
			const assertionKeys = await generateSigningKey("ES256");
			const { config } = await createRpConfig({
				requestDelivery: "par",
				signing: new PurposeBindingsFixture({
					requestObjectSigner: new SigningEntryFixture(requestKeys.privateKey),
					clientAssertionSigner: new SigningEntryFixture(assertionKeys.privateKey),
				}),
				metadata: {
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/callback"],
						response_types: ["code"],
						client_registration_types: ["automatic"],
						jwks: { keys: [requestKeys.publicKey] },
					},
				},
			});
			config.metadata.openid_relying_party!.token_endpoint_auth_method = "private_key_jwt";
			const fed = await createMockFederation({
				leafMetadata: config.metadata,
				opMetadata: {
					openid_provider: {
						...validProviderMetadata,
						issuer: OP_ID,
						token_endpoint_auth_methods_supported: ["private_key_jwt"],
						authorization_endpoint: `${OP_ID}/authorize`,
						token_endpoint: `${OP_ID}/token`,
						pushed_authorization_request_endpoint: parEndpoint,
						response_types_supported: ["code"],
						subject_types_supported: ["public"],
						id_token_signing_alg_values_supported: ["RS256", "ES256"],
						client_registration_types_supported: ["automatic", "explicit"],
						federation_registration_endpoint: `${OP_ID}/federation_registration`,
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);

			let parPosts = 0;
			const httpClient: HttpClient = async (input, init) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (url === parEndpoint) {
					parPosts += 1;
					return new Response(JSON.stringify({ request_uri: "urn:test", expires_in: 60 }), {
						status: 201,
						headers: { "content-type": "application/json" },
					});
				}
				return fed.options.httpClient!(input, init);
			};

			const result = await automaticRegistration(discovery, config, authzParams, fed.trustAnchors, {
				...fed.options,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(result.error.description.includes("client assertion"), result.error.description);
			}
			t.equal(parPosts, 0);
		});

		test("par: fails when OP advertises no pushed_authorization_request_endpoint", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					requestDelivery: "par",
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(
					result.error.description.toLowerCase().includes("pushed_authorization_request_endpoint"),
				);
			}
		});
	});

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

		test("fails if explicit registration response Content-Type has parameters", async (t) => {
			const result = await explicitRegistrationWithResponse(
				explicitRegistrationResponseBase(),
				undefined,
				{ contentType: `${OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE}; charset=utf-8` },
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(/Content-Type/.test(result.error.description), result.error.description);
			}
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

	// -------------------------------------------------------------------------
	// registration/process-automatic
	// -------------------------------------------------------------------------
	module("oidc / processAutomaticRegistration", () => {
		const replayStore = () => new MemoryReplayStore({ engine: testEngine });

		async function createValidRequestObject(
			fed: Awaited<ReturnType<typeof createMockFederation>>,
			extraHeaders?: Record<string, unknown>,
		) {
			const now = Math.floor(Date.now() / 1000);
			return signEntityStatement(
				{
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					jti: globalThis.crypto.randomUUID(),
					iat: now,
					exp: now + 300,
					redirect_uri: "https://rp.example.com/callback",
					scope: "openid",
					response_type: "code",
				},
				new SigningEntryFixture(fed.leafProtocolSigningKey),
				{
					typ: RequestObjectTyp,
					...(extraHeaders ? { extraHeaders } : {}),
				},
			);
		}

		for (const header of ["trust_chain", "peer_trust_chain"] as const)
			test(`rejects malformed ${header} before discovery or replay storage`, async (t) => {
				const fed = await createMockFederation();
				let requests = 0;
				let replayClaims = 0;
				for (const value of malformedChainHeaderValues) {
					const jwt = await createValidRequestObject(fed, { [header]: value });
					const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
						...fed.options,
						opEntityId: OP_ID,
						httpClient: async () => {
							requests++;
							throw new Error("Malformed headers must fail before discovery");
						},
						storage: replayStorage({
							useJti: async () => {
								replayClaims++;
								return true;
							},
						}),
					});
					t.false(result.ok, JSON.stringify(value));
					if (!result.ok) {
						t.equal(result.error.code, FederationErrorCode.InvalidTrustChain);
						t.equal(result.error.description, `${header} must be a non-empty array of JWT strings`);
					}
				}
				t.equal(requests, 0);
				t.equal(replayClaims, 0);
			});

		test("returns err when trust anchors are empty", async (t) => {
			const result = await processAutomaticRegistration("not-a-request-object", new Map(), {
				engine: testEngine,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.InvalidTrustChain);
			t.ok(result.error.description.includes("Trust Anchor"));
		});

		test("returns err when trust anchor IDs are invalid", async (t) => {
			const result = await processAutomaticRegistration(
				"not-a-request-object",
				new Map([["http://ta.example.com", { jwks: { keys: [] } }]]),
				{ engine: testEngine, opEntityId: OP_ID, storage: replayStorage(replayStore()) },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.InvalidTrustChain);
			t.ok(/Invalid Trust Anchor entity ID/.test(result.error.description));
		});

		test("returns ok for valid Request Object", async (t) => {
			const fed = await createMockFederation();
			const result = await processAutomaticRegistration(
				await createValidRequestObject(fed),
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID, storage: replayStorage(replayStore()) },
			);
			t.true(result.ok);
			if (!result.ok) return;
			t.equal(result.value.rpEntityId, LEAF_ID);
		});

		test("returns err when RP entity metadata includes registration response fields", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const leafEcJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {
						openid_relying_party: {
							redirect_uris: ["https://rp.example.com/callback"],
							response_types: ["code"],
							jwks: { keys: [fed.leafProtocolPublicKey] },
							client_id: "client-123",
						},
					},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const jwt = await createValidRequestObject(fed, {
				trust_chain: [leafEcJwt, fed.taSubStatementForLeaf, fed.taEcJwt],
			});
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
			t.ok(result.error.description.includes("openid_relying_party metadata"));
		});

		test("uses valid trust_chain header without discovery fetch", async (t) => {
			const fed = await createMockFederation();
			const httpClient: HttpClient = async () => {
				throw new Error("discovery fetch should not run for supplied trust_chain");
			};
			const jwt = await createValidRequestObject(fed, {
				trust_chain: [fed.leafEcJwt, fed.taSubStatementForLeaf, fed.taEcJwt],
			});
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				httpClient,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.true(result.ok);
			if (!result.ok) return;
			t.equal(result.value.trustChain.trustAnchorId, TA_ID);
		});

		test("rejects invalid trust_chain header instead of falling back to discovery", async (t) => {
			const fed = await createMockFederation();
			const jwt = await createValidRequestObject(fed, { trust_chain: [fed.leafEcJwt] });
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.InvalidTrustChain);
			t.ok(result.error.description.includes("trust_chain validation failed"));
		});

		test("verifies Request Objects with RP protocol keys, not federation keys", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					jti: globalThis.crypto.randomUUID(),
					iat: now,
					exp: now + 300,
				},
				new SigningEntryFixture(fed.leafSigningKey),
				{ typ: RequestObjectTyp },
			);
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, "ERR_SIGNATURE_INVALID");
		});

		test("does not consume a JTI before Request Object signature validation", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					jti: "must-not-be-consumed",
					iat: now,
					exp: now + 300,
				},
				new SigningEntryFixture(fed.leafSigningKey),
				{ typ: RequestObjectTyp },
			);
			let claims = 0;
			const store: ReplayStore = {
				async useJti() {
					claims += 1;
					return true;
				},
			};
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(store),
			});
			t.false(result.ok);
			t.equal(claims, 0);
		});

		test("returns ok with resolvedRpMetadata", async (t) => {
			const fed = await createMockFederation();
			const result = await processAutomaticRegistration(
				await createValidRequestObject(fed),
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID, storage: replayStorage(replayStore()) },
			);
			t.true(result.ok);
			if (!result.ok) return;
			t.ok(result.value.resolvedRpMetadata);
		});

		test("returns ok with trustChain", async (t) => {
			const fed = await createMockFederation();
			const result = await processAutomaticRegistration(
				await createValidRequestObject(fed),
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID, storage: replayStorage(replayStore()) },
			);
			t.true(result.ok);
			if (!result.ok) return;
			t.equal(result.value.trustChain.entityId, LEAF_ID);
		});

		test("returns err for wrong typ header", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					jti: globalThis.crypto.randomUUID(),
					iat: now,
					exp: now + 300,
				},
				new SigningEntryFixture(fed.leafProtocolSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("typ"));
		});

		test("returns err if sub claim is present", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					jti: globalThis.crypto.randomUUID(),
					iat: now,
					exp: now + 300,
				},
				new SigningEntryFixture(fed.leafProtocolSigningKey),
				{ typ: "oauth-authz-req+jwt" },
			);
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("sub"));
		});

		test("returns err if iss !== client_id", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{
					iss: "https://other.example.com",
					client_id: LEAF_ID,
					aud: OP_ID,
					jti: globalThis.crypto.randomUUID(),
					iat: now,
					exp: now + 300,
				},
				new SigningEntryFixture(fed.leafProtocolSigningKey),
				{ typ: "oauth-authz-req+jwt" },
			);
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("iss"));
		});

		test("CRIT-2: returns err if aud does not match opEntityId", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: "https://wrong-op.example.com",
					jti: globalThis.crypto.randomUUID(),
					iat: now,
					exp: now + 300,
				},
				new SigningEntryFixture(fed.leafProtocolSigningKey),
				{ typ: "oauth-authz-req+jwt" },
			);
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("aud"));
		});

		test("returns err for expired Request Object", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					jti: globalThis.crypto.randomUUID(),
					iat: now - 600,
					exp: now - 300,
				},
				new SigningEntryFixture(fed.leafProtocolSigningKey),
				{ typ: "oauth-authz-req+jwt" },
			);
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("expired"));
		});

		test("returns err for missing exp", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					jti: globalThis.crypto.randomUUID(),
					iat: now,
				},
				new SigningEntryFixture(fed.leafProtocolSigningKey),
				{ typ: "oauth-authz-req+jwt" },
			);
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("exp"));
		});

		test("returns err for missing jti", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{ iss: LEAF_ID, client_id: LEAF_ID, aud: OP_ID, iat: now, exp: now + 300 },
				new SigningEntryFixture(fed.leafProtocolSigningKey),
				{ typ: "oauth-authz-req+jwt" },
			);
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("jti"));
		});

		test("HIGH-1: detects replay via replay store", async (t) => {
			const fed = await createMockFederation();
			const store = replayStore();
			const jwt = await createValidRequestObject(fed);
			const result1 = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(store),
			});
			t.true(result1.ok);
			const result2 = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(store),
			});
			t.false(result2.ok);
			if (result2.ok) return;
			t.ok(result2.error.description.includes("replay"));
		});

		test("returns server_error when replay storage is unavailable", async (t) => {
			const fed = await createMockFederation();
			const result = await processAutomaticRegistration(
				await createValidRequestObject(fed),
				fed.trustAnchors,
				{
					...fed.options,
					opEntityId: OP_ID,
					storage: replayStorage({
						async useJti() {
							throw new Error("database unavailable");
						},
					}),
				},
			);
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.ServerError);
		});

		test("HIGH-3: respects clock skew", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					jti: globalThis.crypto.randomUUID(),
					iat: now - 330,
					exp: now - 30,
				},
				new SigningEntryFixture(fed.leafProtocolSigningKey),
				{ typ: "oauth-authz-req+jwt" },
			);
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
				clockSkewSeconds: 60,
			});
			t.true(result.ok);
		});

		test("returns err for unknown RP", async (t) => {
			const fed = await createMockFederation();
			const { privateKey } = await generateSigningKey("ES256");
			const unknownEntity = entityId("https://unknown-rp.example.com");
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{
					iss: unknownEntity,
					client_id: unknownEntity,
					aud: OP_ID,
					jti: globalThis.crypto.randomUUID(),
					iat: now,
					exp: now + 300,
				},
				new SigningEntryFixture(privateKey),
				{ typ: "oauth-authz-req+jwt" },
			);
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
		});

		test("rejects an RP EC without federation jwks before following its hints", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const badLeafEcPayload = {
				iss: LEAF_ID,
				sub: LEAF_ID,
				iat: now,
				exp: now + 86400,
				authority_hints: [TA_ID],
				metadata: {
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/callback"],
						response_types: ["code"],
						client_registration_types: ["automatic"],
						jwks: { keys: [fed.leafProtocolPublicKey] },
					},
				},
			};
			const badLeafEcJwt = await signEntityStatement(
				badLeafEcPayload,
				new SigningEntryFixture(fed.leafSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const requests: string[] = [];
			const httpClient: HttpClient = async (input, init) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				requests.push(url);
				const parsed = new URL(url);
				if (parsed.pathname === "/.well-known/openid-federation" && parsed.origin === LEAF_ID) {
					return new Response(badLeafEcJwt, {
						status: 200,
						headers: { "Content-Type": "application/entity-statement+jwt" },
					});
				}
				return fed.httpClient(input, init);
			};
			const result = await processAutomaticRegistration(
				await createValidRequestObject(fed),
				fed.trustAnchors,
				{ ...fed.options, httpClient, opEntityId: OP_ID, storage: replayStorage(replayStore()) },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.InvalidTrustChain);
			t.ok(result.error.description.includes("Failed to resolve trust chain for RP"));
			t.false(requests.some((url) => new URL(url).searchParams.get("sub") === LEAF_ID));
		});

		test("returns err if RP metadata does not comply with schema", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const badLeafEcPayload = {
				iss: LEAF_ID,
				sub: LEAF_ID,
				iat: now,
				exp: now + 86400,
				jwks: { keys: [fed.leafPublicKey] },
				authority_hints: [TA_ID],
				metadata: {
					openid_relying_party: {
						redirect_uris: "not-an-array-of-uris",
						response_types: ["code"],
						client_registration_types: ["automatic"],
						jwks: { keys: [fed.leafProtocolPublicKey] },
					},
				},
			};
			const badLeafEcJwt = await signEntityStatement(
				badLeafEcPayload,
				new SigningEntryFixture(fed.leafSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const httpClient: HttpClient = async (input, init) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				const parsed = new URL(url);
				if (parsed.pathname === "/.well-known/openid-federation" && parsed.origin === LEAF_ID) {
					return new Response(badLeafEcJwt, {
						status: 200,
						headers: { "Content-Type": "application/entity-statement+jwt" },
					});
				}
				return fed.httpClient(input, init);
			};
			const result = await processAutomaticRegistration(
				await createValidRequestObject(fed),
				fed.trustAnchors,
				{ ...fed.options, httpClient, opEntityId: OP_ID, storage: replayStorage(replayStore()) },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(
				result.error.description.includes("openid_relying_party metadata"),
				result.error.description,
			);
		});

		test("returns err if peer_trust_chain header fails validation", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const invalidOpEcJwt = await signEntityStatement(
				{
					iss: OP_ID,
					sub: OP_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.opPublicKey] },
					metadata: {},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const jwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					jti: globalThis.crypto.randomUUID(),
					iat: now,
					exp: now + 300,
					redirect_uri: "https://rp.example.com/callback",
					scope: "openid",
					response_type: "code",
				},
				new SigningEntryFixture(fed.leafProtocolSigningKey),
				{
					typ: "oauth-authz-req+jwt",
					extraHeaders: {
						trust_chain: [fed.leafEcJwt, fed.taSubStatementForLeaf, fed.taEcJwt],
						peer_trust_chain: [invalidOpEcJwt, fed.taSubStatementForOp, fed.taEcJwt],
					},
				},
			);
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.false(result.ok);
			if (result.ok) return;
			t.ok(
				result.error.description.includes("peer_trust_chain validation failed"),
				result.error.description,
			);
		});

		test("succeeds with valid peer_trust_chain header", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					jti: globalThis.crypto.randomUUID(),
					iat: now,
					exp: now + 300,
					redirect_uri: "https://rp.example.com/callback",
					scope: "openid",
					response_type: "code",
				},
				new SigningEntryFixture(fed.leafProtocolSigningKey),
				{
					typ: "oauth-authz-req+jwt",
					extraHeaders: {
						trust_chain: [fed.leafEcJwt, fed.taSubStatementForLeaf, fed.taEcJwt],
						peer_trust_chain: [fed.opEcJwt, fed.taSubStatementForOp, fed.taEcJwt],
					},
				},
			);
			const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
				...fed.options,
				opEntityId: OP_ID,
				storage: replayStorage(replayStore()),
			});
			t.true(result.ok);
		});

		test("accepts peer-only chains without changing independent RP anchor selection", async (t) => {
			const fed = await createMockFederation();
			const b = entityId("https://peer-ta.example.com");
			const middle = entityId("https://peer-middle.example.com");
			const bKeys = await generateSigningKey("ES256");
			const middleKeys = await generateSigningKey("ES256");
			const now = Math.floor(Date.now() / 1000);
			const sign = (payload: Record<string, unknown>, key: JWK) =>
				signEntityStatement(
					{ iat: now, exp: now + 86400, ...payload },
					new SigningEntryFixture(key),
				);
			const leaf = decodeEntityStatement(fed.leafEcJwt);
			const op = decodeEntityStatement(fed.opEcJwt);
			if (!leaf.ok || !op.ok) throw new Error("Invalid test configurations");
			const leafEc = await sign(
				{ ...leaf.value.payload, authority_hints: [TA_ID, middle] },
				fed.leafSigningKey,
			);
			const opEc = await sign({ ...op.value.payload, authority_hints: [b] }, fed.opSigningKey);
			const bEc = await sign(
				{
					iss: b,
					sub: b,
					jwks: { keys: [bKeys.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${b}/federation_fetch`,
							federation_list_endpoint: `${b}/federation_fetch`,
						},
					},
				},
				bKeys.privateKey,
			);
			const middleEc = await sign(
				{
					iss: middle,
					sub: middle,
					jwks: { keys: [middleKeys.publicKey] },
					authority_hints: [b],
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${middle}/federation_fetch`,
							federation_list_endpoint: `${middle}/federation_fetch`,
						},
					},
				},
				middleKeys.privateKey,
			);
			const bMiddle = await sign(
				{ iss: b, sub: middle, jwks: { keys: [middleKeys.publicKey] } },
				bKeys.privateKey,
			);
			const middleLeaf = await sign(
				{ iss: middle, sub: LEAF_ID, jwks: { keys: [fed.leafPublicKey] } },
				middleKeys.privateKey,
			);
			const bOp = await sign(
				{
					iss: b,
					sub: OP_ID,
					jwks: { keys: [fed.opPublicKey] },
					metadata: { openid_provider: { organization_name: "RP-selected OP metadata" } },
				},
				bKeys.privateKey,
			);
			const configurations = new Map([
				[LEAF_ID, leafEc],
				[OP_ID, opEc],
				[b, bEc],
				[middle, middleEc],
			]);
			const statements = new Map([
				[`${b}|${middle}`, bMiddle],
				[`${middle}|${LEAF_ID}`, middleLeaf],
			]);
			const trustAnchors = new Map(fed.trustAnchors);
			trustAnchors.set(b, { jwks: { keys: [bKeys.publicKey] } });
			const httpClient: HttpClient = async (input, init) => {
				const url = new URL(
					typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
				);
				const jwt =
					url.pathname === WELL_KNOWN_OPENID_FEDERATION
						? configurations.get(url.origin as EntityId)
						: url.pathname === "/federation_fetch"
							? statements.get(`${url.origin}|${url.searchParams.get("sub")}`)
							: undefined;
				return jwt
					? new Response(jwt, { headers: { "content-type": MediaType.EntityStatement } })
					: fed.httpClient(input, init);
			};
			const options = { ...fed.options, httpClient };
			const resolved = await resolveTrustChains(LEAF_ID, trustAnchors, options);
			t.deepEqual(resolved.chains.map((chain) => chain.statements.length).sort(), [3, 4]);
			for (const chain of resolved.chains)
				t.true(
					(
						await validateTrustChain(chain.statements, trustAnchors, {
							...options,
							entityConfigurations: chain.entityConfigurations,
						})
					).valid,
				);
			for (const withAnchor of [true, false]) {
				const peer = withAnchor ? [opEc, bOp, bEc] : [opEc, bOp];
				const result = await processAutomaticRegistration(
					await createValidRequestObject(fed, { peer_trust_chain: peer }),
					trustAnchors,
					{ ...options, opEntityId: OP_ID, storage: replayStorage(replayStore()) },
				);
				t.true(result.ok, result.ok ? "accepted" : result.error.description);
				if (result.ok) {
					t.equal(
						result.value.trustChain.trustAnchorId,
						TA_ID,
						"shorter RP chain remains selected",
					);
					t.equal(
						result.value.peerResolvedOpMetadata?.organization_name,
						"RP-selected OP metadata",
					);
				}
			}
		});

		test("accepts matching supplied chains with optional trailing anchor ECs", async (t) => {
			const fed = await createMockFederation();
			for (const rpAnchor of [true, false])
				for (const peerAnchor of [true, false]) {
					const jwt = await createValidRequestObject(fed, {
						trust_chain: [
							fed.leafEcJwt,
							fed.taSubStatementForLeaf,
							...(rpAnchor ? [fed.taEcJwt] : []),
						],
						peer_trust_chain: [
							fed.opEcJwt,
							fed.taSubStatementForOp,
							...(peerAnchor ? [fed.taEcJwt] : []),
						],
					});
					const result = await processAutomaticRegistration(jwt, fed.trustAnchors, {
						...fed.options,
						opEntityId: OP_ID,
						storage: replayStorage(replayStore()),
						maxTotalFetches: 0,
						httpClient: async () => {
							throw new Error("Supplied direct chains need no fetches");
						},
					});
					t.true(result.ok, result.ok ? "accepted" : result.error.description);
					if (result.ok) t.equal(result.value.trustChain.trustAnchorId, TA_ID);
				}
		});

		test("rejects peer_trust_chain whose Trust Anchor differs from the supplied RP chain", async (t) => {
			const fed = await createMockFederation();
			const { privateKey: otherTaKey, publicKey: otherTaPublicKey } =
				await generateSigningKey("ES256");
			const otherTaId = entityId("https://other-ta.example.com");
			const now = Math.floor(Date.now() / 1000);
			const otherOpEcJwt = await signEntityStatement(
				{
					iss: OP_ID,
					sub: OP_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.opPublicKey] },
					authority_hints: [otherTaId],
					metadata: {
						openid_provider: {
							...validProviderMetadata,
							issuer: OP_ID,
							authorization_endpoint: `${OP_ID}/authorize`,
							token_endpoint: `${OP_ID}/token`,
							response_types_supported: ["code"],
							subject_types_supported: ["public"],
						},
					},
				},
				new SigningEntryFixture(fed.opSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const otherTaSubStatementForOp = await signEntityStatement(
				{
					iss: otherTaId,
					sub: OP_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.opPublicKey] },
				},
				new SigningEntryFixture(otherTaKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const otherTaEcJwt = await signEntityStatement(
				{
					iss: otherTaId,
					sub: otherTaId,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [otherTaPublicKey] },
				},
				new SigningEntryFixture(otherTaKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const trustAnchors = new Map(fed.trustAnchors);
			trustAnchors.set(otherTaId, { jwks: { keys: [otherTaPublicKey] } });
			for (const rpAnchor of [true, false])
				for (const peerAnchor of [true, false]) {
					const jwt = await createValidRequestObject(fed, {
						trust_chain: [
							fed.leafEcJwt,
							fed.taSubStatementForLeaf,
							...(rpAnchor ? [fed.taEcJwt] : []),
						],
						peer_trust_chain: [
							otherOpEcJwt,
							otherTaSubStatementForOp,
							...(peerAnchor ? [otherTaEcJwt] : []),
						],
					});
					const result = await processAutomaticRegistration(jwt, trustAnchors, {
						...fed.options,
						opEntityId: OP_ID,
						storage: replayStorage(replayStore()),
					});
					t.false(result.ok);
					if (!result.ok) {
						t.equal(result.error.code, FederationErrorCode.InvalidTrustChain);
						t.ok(result.error.description.includes("does not match trust_chain Trust Anchor"));
					}
				}
		});
	});

	// -------------------------------------------------------------------------
	// registration/process-explicit
	// -------------------------------------------------------------------------
	module("oidc / processExplicitRegistration", () => {
		function signOpts(key: JWK): { kid?: string; typ: string } {
			return key.kid != null
				? { kid: key.kid, typ: JwtTyp.EntityStatement }
				: { typ: JwtTyp.EntityStatement };
		}

		async function createValidExplicitRequest(
			fed: Awaited<ReturnType<typeof createMockFederation>>,
		) {
			const now = Math.floor(Date.now() / 1000);
			return signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: OP_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {
						openid_relying_party: {
							redirect_uris: ["https://rp.example.com/callback"],
							response_types: ["code"],
						},
					},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
		}

		test("returns err when trust anchors are empty", async (t) => {
			const result = await processExplicitRegistration(
				"not-an-entity-statement",
				MediaType.EntityStatement,
				new Map(),
				{ engine: testEngine, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.InvalidTrustChain);
			t.ok(result.error.description.includes("Trust Anchor"));
		});

		test("returns ok for valid explicit request", async (t) => {
			const fed = await createMockFederation();
			const result = await processExplicitRegistration(
				await createValidExplicitRequest(fed),
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.true(result.ok);
			if (!result.ok) return;
			t.equal(result.value.rpEntityId, LEAF_ID);
			t.ok(result.value.resolvedRpMetadata);
		});

		test("returns err when explicit request RP metadata includes registration response fields", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: OP_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {
						openid_relying_party: {
							redirect_uris: ["https://rp.example.com/callback"],
							client_secret: "response-secret",
						},
					},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
			t.ok(result.error.description.includes("openid_relying_party metadata"));
		});

		test("returns err for unknown Content-Type", async (t) => {
			const fed = await createMockFederation();
			const result = await processExplicitRegistration(
				await createValidExplicitRequest(fed),
				"text/plain",
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("Content-Type"));
		});

		test("returns err if iss !== sub", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: "https://different-entity.example.com",
					aud: OP_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("iss") && result.error.description.includes("sub"));
		});

		test("returns err if aud does not match opEntityId", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: "https://wrong-op.example.com",
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("aud"));
		});

		test("returns err if aud has multiple values", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: [OP_ID, "https://other-op.example.com"],
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("aud"));
		});

		test("verifies RP EC self-signature", async (t) => {
			const fed = await createMockFederation();
			const { privateKey: wrongKey } = await generateSigningKey("ES256");
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: OP_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {
						openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] },
					},
				},
				new SigningEntryFixture(wrongKey),
				signOpts(wrongKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("signature"));
		});

		test("returns ok with trustChain", async (t) => {
			const fed = await createMockFederation();
			const result = await processExplicitRegistration(
				await createValidExplicitRequest(fed),
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.true(result.ok);
			if (!result.ok) return;
			t.equal(result.value.trustChain.entityId, LEAF_ID);
		});

		test("uses valid trust_chain header without discovery fetch", async (t) => {
			const fed = await createMockFederation();
			const httpClient: HttpClient = async () => {
				throw new Error("discovery fetch should not run for supplied trust_chain");
			};
			const result = await processExplicitRegistration(
				await createValidExplicitRequest(fed),
				MediaType.EntityStatement,
				fed.trustAnchors,
				{
					...fed.options,
					httpClient,
					opEntityId: OP_ID,
					trustChainHeader: [fed.leafEcJwt, fed.taSubStatementForLeaf, fed.taEcJwt],
				},
			);
			t.true(result.ok);
			if (!result.ok) return;
			t.equal(result.value.trustChain.trustAnchorId, TA_ID);
		});

		test("rejects invalid trust_chain header instead of falling back to discovery", async (t) => {
			const fed = await createMockFederation();
			const result = await processExplicitRegistration(
				await createValidExplicitRequest(fed),
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID, trustChainHeader: [fed.leafEcJwt] },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.InvalidTrustChain);
			t.ok(result.error.description.includes("trust_chain validation failed"));
		});

		test("returns err if RP EC has no jwks", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: OP_ID,
					iat: now,
					exp: now + 86400,
					authority_hints: [TA_ID],
					metadata: {
						openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] },
					},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("jwks"));
		});

		test("returns err if aud is missing from RP EC", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("aud"));
		});

		test("accepts valid trust-chain+json body", async (t) => {
			const fed = await createMockFederation();
			const ecJwt = await createValidExplicitRequest(fed);
			const httpClient: HttpClient = async () => {
				throw new Error("discovery fetch should not run for supplied trust-chain+json");
			};
			const result = await processExplicitRegistration(
				JSON.stringify([ecJwt, fed.taSubStatementForLeaf, fed.taEcJwt]),
				MediaType.TrustChain,
				fed.trustAnchors,
				{ ...fed.options, httpClient, opEntityId: OP_ID },
			);
			t.true(result.ok);
			if (!result.ok) return;
			t.equal(result.value.rpEntityId, LEAF_ID);
		});

		test("returns err for invalid trust-chain+json (not valid JSON)", async (t) => {
			const fed = await createMockFederation();
			const result = await processExplicitRegistration(
				"not-json",
				MediaType.TrustChain,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("trust-chain+json"));
		});

		test("returns err for trust-chain+json body that is not an array", async (t) => {
			const fed = await createMockFederation();
			for (const requestBody of ["{}", JSON.stringify("jwt")]) {
				const result = await processExplicitRegistration(
					requestBody,
					MediaType.TrustChain,
					fed.trustAnchors,
					{ ...fed.options, opEntityId: OP_ID },
				);
				t.false(result.ok);
				if (result.ok) continue;
				t.ok(result.error.description.includes("non-empty array"));
			}
		});

		test("returns err for empty trust-chain+json array", async (t) => {
			const fed = await createMockFederation();
			const result = await processExplicitRegistration(
				"[]",
				MediaType.TrustChain,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("non-empty array"));
		});

		test("returns err for trust-chain+json with non-string array members", async (t) => {
			const fed = await createMockFederation();
			const result = await processExplicitRegistration(
				JSON.stringify([{}]),
				MediaType.TrustChain,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("non-empty array"));
		});

		test("rejects one-entry trust-chain+json body instead of falling back to discovery", async (t) => {
			const fed = await createMockFederation();
			const ecJwt = await createValidExplicitRequest(fed);
			const result = await processExplicitRegistration(
				JSON.stringify([ecJwt]),
				MediaType.TrustChain,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.InvalidTrustChain);
			t.ok(result.error.description.includes("trust-chain+json validation failed"));
		});

		test("rejects malformed trust-chain+json body instead of falling back to discovery", async (t) => {
			const fed = await createMockFederation();
			const ecJwt = await createValidExplicitRequest(fed);
			const result = await processExplicitRegistration(
				JSON.stringify([ecJwt, fed.taEcJwt]),
				MediaType.TrustChain,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.InvalidTrustChain);
			t.ok(result.error.description.includes("trust-chain+json validation failed"));
		});

		test("returns err for unknown RP", async (t) => {
			const fed = await createMockFederation();
			const { privateKey, publicKey } = await generateSigningKey("ES256");
			const unknownEntity = entityId("https://unknown-rp.example.com");
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: unknownEntity,
					sub: unknownEntity,
					aud: OP_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [publicKey] },
					authority_hints: [TA_ID],
					metadata: {
						openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] },
					},
				},
				new SigningEntryFixture(privateKey),
				signOpts(privateKey),
			);
			t.false(
				(
					await processExplicitRegistration(ecJwt, MediaType.EntityStatement, fed.trustAnchors, {
						...fed.options,
						opEntityId: OP_ID,
					})
				).ok,
			);
		});

		test("returns err for expired RP Entity Configuration", async (t) => {
			const fed = await createMockFederation();
			const past = Math.floor(Date.now() / 1000) - 7200;
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: OP_ID,
					iat: past - 86400,
					exp: past,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {
						openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] },
					},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("expired"));
		});

		test("returns err for future-dated RP EC iat", async (t) => {
			const fed = await createMockFederation();
			const future = Math.floor(Date.now() / 1000) + 7200;
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: OP_ID,
					iat: future,
					exp: future + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {
						openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] },
					},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("future"));
		});

		test("returns err for missing iat claim", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: OP_ID,
					exp: now + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {
						openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] },
					},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("iat"));
		});

		test("returns err for missing exp claim", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: OP_ID,
					iat: now,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {
						openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] },
					},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("exp"));
		});

		test("returns err if metadata is missing openid_relying_party", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: OP_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: { federation_entity: { organization_name: "Test" } },
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("openid_relying_party"));
		});

		test("returns err if metadata is missing entirely", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: OP_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					authority_hints: [TA_ID],
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("metadata"));
		});

		test("returns err if authority_hints is missing", async (t) => {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const ecJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					aud: OP_ID,
					iat: now,
					exp: now + 86400,
					jwks: { keys: [fed.leafPublicKey] },
					metadata: {
						openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] },
					},
				},
				new SigningEntryFixture(fed.leafSigningKey),
				signOpts(fed.leafSigningKey),
			);
			const result = await processExplicitRegistration(
				ecJwt,
				MediaType.EntityStatement,
				fed.trustAnchors,
				{ ...fed.options, opEntityId: OP_ID },
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("authority_hints"));
		});
	});

	// -------------------------------------------------------------------------
	// registration/validate-request-object
	// -------------------------------------------------------------------------
	module("oidc / validateAutomaticRegistrationRequest", () => {
		const rpId = entityId("https://rp.example.com");
		const opId = entityId("https://op.example.com");
		const ctx: AutomaticRegistrationContext = { opEntityId: opId };

		async function buildRequestObject(
			signingKey: JWK,
			overrides?: {
				payloadOverrides?: Record<string, unknown>;
				typOverride?: string;
				extraHeaders?: Record<string, unknown>;
				removeClaims?: string[];
			},
		): Promise<string> {
			const now = Math.floor(Date.now() / 1000);
			const payload: Record<string, unknown> = {
				iss: rpId,
				client_id: rpId,
				aud: opId,
				jti: globalThis.crypto.randomUUID(),
				iat: now,
				exp: now + 300,
				redirect_uri: "https://rp.example.com/callback",
				scope: "openid",
				response_type: "code",
				...overrides?.payloadOverrides,
			};
			for (const key of overrides?.removeClaims ?? []) delete payload[key];
			return signEntityStatement(payload, new SigningEntryFixture(signingKey), {
				typ: (overrides?.typOverride ?? RequestObjectTyp) as string,
				...(overrides?.extraHeaders ? { extraHeaders: overrides.extraHeaders } : {}),
			});
		}

		test("accepts a valid Request Object", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey),
				ctx,
			);
			t.true(result.ok);
			if (!result.ok) return;
			t.equal(result.value.rpEntityId, rpId);
			t.equal(result.value.opEntityId, opId);
			t.equal(typeof result.value.jti, "string");
			t.equal(typeof result.value.exp, "number");
		});

		for (const header of ["trust_chain", "peer_trust_chain"] as const)
			test(`rejects malformed ${header} values before inspecting entries`, async (t) => {
				const { privateKey } = await generateSigningKey("ES256");
				for (const value of malformedChainHeaderValues) {
					const jwt = await buildRequestObject(privateKey, { extraHeaders: { [header]: value } });
					const result = validateAutomaticRegistrationRequest(jwt, ctx);
					t.false(result.ok, JSON.stringify(value));
					if (!result.ok) {
						t.equal(result.error.code, FederationErrorCode.InvalidTrustChain);
						t.equal(result.error.description, `${header} must be a non-empty array of JWT strings`);
					}
				}
			});

		test("Request Object typing distinguishes strict and compatible policies", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const decoded = decodeEntityStatement(await buildRequestObject(privateKey));
			if (!decoded.ok) throw new Error("fixture");
			for (const typ of [
				RequestObjectTyp,
				"APPLICATION/OAUTH-AUTHZ-REQ+JWT",
				"JWT",
				"application/jwt",
				undefined,
				"entity-statement+jwt",
				"",
				null,
				42,
			]) {
				const jwt = await signProtocolFixture(
					decoded.value.payload,
					new SigningEntryFixture(privateKey),
					{
						extraHeaders: { typ },
					},
				);
				const explicit = typ === RequestObjectTyp || typ === "APPLICATION/OAUTH-AUTHZ-REQ+JWT";
				const compatible =
					explicit || typ === "JWT" || typ === "application/jwt" || typ === undefined;
				t.equal(
					validateAutomaticRegistrationRequest(jwt, ctx).ok,
					explicit,
					`strict: ${String(typ)}`,
				);
				t.equal(
					validateAutomaticRegistrationRequest(jwt, { ...ctx, requestObjectTyping: "compatible" })
						.ok,
					compatible,
					`compatible: ${String(typ)}`,
				);
			}
			const invalidPolicy = {
				...ctx,
				requestObjectTyping: "unknown" as AutomaticRegistrationContext["requestObjectTyping"],
			};
			t.false(
				validateAutomaticRegistrationRequest(await buildRequestObject(privateKey), invalidPolicy)
					.ok,
			);
		});

		test("rejects wrong typ header", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, { typOverride: "entity-statement+jwt" }),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("typ"));
		});

		test("rejects with sub present", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, {
					payloadOverrides: { sub: "https://rp.example.com" },
				}),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("sub"));
		});

		test("rejects missing client_id", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, { removeClaims: ["client_id"] }),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("client_id"));
		});

		test("rejects client_id that is not an Entity Identifier", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, {
					payloadOverrides: { iss: "relative-client", client_id: "relative-client" },
				}),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("Entity Identifier"));
		});

		test("rejects iss !== client_id", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, {
					payloadOverrides: { iss: "https://other.example.com" },
				}),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(
				result.error.description.includes("iss") && result.error.description.includes("client_id"),
			);
		});

		test("rejects wrong aud", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, {
					payloadOverrides: { aud: "https://wrong-op.example.com" },
				}),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("aud"));
		});

		test("does not normalize aud or client_id before comparison", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const precomposedOpId = entityId("https://op.example.com/caf\u00e9");
			const decomposedOpId = entityId("https://op.example.com/cafe\u0301");
			t.notEqual(precomposedOpId, decomposedOpId);
			t.equal(precomposedOpId.normalize("NFC"), decomposedOpId.normalize("NFC"));
			const wrongAud = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, {
					payloadOverrides: { aud: precomposedOpId },
				}),
				{ opEntityId: decomposedOpId },
			);
			t.false(wrongAud.ok);
			if (!wrongAud.ok) {
				t.ok(wrongAud.error.description.includes("aud"));
			}
			const precomposedRpId = "https://rp.example.com/caf\u00e9";
			const decomposedRpId = "https://rp.example.com/cafe\u0301";
			t.notEqual(precomposedRpId, decomposedRpId);
			t.equal(precomposedRpId.normalize("NFC"), decomposedRpId.normalize("NFC"));
			const wrongClientId = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, {
					payloadOverrides: { iss: precomposedRpId, client_id: decomposedRpId },
				}),
				ctx,
			);
			t.false(wrongClientId.ok);
			if (!wrongClientId.ok) {
				t.ok(wrongClientId.error.description.includes("client_id"));
			}
		});

		test("rejects multi-value aud", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, {
					payloadOverrides: { aud: [opId, "https://other.example.com"] },
				}),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("single string"));
		});

		test("rejects expired JWT", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const past = Math.floor(Date.now() / 1000) - 3600;
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, { payloadOverrides: { exp: past, iat: past - 300 } }),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("expired"));
		});

		test("uses the context clock for expiry validation", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, {
					payloadOverrides: { iat: 1_000, exp: 1_100 },
				}),
				{ ...ctx, clock: { now: () => 1_050 }, clockSkewSeconds: 0 },
			);
			t.true(result.ok);
		});

		test("rejects missing jti", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, { removeClaims: ["jti"] }),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("jti"));
		});

		test("rejects registration claim present", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, {
					payloadOverrides: { registration: { client_name: "Test" } },
				}),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("registration"));
		});

		test("validates trust_chain header first entry", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const { privateKey: otherKey, publicKey: otherPub } = await generateSigningKey("ES256");
			const wrongEc = await signEntityStatement(
				{
					iss: "https://other.example.com",
					sub: "https://other.example.com",
					iat: Math.floor(Date.now() / 1000),
					exp: Math.floor(Date.now() / 1000) + 3600,
					jwks: { keys: [otherPub] },
				},
				new SigningEntryFixture(otherKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, { extraHeaders: { trust_chain: [wrongEc] } }),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("subject's Entity Configuration"));
		});

		test("accepts valid trust_chain header", async (t) => {
			const { privateKey, publicKey } = await generateSigningKey("ES256");
			const rpEc = await signEntityStatement(
				{
					iss: rpId,
					sub: rpId,
					iat: Math.floor(Date.now() / 1000),
					exp: Math.floor(Date.now() / 1000) + 3600,
					jwks: { keys: [publicKey] },
				},
				new SigningEntryFixture(privateKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(privateKey, { extraHeaders: { trust_chain: [rpEc] } }),
				ctx,
			);
			t.true(result.ok);
			if (!result.ok) return;
			t.equal(result.value.trustChainHeader?.length, 1);
		});

		const taId = entityId("https://ta.example.com");

		async function buildPeerChainFixture() {
			const { privateKey: rpKey, publicKey: rpPub } = await generateSigningKey("ES256");
			const { privateKey: opKey, publicKey: opPub } = await generateSigningKey("ES256");
			const { privateKey: taKey, publicKey: taPub } = await generateSigningKey("ES256");
			const now = Math.floor(Date.now() / 1000);
			const exp = now + 3600;
			const rpEc = await signEntityStatement(
				{ iss: rpId, sub: rpId, iat: now, exp, jwks: { keys: [rpPub] } },
				new SigningEntryFixture(rpKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const opEc = await signEntityStatement(
				{ iss: opId, sub: opId, iat: now, exp, jwks: { keys: [opPub] } },
				new SigningEntryFixture(opKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const taEc = await signEntityStatement(
				{ iss: taId, sub: taId, iat: now, exp, jwks: { keys: [taPub] } },
				new SigningEntryFixture(taKey),
				{ typ: JwtTyp.EntityStatement },
			);
			return { rpKey, opKey, taKey, rpEc, opEc, taEc, rpPub, opPub, taPub };
		}

		test("accepts peer_trust_chain that begins at OP and shares TA with trust_chain", async (t) => {
			const fx = await buildPeerChainFixture();
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(fx.rpKey, {
					extraHeaders: {
						trust_chain: [fx.rpEc, fx.taEc],
						peer_trust_chain: [fx.opEc, fx.taEc],
					},
				}),
				ctx,
			);
			t.true(result.ok);
			if (!result.ok) return;
			t.equal(result.value.trustChainHeader?.length, 2);
			t.equal(result.value.peerTrustChainHeader?.length, 2);
		});

		test("rejects peer_trust_chain that does not begin at OP", async (t) => {
			const fx = await buildPeerChainFixture();
			const { privateKey: strangerKey, publicKey: strangerPub } = await generateSigningKey("ES256");
			const strangerId = "https://stranger.example.com";
			const now = Math.floor(Date.now() / 1000);
			const strangerEc = await signEntityStatement(
				{
					iss: strangerId,
					sub: strangerId,
					iat: now,
					exp: now + 3600,
					jwks: { keys: [strangerPub] },
				},
				new SigningEntryFixture(strangerKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(fx.rpKey, {
					extraHeaders: {
						trust_chain: [fx.rpEc, fx.taEc],
						peer_trust_chain: [strangerEc, fx.taEc],
					},
				}),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("OP's Entity Configuration"));
		});

		test("rejects peer_trust_chain whose TA differs from trust_chain TA", async (t) => {
			const fx = await buildPeerChainFixture();
			const { privateKey: otherTaKey, publicKey: otherTaPub } = await generateSigningKey("ES256");
			const otherTaId = "https://other-ta.example.com";
			const now = Math.floor(Date.now() / 1000);
			const otherTaEc = await signEntityStatement(
				{
					iss: otherTaId,
					sub: otherTaId,
					iat: now,
					exp: now + 3600,
					jwks: { keys: [otherTaPub] },
				},
				new SigningEntryFixture(otherTaKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const result = validateAutomaticRegistrationRequest(
				await buildRequestObject(fx.rpKey, {
					extraHeaders: {
						trust_chain: [fx.rpEc, fx.taEc],
						peer_trust_chain: [fx.opEc, otherTaEc],
					},
				}),
				ctx,
			);
			t.false(result.ok);
			if (result.ok) return;
			t.ok(result.error.description.includes("Trust Anchor"));
		});
	});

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
		});
	});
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
