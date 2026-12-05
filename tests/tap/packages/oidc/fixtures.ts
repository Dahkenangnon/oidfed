import {
	type DiscoveryResult,
	type EntityId,
	entityId,
	type FederationOptions,
	type HttpClient,
	type JWK,
	JwtTyp,
	MediaType,
	resolveTrustChains,
	shortestChain,
	signEntityStatement,
	stripPrivateFields,
	type ValidatedTrustChain,
	validateTrustChain,
	WELL_KNOWN_OPENID_FEDERATION,
} from "../../../../packages/core/src/index.js";
import type { AutomaticRegistrationConfig } from "../../../../packages/oidc/src/registration/automatic-client.js";
import type { ExplicitRegistrationConfig } from "../../../../packages/oidc/src/registration/explicit-client.js";
import { type createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	generateSigningKey,
	PurposeBindingsFixture,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
export type RpConfig = AutomaticRegistrationConfig & ExplicitRegistrationConfig;

export const malformedChainHeaderValues: readonly unknown[] = [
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

export function createFederationSigningKey(signingKey: JWK) {
	return { signer: new SigningEntryFixture(signingKey), publicJwk: stripPrivateFields(signingKey) };
}

export async function createRpConfig(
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

export async function createMockDiscovery(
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

export const validProviderMetadata = {
	issuer: OP_ID,
	authorization_endpoint: `${OP_ID}/authorize`,
	token_endpoint: `${OP_ID}/token`,
	response_types_supported: ["code"],
	subject_types_supported: ["public"] as ("public" | "pairwise")[],
	id_token_signing_alg_values_supported: ["RS256", "ES256"],
	jwks_uri: `${OP_ID}/jwks`,
};

export async function createDualAnchorRegistrationFixture(invalidPreferredProvider = false) {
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
