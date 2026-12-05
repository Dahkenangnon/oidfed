import type { SubordinateStore, TrustMarkRecord, TrustMarkStore } from "@oidfed/core";
import { createFederationRequest } from "@oidfed/core";
import { createAuthenticatedHandler } from "../../../../packages/authority/src/endpoints/client-auth.js";
import type { HandlerContext } from "../../../../packages/authority/src/endpoints/context.js";
import { createAuthorityResolver } from "../../../../packages/authority/src/endpoints/resolve.js";
import {
	type AuthorityConfig,
	Intermediate,
	type IntermediateConfig,
	TrustAnchor,
} from "../../../../packages/authority/src/index.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	type BoundFederationOptions,
	entityId,
	type JWK,
	JwtTyp,
	signEntityStatement,
	stripPrivateFields,
} from "../../../../packages/core/src/index.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
export type AuthorityTestServer = Omit<
	TrustAnchor,
	| "entityId"
	| "collection"
	| "handleRequest"
	| "assessEntity"
	| "discoverEntity"
	| "discoverEntityFromChain"
> & { handler(): (request: Request) => Promise<Response> };

export async function createAuthorityServer(config: AuthorityConfig): Promise<AuthorityTestServer> {
	const server =
		config.authorityHints && config.authorityHints.length > 0
			? await Intermediate.create(fixtureHostConfig(config) as IntermediateConfig)
			: await TrustAnchor.create(fixtureHostConfig(config));
	return {
		registerSubordinate: (record) => server.registerSubordinate(record),
		updateSubordinate: (sub, updates) => server.updateSubordinate(sub, updates),
		revokeSubordinate: (sub) => server.revokeSubordinate(sub),
		recordSubordinateEvents: (sub, events) => server.recordSubordinateEvents(sub, events),
		getSubordinateEvents: (sub) => server.getSubordinateEvents(sub),
		getEntityConfiguration: () => server.getEntityConfiguration(),
		getSubordinateStatement: (sub) => server.getSubordinateStatement(sub),
		listSubordinates: (filter) => server.listSubordinates(filter),
		listSubordinatesExtended: (params) => server.listSubordinatesExtended(params),
		resolveEntity: (sub, ta) => server.resolveEntity(sub, ta),
		primeAnonymousResolve: (input) => server.primeAnonymousResolve(input),
		getTrustMarkStatus: (tm) => server.getTrustMarkStatus(tm),
		listTrustMarkedEntities: (type) => server.listTrustMarkedEntities(type),
		issueTrustMark: (sub, type, options) => server.issueTrustMark(sub, type, options),
		revokeTrustMark: (sub, type) => server.revokeTrustMark(sub, type),
		revokeTrustMarkExact: (jwt, options) => server.revokeTrustMarkExact(jwt, options),
		listTrustMarksForSubject: (sub) => server.listTrustMarksForSubject(sub),
		getTrustMarks: () => server.getTrustMarks(),
		attachTrustMark: (jwt, options) => server.attachTrustMark(jwt, options),
		fetchAndAttachTrustMark: (options) => server.fetchAndAttachTrustMark(options),
		removeTrustMark: (selector) => server.removeTrustMark(selector),
		setTrustMarkIssuers: (issuers) => {
			if (!(server instanceof TrustAnchor))
				throw new Error("Only Trust Anchors set Trust Mark policy");
			return server.setTrustMarkIssuers(issuers);
		},
		setTrustMarkOwners: (owners) => {
			if (!(server instanceof TrustAnchor))
				throw new Error("Only Trust Anchors set Trust Mark policy");
			return server.setTrustMarkOwners(owners);
		},
		setTrustMarkDelegations: (delegations) => server.setTrustMarkDelegations(delegations),
		issueTrustMarkDelegation: (sub, type) => server.issueTrustMarkDelegation(sub, type),
		getHistoricalKeys: () => server.getHistoricalKeys(),
		handler: () => (request: Request) => server.handleRequest(request),
	};
}

export const ENTITY_ID = entityId("https://authority.example.com");

export const TEST_KID = "test-key-1";

export function createFederationSigningKey(signingKey: JWK) {
	return { signer: new SigningEntryFixture(signingKey), publicJwk: stripPrivateFields(signingKey) };
}

export function testPublicJwk(
	kid = "subordinate-key-1",
	x = "OUdYsCLIbES6cmG2MHFuXamZ60fem7Tkk7LPO3nX9QY",
	y = "7TjTIz97de-2yxmBudZuhUS-eP6egZSw3ZV_n4URxHQ",
): JWK {
	return { kty: "EC", kid, crv: "P-256", x, y };
}

export type TestContextOverrides = { [K in keyof HandlerContext]?: HandlerContext[K] | undefined };

export async function createTestContext(overrides?: TestContextOverrides): Promise<{
	ctx: HandlerContext;
	signingKey: JWK;
	publicKey: JWK;
	crypto: FixtureCrypto;
	storage: ReturnType<typeof memoryStorage>;
	subordinate: SubordinateStore;
	trustMark: TrustMarkStore;
}> {
	const { privateKey, publicKey: rawPublicKey } = await generateSigningKey("ES256");
	const signingKey = { ...privateKey, kid: TEST_KID };
	const publicKey = { ...rawPublicKey, kid: TEST_KID };

	const crypto = new FixtureCrypto(createFederationSigningKey(signingKey));

	const storage = memoryStorage({ engine: testEngine, trustMarks: true });
	const subordinate = storage.subordinate;
	const trustMarks = storage.trustMark!;

	const ctx: HandlerContext = {
		// Existing endpoint fixtures explicitly exercise fresh anonymous resolution.
		requireAuthForFreshResolution: false,
		entityId: ENTITY_ID,
		crypto,
		storage,
		clientKeyProvider: {
			async getClientFederationJwks(entityId) {
				return (await storage.subordinate.fetch(entityId))?.jwks;
			},
		},
		metadata: {
			federation_entity: {
				federation_fetch_endpoint: `${ENTITY_ID}/federation_fetch`,
				federation_list_endpoint: `${ENTITY_ID}/federation_list`,
			},
		},
		...overrides,
		options: { ...overrides?.options, engine: testEngine, storage: overrides?.storage ?? storage },
	};

	return { ctx, signingKey, publicKey, crypto, storage, subordinate, trustMark: trustMarks };
}

export function hostConfig(ctx: HandlerContext): AuthorityConfig {
	return {
		...ctx,
		roles: ctx.roles ? [...ctx.roles] : undefined,
		trustMarks: ctx.trustMarks ? [...ctx.trustMarks] : undefined,
	};
}

export async function putTestMark(ctx: HandlerContext, record: TrustMarkRecord): Promise<string> {
	const keySet = await ctx.crypto.keyring.entry("federation");
	const jwt = await signEntityStatement(
		{
			iss: ctx.entityId,
			sub: record.subject,
			trust_mark_type: record.trustMarkType,
			iat: record.issuedAt,
			...(record.expiresAt !== undefined ? { exp: record.expiresAt } : {}),
		},
		keySet,
		{ typ: JwtTyp.TrustMark },
	);
	CorePublic.assertStorageCapabilities(ctx.storage, ["trustMark:write"]);
	await ctx.storage.trustMark.issue({ ...record, jwt });
	return jwt;
}

export function createResolveHandler(ctx: HandlerContext) {
	const service = createAuthorityResolver(ctx);
	return (request: Request, local = false, options?: BoundFederationOptions) =>
		local ? service.resolve(request, options) : service.handleAuthenticatedRequest(request);
}

export async function resolveAsClient(
	ctx: HandlerContext,
	request: Request,
	client = "https://client.example.com",
	handler = createResolveHandler(ctx),
): Promise<Response> {
	const key = await generateSigningKey("ES256"),
		now = ctx.options?.clock?.now() ?? Math.floor(Date.now() / 1000);
	const jwt = await signEntityStatement(
		{
			iss: client,
			sub: client,
			aud: ctx.entityId,
			iat: now,
			exp: now + 60,
			jti: globalThis.crypto.randomUUID(),
		},
		new SigningEntryFixture(key.privateKey),
		{ typ: "JWT" },
	);
	const url = new URL(request.url),
		form = new URLSearchParams(url.searchParams);
	url.search = "";
	form.set("client_assertion", jwt);
	form.set("client_assertion_type", CorePublic.JWT_BEARER_CLIENT_ASSERTION_TYPE);
	return createAuthenticatedHandler(
		{
			...ctx,
			clientKeyProvider: { getClientFederationJwks: async () => ({ keys: [key.publicKey] }) },
		},
		handler,
		["private_key_jwt"],
	)(createFederationRequest(url, { method: "POST", body: form }));
}
