import type QUnit from "qunit";
import {
	decodeEntityStatement,
	entityId,
	FederationErrorCode,
	type HttpClient,
	type JWK,
	JwtTyp,
	MediaType,
	signEntityStatement,
} from "../../../../packages/core/src/index.js";
import type { AutomaticRegistrationContext } from "../../../../packages/oidc/src/registration/automatic-server.js";
import { RequestObjectTyp } from "../../../../packages/oidc/src/registration/constants.js";
import { processExplicitRegistration } from "../../../../packages/oidc/src/registration/explicit-server.js";
import { validateAutomaticRegistrationRequest } from "../../../../packages/oidc/src/registration/request-object.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import { signProtocolFixture } from "../../fixtures/protocol-jwt.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { malformedChainHeaderValues } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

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
};
