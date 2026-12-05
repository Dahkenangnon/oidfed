import type QUnit from "qunit";
import {
	decodeEntityStatement,
	type EntityId,
	entityId,
	FederationErrorCode,
	type HttpClient,
	type JWK,
	JwtTyp,
	MediaType,
	type ReplayStore,
	resolveTrustChains,
	signEntityStatement,
	validateTrustChain,
	WELL_KNOWN_OPENID_FEDERATION,
} from "../../../../packages/core/src/index.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import { processAutomaticRegistration } from "../../../../packages/oidc/src/registration/automatic-server.js";
import { RequestObjectTyp } from "../../../../packages/oidc/src/registration/constants.js";
import { replayStorage } from "../../../storage-fixtures.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { malformedChainHeaderValues, validProviderMetadata } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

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
};
