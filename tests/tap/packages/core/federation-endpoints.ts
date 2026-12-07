import type { JWK as JoseJWK, JWTHeaderParameters, JWTPayload, SignJWT } from "jose";
import type QUnit from "qunit";
import {
	EntityType,
	FederationErrorCode,
	InternalErrorCode,
	JwtTyp,
	MediaType,
} from "../../../../packages/core/src/constants.js";
import { isErr, isOk } from "../../../../packages/core/src/errors.js";
import {
	selectHistoricalVerificationKey,
	verifyHistoricalKeysResponse,
} from "../../../../packages/core/src/federation-api/historical-keys.js";
import {
	fetchHistoricalKeys,
	fetchTrustMarkList,
} from "../../../../packages/core/src/federation-api/index.js";
import {
	fetchResolveResponse,
	verifyResolveResponse,
} from "../../../../packages/core/src/federation-api/resolve.js";
import { fetchListSubordinates } from "../../../../packages/core/src/federation-api/subordinate-listing.js";
import { verifyTrustMarkStatusResponse } from "../../../../packages/core/src/federation-api/trust-mark-status.js";
import { signEntityStatement as _signES } from "../../../../packages/core/src/jose/index.js";
import { fetchJwkSet } from "../../../../packages/core/src/jwks/jwks-uri.js";
import { resolveEntityKeys } from "../../../../packages/core/src/jwks/resolve.js";
import { verifySignedJwkSet } from "../../../../packages/core/src/jwks/signed-jwk-set.js";
import { fetchSignedJwkSet } from "../../../../packages/core/src/jwks/signed-jwks-uri.js";
import { validateSignedJwkSetSpecHygiene } from "../../../../packages/core/src/jwks/spec-hygiene.js";
import type { JWK } from "../../../../packages/core/src/schemas/jwk.js";
import type { EntityId, HttpClient } from "../../../../packages/core/src/types.js";
import {
	generateSigningKey as _genKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── federation-api/index ──────────────────────────────────────────
	{
		const fa_now = Math.floor(Date.now() / 1000);

		async function setupFAKeys() {
			const { privateKey, publicKey } = await _genKey("ES256");
			const kid = "test-key-1";
			const priv = { ...privateKey, kid };
			const pub = { ...publicKey, kid };
			const jwks: import("../../../../packages/core/src/schemas/jwk.js").JWKSet = { keys: [pub] };
			const signer = new SigningEntryFixture(priv);
			return { priv, pub, jwks, kid, signer };
		}

		module("core / verifyResolveResponse", () => {
			test("accepts valid resolve-response+jwt", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						sub: "https://leaf.example.com",
						iat: fa_now,
						exp: fa_now + 3600,
						metadata: { federation_entity: { organization_name: "Test" } },
						trust_chain: ["jwt1", "jwt2"],
					},
					signer,
					{ typ: JwtTyp.ResolveResponse },
				);
				const result = await verifyResolveResponse(jwt, jwks, {
					engine: testEngine,
					expectedIssuer: "https://authority.example.com",
					expectedSubject: "https://leaf.example.com",
				});
				t.true(result.ok);
				if (result.ok) {
					t.equal(result.value.sub, "https://leaf.example.com");
				}
			});
			test("rejects wrong typ header", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						sub: "https://leaf.example.com",
						iat: fa_now,
						exp: fa_now + 3600,
						metadata: { federation_entity: {} },
						trust_chain: ["jwt1"],
					},
					signer,
					{ typ: JwtTyp.EntityStatement },
				);
				t.false(
					(
						await verifyResolveResponse(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
							expectedSubject: "https://leaf.example.com",
						})
					).ok,
				);
			});
			async function audienceFixture(overrides: Record<string, unknown> = {}) {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						sub: "https://leaf.example.com",
						iat: fa_now,
						exp: fa_now + 3600,
						metadata: { federation_entity: {} },
						trust_chain: ["jwt1"],
						...overrides,
					},
					signer,
					{ typ: JwtTyp.ResolveResponse },
				);
				return { jwt, jwks };
			}
			test("audience binding accepts matching string and array recipients without rewriting them", async (t) => {
				const recipient = "https://client.example.com";
				for (const aud of [recipient, [recipient], [recipient, recipient]]) {
					const { jwt, jwks } = await audienceFixture({ aud });
					const result = await verifyResolveResponse(jwt, jwks, {
						engine: testEngine,
						expectedIssuer: "https://authority.example.com",
						expectedSubject: "https://leaf.example.com",
						expectedAudience: recipient,
					});
					t.true(result.ok, JSON.stringify(result));
					if (result.ok) t.deepEqual(result.value.aud, aud);
				}
			});
			test("audience binding rejects missing caller identity and mismatched recipients", async (t) => {
				for (const aud of ["https://client.example.com", ["https://client.example.com"]]) {
					const { jwt, jwks } = await audienceFixture({ aud });
					for (const options of [
						undefined,
						{ expectedAudience: "https://other.example.com" },
						{ expectedAudience: "https://client.example.com/" },
						{ expectedAudience: "https://CLIENT.example.com" },
					]) {
						const result = await verifyResolveResponse(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
							expectedSubject: "https://leaf.example.com",
							...options,
						});
						t.false(result.ok, JSON.stringify({ aud, options }));
						if (!result.ok) {
							t.equal(result.error.code, InternalErrorCode.SignatureInvalid);
							t.true(result.error.description.includes("audience"));
						}
					}
				}
			});
			test("audience binding preserves audience-free responses with or without caller identity", async (t) => {
				const { jwt, jwks } = await audienceFixture();
				for (const options of [undefined, { expectedAudience: "https://client.example.com" }]) {
					const result = await verifyResolveResponse(jwt, jwks, {
						engine: testEngine,
						expectedIssuer: "https://authority.example.com",
						expectedSubject: "https://leaf.example.com",
						...options,
					});
					t.true(result.ok);
					if (result.ok) t.equal(result.value.aud, undefined);
				}
			});
			test("audience binding rejects malformed audiences and additional recipients", async (t) => {
				for (const aud of [
					[],
					"",
					[""],
					null,
					123,
					["https://client.example.com", 123],
					"http://client.example.com",
					"https://client.example.com?query=1",
					"https://client.example.com#fragment",
					["https://client.example.com", "https://other.example.com"],
				]) {
					const { jwt, jwks } = await audienceFixture({ aud });
					const result = await verifyResolveResponse(jwt, jwks, {
						engine: testEngine,
						expectedIssuer: "https://authority.example.com",
						expectedSubject: "https://leaf.example.com",
						expectedAudience: "https://client.example.com",
					});
					t.false(result.ok, JSON.stringify(aud));
					if (!result.ok) t.equal(result.error.code, InternalErrorCode.SignatureInvalid);
				}
			});
			test("audience binding rejects invalid configured identities even without aud", async (t) => {
				const { jwt, jwks } = await audienceFixture();
				for (const expectedAudience of [
					"",
					"not-an-id",
					"http://client.example.com",
					"https://client.example.com?query=1",
					"https://user@client.example.com",
				]) {
					const result = await verifyResolveResponse(jwt, jwks, {
						engine: testEngine,
						expectedIssuer: "https://authority.example.com",
						expectedSubject: "https://leaf.example.com",
						expectedAudience,
					});
					t.false(result.ok, expectedAudience);
					if (!result.ok) t.equal(result.error.code, InternalErrorCode.SignatureInvalid);
				}
			});
			test("audience binding preserves expiration, clock, and signature checks", async (t) => {
				const expectedAudience = "https://client.example.com";
				const { jwt, jwks } = await audienceFixture({ aud: expectedAudience, exp: fa_now + 10 });
				t.false(
					(
						await verifyResolveResponse(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
							expectedSubject: "https://leaf.example.com",
							expectedAudience,
							clock: { now: () => fa_now + 10 },
							clockSkewSeconds: 0,
						})
					).ok,
				);
				t.true(
					(
						await verifyResolveResponse(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
							expectedSubject: "https://leaf.example.com",
							expectedAudience,
							clock: { now: () => fa_now + 10 },
							clockSkewSeconds: 1,
						})
					).ok,
				);
				const wrongKeys = await setupFAKeys();
				t.false(
					(
						await verifyResolveResponse(jwt, wrongKeys.jwks, {
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
							expectedSubject: "https://leaf.example.com",
							expectedAudience,
						})
					).ok,
				);
			});
			test("accepts resolve response with additional claims", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						sub: "https://leaf.example.com",
						iat: fa_now,
						exp: fa_now + 3600,
						metadata: { federation_entity: { organization_name: "Test" } },
						trust_chain: ["jwt1"],
						custom_claim: "value",
					},
					signer,
					{ typ: JwtTyp.ResolveResponse },
				);
				t.true(
					(
						await verifyResolveResponse(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
							expectedSubject: "https://leaf.example.com",
						})
					).ok,
				);
			});
			test("rejects invalid signature", async (t) => {
				const { signer, kid } = await setupFAKeys();
				const { publicKey: otherPub } = await _genKey("ES256");
				const otherJwks = { keys: [{ ...otherPub, kid }] };
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						sub: "https://leaf.example.com",
						iat: fa_now,
						exp: fa_now + 3600,
						metadata: { federation_entity: {} },
						trust_chain: ["jwt1"],
					},
					signer,
					{ typ: JwtTyp.ResolveResponse },
				);
				t.false(
					(
						await verifyResolveResponse(jwt, otherJwks, {
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
							expectedSubject: "https://leaf.example.com",
						})
					).ok,
				);
			});
		});

		module("core / verifyTrustMarkStatusResponse", () => {
			test("accepts valid trust-mark-status-response+jwt", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						iat: fa_now,
						trust_mark: "some.jwt.token",
						status: "active",
					},
					signer,
					{ typ: JwtTyp.TrustMarkStatusResponse },
				);
				const result = await verifyTrustMarkStatusResponse(jwt, jwks, {
					engine: testEngine,
					expectedIssuer: "https://authority.example.com",
					expectedTrustMark: "some.jwt.token",
				});
				t.true(result.ok);
				if (result.ok) {
					t.equal(result.value.status, "active");
				}
			});
			test("rejects wrong typ header", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						iat: fa_now,
						trust_mark: "some.jwt",
						status: "active",
					},
					signer,
					{ typ: JwtTyp.EntityStatement },
				);
				t.false(
					(
						await verifyTrustMarkStatusResponse(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
							expectedTrustMark: "some.jwt.token",
						})
					).ok,
				);
			});
			test("accepts additional status values", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						iat: fa_now,
						trust_mark: "some.jwt.token",
						status: "suspended",
					},
					signer,
					{ typ: JwtTyp.TrustMarkStatusResponse },
				);
				const result = await verifyTrustMarkStatusResponse(jwt, jwks, {
					engine: testEngine,
					expectedIssuer: "https://authority.example.com",
					expectedTrustMark: "some.jwt.token",
				});
				t.true(result.ok);
				if (result.ok) {
					t.equal(result.value.status, "suspended");
				}
			});
			test("accepts additional claims in trust mark status response", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						iat: fa_now,
						trust_mark: "some.jwt.token",
						status: "active",
						custom_field: "extra",
					},
					signer,
					{ typ: JwtTyp.TrustMarkStatusResponse },
				);
				t.true(
					(
						await verifyTrustMarkStatusResponse(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
							expectedTrustMark: "some.jwt.token",
						})
					).ok,
				);
			});
		});

		module("core / verifyHistoricalKeysResponse", () => {
			test("accepts valid jwk-set+jwt", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						iat: fa_now,
						keys: [{ kty: "EC", kid: "old-key-1", exp: fa_now - 3600 }],
					},
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				const result = await verifyHistoricalKeysResponse(jwt, jwks, {
					engine: testEngine,
					expectedIssuer: "https://authority.example.com",
				});
				t.true(result.ok);
				if (result.ok) {
					t.equal(result.value.keys.length, 1);
				}
			});
			test("rejects wrong typ header", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						iat: fa_now,
						keys: [{ kty: "EC", kid: "k1", exp: fa_now }],
					},
					signer,
					{ typ: JwtTyp.EntityStatement },
				);
				t.false(
					(
						await verifyHistoricalKeysResponse(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
						})
					).ok,
				);
			});
			test("rejects keys without kid", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{ iss: "https://authority.example.com", iat: fa_now, keys: [{ kty: "EC", exp: fa_now }] },
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				t.false(
					(
						await verifyHistoricalKeysResponse(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
						})
					).ok,
				);
			});
		});

		module("core / selectHistoricalVerificationKey", () => {
			const historicalKey = {
				kty: "EC",
				kid: "old-key-1",
				crv: "P-256",
				x: "abc",
				y: "def",
				iat: 1_000,
				exp: 2_000,
			};

			test("selects a matching key valid at statement time", (t) => {
				const result = selectHistoricalVerificationKey([historicalKey], {
					kid: "old-key-1",
					validAt: 1_500,
				});
				t.true(result.ok);
				if (result.ok) {
					t.equal(result.value.kid, "old-key-1");
				}
			});

			test("rejects a key at or after expiration", (t) => {
				const result = selectHistoricalVerificationKey([historicalKey], {
					kid: "old-key-1",
					validAt: 2_000,
				});
				t.false(result.ok);
			});

			test("rejects a key before its validity window", (t) => {
				const result = selectHistoricalVerificationKey([{ ...historicalKey, nbf: 1_600 }], {
					kid: "old-key-1",
					validAt: 1_500,
				});
				t.false(result.ok);
			});

			test("rejects a key revoked at the validation time", (t) => {
				const result = selectHistoricalVerificationKey(
					[
						{
							...historicalKey,
							revoked: { revoked_at: 1_500, reason: "superseded" },
						},
					],
					{ kid: "old-key-1", validAt: 1_500 },
				);
				t.false(result.ok);
			});

			test("rejects a security-revoked key before the revocation time", (t) => {
				const result = selectHistoricalVerificationKey(
					[
						{
							...historicalKey,
							revoked: { revoked_at: 1_900, reason: "compromised" },
						},
					],
					{ kid: "old-key-1", validAt: 1_200 },
				);
				t.false(result.ok);
			});

			test("rejects missing kid", (t) => {
				const result = selectHistoricalVerificationKey([historicalKey], {
					kid: "missing",
					validAt: 1_500,
				});
				t.false(result.ok);
			});
		});

		function mixedSigningAndEncryptionKeys(publicKey: JWK): JWK[] {
			const signingKey = { ...publicKey, kid: "sig-1", alg: "ES256" };
			delete signingKey.use;
			return [signingKey, { kty: "RSA", kid: "enc-1", n: "n1", e: "AQAB", alg: "RSA-OAEP-256" }];
		}

		module("core / verifySignedJwkSet", () => {
			test("accepts valid jwk-set+jwt with required claims iss, sub, keys", async (t) => {
				const { signer, pub, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://entity.example.com",
						sub: "https://entity.example.com",
						iat: fa_now,
						keys: [pub],
					},
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				const result = await verifySignedJwkSet(jwt, jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
				});
				t.true(result.ok);
				if (result.ok) {
					t.equal(result.value.iss, "https://entity.example.com");
					t.equal(result.value.sub, "https://entity.example.com");
					t.equal(result.value.keys.length, 1);
				}
			});
			test("rejects wrong typ header", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const { publicKey: otherPub } = await _genKey("ES256");
				const jwt = await _signES(
					{
						iss: "https://entity.example.com",
						sub: "https://entity.example.com",
						iat: fa_now,
						keys: [otherPub],
					},
					signer,
					{ typ: JwtTyp.EntityStatement },
				);
				t.false(
					(
						await verifySignedJwkSet(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://entity.example.com",
							expectedOwner: "https://entity.example.com",
						})
					).ok,
				);
			});
			test("rejects missing keys in payload", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{ iss: "https://entity.example.com", sub: "https://entity.example.com", iat: fa_now },
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				t.false(
					(
						await verifySignedJwkSet(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://entity.example.com",
							expectedOwner: "https://entity.example.com",
						})
					).ok,
				);
			});
			test("rejects missing iss in payload", async (t) => {
				const { signer, pub, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{ sub: "https://entity.example.com", iat: fa_now, keys: [pub] } as Parameters<
						typeof _signES
					>[0],
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				t.false(
					(
						await verifySignedJwkSet(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://entity.example.com",
							expectedOwner: "https://entity.example.com",
						})
					).ok,
				);
			});
			test("rejects missing sub in payload", async (t) => {
				const { signer, pub, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{ iss: "https://entity.example.com", iat: fa_now, keys: [pub] } as Parameters<
						typeof _signES
					>[0],
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				t.false(
					(
						await verifySignedJwkSet(jwt, jwks, {
							engine: testEngine,
							expectedIssuer: "https://entity.example.com",
							expectedOwner: "https://entity.example.com",
						})
					).ok,
				);
			});
			test("rejects invalid signature (wrong key)", async (t) => {
				const { pub } = await setupFAKeys();
				const { privateKey: signerPriv } = await _genKey("ES256");
				const { publicKey: wrongPub } = await _genKey("ES256");
				const wrongJwks = { keys: [wrongPub] };
				const jwt = await _signES(
					{
						iss: "https://entity.example.com",
						sub: "https://entity.example.com",
						iat: fa_now,
						keys: [pub],
					},
					new SigningEntryFixture(signerPriv),
					{ typ: JwtTyp.JwkSet },
				);
				t.false(
					(
						await verifySignedJwkSet(jwt, wrongJwks, {
							engine: testEngine,
							expectedIssuer: "https://entity.example.com",
							expectedOwner: "https://entity.example.com",
						})
					).ok,
				);
			});
			test("rejects mixed signing and encryption keys without use", async (t) => {
				const { signer, pub, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://entity.example.com",
						sub: "https://entity.example.com",
						iat: fa_now,
						keys: mixedSigningAndEncryptionKeys(pub),
					},
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				const result = await verifySignedJwkSet(jwt, jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
				});
				t.false(result.ok);
				if (result.ok) return;
				t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
				t.ok(result.error.description.includes("'use'"));
			});
			test("rejects JWT without kid header", async (t) => {
				const jose = await import("jose");
				const { priv, pub, jwks } = await setupFAKeys();
				const cryptoKey = await jose.importJWK(priv as unknown as JoseJWK, "ES256");
				const jwt = await new jose.SignJWT({
					iss: "https://entity.example.com",
					sub: "https://entity.example.com",
					iat: fa_now,
					keys: [pub],
				} as unknown as JWTPayload)
					.setProtectedHeader({ alg: "ES256", typ: JwtTyp.JwkSet } as JWTHeaderParameters)
					.sign(cryptoKey as Parameters<SignJWT["sign"]>[0]);
				const result = await verifySignedJwkSet(jwt, jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
				});
				t.false(result.ok);
			});
		});

		module("core / fetchSignedJwkSet", () => {
			async function buildSignedJwkSetJwt(keysFor?: (publicKey: JWK) => JWK[]) {
				const { signer, pub, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://entity.example.com",
						sub: "https://entity.example.com",
						iat: fa_now,
						keys: keysFor ? keysFor(pub) : [pub],
					},
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				return { jwt, jwks };
			}

			test("happy path: 200 + correct Content-Type + valid JWT", async (t) => {
				const { jwt, jwks } = await buildSignedJwkSetJwt();
				const httpClient: HttpClient = async () =>
					new Response(jwt, {
						status: 200,
						headers: { "Content-Type": "application/jwk-set+jwt;charset=UTF-8" },
					});
				const result = await fetchSignedJwkSet("https://entity.example.com/jwks.jose", jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
					httpClient,
				});
				t.true(result.ok);
				if (!result.ok) return;
				t.equal(result.value.iss, "https://entity.example.com");
				t.equal(result.value.keys.length, 1);
			});

			test("rejects http:// URL", async (t) => {
				const { jwks } = await setupFAKeys();
				const result = await fetchSignedJwkSet("http://entity.example.com/jwks.jose", jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
				});
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.toLowerCase().includes("https"));
			});

			test("rejects URL with fragment", async (t) => {
				const { jwks } = await setupFAKeys();
				const result = await fetchSignedJwkSet("https://entity.example.com/jwks.jose#frag", jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
				});
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("fragment"));
			});

			test("rejects HTTP 404", async (t) => {
				const { jwks } = await setupFAKeys();
				const httpClient: HttpClient = async () =>
					new Response("not found", {
						status: 404,
						headers: { "Content-Type": "application/jwk-set+jwt" },
					});
				const result = await fetchSignedJwkSet("https://entity.example.com/jwks.jose", jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
					httpClient,
				});
				t.false(result.ok);
			});

			test("rejects 200 with wrong Content-Type", async (t) => {
				const { jwt, jwks } = await buildSignedJwkSetJwt();
				const httpClient: HttpClient = async () =>
					new Response(jwt, {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				const result = await fetchSignedJwkSet("https://entity.example.com/jwks.jose", jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
					httpClient,
				});
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("Content-Type"));
			});

			test("rejects an unsupported response charset", async (t) => {
				const { jwt, jwks } = await buildSignedJwkSetJwt();
				const httpClient: HttpClient = async () =>
					new Response(jwt, {
						status: 200,
						headers: { "Content-Type": "application/jwk-set+jwt; charset=utf-16" },
					});
				const result = await fetchSignedJwkSet("https://entity.example.com/jwks.jose", jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
					httpClient,
				});
				t.false(result.ok);
				if (!result.ok) t.ok(result.error.description.includes("Content-Type"));
			});

			test("rejects mixed signing and encryption keys without use", async (t) => {
				const { jwt, jwks } = await buildSignedJwkSetJwt(mixedSigningAndEncryptionKeys);
				const httpClient: HttpClient = async () =>
					new Response(jwt, {
						status: 200,
						headers: { "Content-Type": "application/jwk-set+jwt" },
					});
				const result = await fetchSignedJwkSet("https://entity.example.com/jwks.jose", jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
					httpClient,
				});
				t.false(result.ok);
				if (result.ok) return;
				t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
				t.ok(result.error.description.includes("'use'"));
			});

			test("propagates verifier failure (typ mismatch)", async (t) => {
				const { signer, pub, jwks } = await setupFAKeys();
				const wrongTypJwt = await _signES(
					{
						iss: "https://entity.example.com",
						sub: "https://entity.example.com",
						iat: fa_now,
						keys: [pub],
					},
					signer,
					{ typ: JwtTyp.EntityStatement },
				);
				const httpClient: HttpClient = async () =>
					new Response(wrongTypJwt, {
						status: 200,
						headers: { "Content-Type": "application/jwk-set+jwt" },
					});
				const result = await fetchSignedJwkSet("https://entity.example.com/jwks.jose", jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
					httpClient,
				});
				t.false(result.ok);
			});
		});

		module("core / fetchJwkSet", () => {
			async function setupValidJwkSet() {
				const { publicKey } = await _genKey("ES256");
				const pub = { ...publicKey, kid: "test-key-1" };
				return JSON.stringify({ keys: [pub] });
			}

			test("happy path: 200 + valid JWK Set JSON", async (t) => {
				const body = await setupValidJwkSet();
				const httpClient: HttpClient = async () =>
					new Response(body, {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				const result = await fetchJwkSet("https://entity.example.com/jwks.json", {
					engine: testEngine,
					httpClient,
				});
				t.true(result.ok);
				if (!result.ok) return;
				t.equal(result.value.keys.length, 1);
			});

			test("rejects http:// URL", async (t) => {
				const result = await fetchJwkSet("http://entity.example.com/jwks.json", {
					engine: testEngine,
				});
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.toLowerCase().includes("https"));
			});

			test("rejects URL with fragment", async (t) => {
				const result = await fetchJwkSet("https://entity.example.com/jwks.json#frag", {
					engine: testEngine,
				});
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("fragment"));
			});

			test("rejects HTTP 404", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response("not found", {
						status: 404,
						headers: { "Content-Type": "application/json" },
					});
				const result = await fetchJwkSet("https://entity.example.com/jwks.json", {
					engine: testEngine,
					httpClient,
				});
				t.false(result.ok);
			});

			test("rejects 200 with non-JSON body", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response("<html>nope</html>", {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				const result = await fetchJwkSet("https://entity.example.com/jwks.json", {
					engine: testEngine,
					httpClient,
				});
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("not valid JSON"));
			});

			test("rejects 200 with JSON missing 'keys' array", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response(JSON.stringify({ foo: "bar" }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				const result = await fetchJwkSet("https://entity.example.com/jwks.json", {
					engine: testEngine,
					httpClient,
				});
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("not a valid JWK Set"));
			});

			test("rejects mixed signing+encryption JWK Set without 'use'", async (t) => {
				const { publicKey: ecPub } = await _genKey("ES256");
				const sig = { ...ecPub, kid: "sig-1", alg: "ES256" };
				const enc = {
					kty: "RSA",
					kid: "enc-1",
					n: "n1",
					e: "AQAB",
					alg: "RSA-OAEP-256",
				};
				const body = JSON.stringify({ keys: [sig, enc] });
				const httpClient: HttpClient = async () =>
					new Response(body, {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				const result = await fetchJwkSet("https://entity.example.com/jwks.json", {
					engine: testEngine,
					httpClient,
				});
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("'use'"));
			});
		});

		module("core / resolveEntityKeys", () => {
			async function buildSignedJwkSetJwt() {
				const { signer, pub, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://entity.example.com",
						sub: "https://entity.example.com",
						iat: fa_now,
						keys: [pub],
					},
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				return { jwt, jwks, pub };
			}

			function inlineKey() {
				return { kty: "EC" as const, kid: "inline-1", crv: "P-256", x: "x1", y: "y1" };
			}

			test("uses signed_jwks_uri when all three representations are present", async (t) => {
				const { jwt, jwks } = await buildSignedJwkSetJwt();
				const httpClient: HttpClient = async (url) => {
					if ((url as string).includes("signed")) {
						return new Response(jwt, {
							status: 200,
							headers: { "Content-Type": "application/jwk-set+jwt" },
						});
					}
					return new Response(JSON.stringify({ keys: [inlineKey()] }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				};
				const result = await resolveEntityKeys(
					{
						signed_jwks_uri: "https://entity.example.com/signed.jose",
						jwks: { keys: [inlineKey()] },
						jwks_uri: "https://entity.example.com/jwks.json",
					},
					jwks,
					{
						engine: testEngine,
						expectedIssuer: "https://entity.example.com",
						expectedOwner: "https://entity.example.com",
						httpClient,
					},
				);
				t.true(result.ok);
				if (!result.ok) return;
				t.equal(result.value.source, "signed_jwks_uri");
			});

			test("falls back to jwks (inline) when signed_jwks_uri absent", async (t) => {
				const { jwks } = await setupFAKeys();
				const result = await resolveEntityKeys(
					{
						jwks: { keys: [inlineKey()] },
						jwks_uri: "https://entity.example.com/jwks.json",
					},
					jwks,
					{
						engine: testEngine,
						expectedIssuer: "https://entity.example.com",
						expectedOwner: "https://entity.example.com",
					},
				);
				t.true(result.ok);
				if (!result.ok) return;
				t.equal(result.value.source, "jwks");
				t.equal(result.value.keys.length, 1);
			});

			test("uses jwks_uri when only that representation is present", async (t) => {
				const { jwks } = await setupFAKeys();
				const httpClient: HttpClient = async () =>
					new Response(JSON.stringify({ keys: [inlineKey()] }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				const result = await resolveEntityKeys(
					{ jwks_uri: "https://entity.example.com/jwks.json" },
					jwks,
					{
						engine: testEngine,
						expectedIssuer: "https://entity.example.com",
						expectedOwner: "https://entity.example.com",
						httpClient,
					},
				);
				t.true(result.ok);
				if (!result.ok) return;
				t.equal(result.value.source, "jwks_uri");
			});

			test("returns InvalidMetadata when no representation is present", async (t) => {
				const { jwks } = await setupFAKeys();
				const result = await resolveEntityKeys({ issuer: "https://entity.example.com" }, jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
				});
				t.false(result.ok);
				if (result.ok) return;
				t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
				t.ok(result.error.description.includes("no JWK Set representation"));
			});

			test("strict default: signed_jwks_uri failure returns the error (no fallback)", async (t) => {
				const { jwks } = await setupFAKeys();
				const httpClient: HttpClient = async (url) => {
					if ((url as string).includes("signed")) {
						return new Response("not found", {
							status: 404,
							headers: { "Content-Type": "application/jwk-set+jwt" },
						});
					}
					t.notOk(true, "fallback to jwks_uri should not be attempted in strict mode");
					return new Response(JSON.stringify({ keys: [inlineKey()] }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				};
				const result = await resolveEntityKeys(
					{
						signed_jwks_uri: "https://entity.example.com/signed.jose",
						jwks_uri: "https://entity.example.com/jwks.json",
					},
					jwks,
					{
						engine: testEngine,
						expectedIssuer: "https://entity.example.com",
						expectedOwner: "https://entity.example.com",
						httpClient,
					},
				);
				t.false(result.ok);
			});

			test("returns the use-rule error when chosen path violates it", async (t) => {
				const { jwks } = await setupFAKeys();
				const sig = { kty: "EC", kid: "sig-1", crv: "P-256", x: "x1", y: "y1", alg: "ES256" };
				const enc = { kty: "RSA", kid: "enc-1", n: "n1", e: "AQAB", alg: "RSA-OAEP-256" };
				const result = await resolveEntityKeys({ jwks: { keys: [sig, enc] } }, jwks, {
					engine: testEngine,
					expectedIssuer: "https://entity.example.com",
					expectedOwner: "https://entity.example.com",
				});
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("'use'"));
			});

			test("allowFallback: signed fails but jwks present → falls through to jwks", async (t) => {
				const { jwks } = await setupFAKeys();
				const httpClient: HttpClient = async () =>
					new Response("not found", {
						status: 404,
						headers: { "Content-Type": "application/jwk-set+jwt" },
					});
				const result = await resolveEntityKeys(
					{
						signed_jwks_uri: "https://entity.example.com/signed.jose",
						jwks: { keys: [inlineKey()] },
					},
					jwks,
					{
						engine: testEngine,
						expectedIssuer: "https://entity.example.com",
						expectedOwner: "https://entity.example.com",
						httpClient,
						allowFallback: true,
					},
				);
				t.true(result.ok);
				if (!result.ok) return;
				t.equal(result.value.source, "jwks");
			});

			test("allowFallback: all branches failing returns aggregated error", async (t) => {
				const { jwks } = await setupFAKeys();
				const httpClient: HttpClient = async () =>
					new Response("not found", {
						status: 404,
						headers: { "Content-Type": "application/jwk-set+jwt" },
					});
				const result = await resolveEntityKeys(
					{
						signed_jwks_uri: "https://entity.example.com/signed.jose",
						jwks_uri: "https://entity.example.com/jwks.json",
					},
					jwks,
					{
						engine: testEngine,
						expectedIssuer: "https://entity.example.com",
						expectedOwner: "https://entity.example.com",
						httpClient,
						allowFallback: true,
					},
				);
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("[signed_jwks_uri]"));
				t.ok(result.error.description.includes("[jwks_uri]"));
			});
		});

		module("core / validateSignedJwkSetSpecHygiene", () => {
			const ENTITY = "https://entity.example.com";
			type Payload = Parameters<typeof validateSignedJwkSetSpecHygiene>[0];
			function basePayload(): Payload {
				return {
					iss: ENTITY,
					sub: ENTITY,
					keys: [{ kty: "EC", kid: "k1", crv: "P-256", x: "x1", y: "y1" }],
				} as unknown as Payload;
			}

			test("accepts payload with sub === iss and no aud/nbf/jti", (t) => {
				const result = validateSignedJwkSetSpecHygiene(basePayload());
				t.true(result.ok);
			});

			test("rejects payload with sub !== iss", (t) => {
				const result = validateSignedJwkSetSpecHygiene({
					...basePayload(),
					sub: "https://other.example.com",
				} as unknown as Payload);
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("'sub'"));
				t.ok(result.error.description.includes("'iss'"));
			});

			test("rejects payload containing aud", (t) => {
				const result = validateSignedJwkSetSpecHygiene({
					...basePayload(),
					aud: "https://op.example.com",
				} as unknown as Parameters<typeof validateSignedJwkSetSpecHygiene>[0]);
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("'aud'"));
			});

			test("rejects payload containing nbf", (t) => {
				const result = validateSignedJwkSetSpecHygiene({
					...basePayload(),
					nbf: 1234567890,
				} as unknown as Parameters<typeof validateSignedJwkSetSpecHygiene>[0]);
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("'nbf'"));
			});

			test("rejects payload containing jti", (t) => {
				const result = validateSignedJwkSetSpecHygiene({
					...basePayload(),
					jti: "abc-123",
				} as unknown as Parameters<typeof validateSignedJwkSetSpecHygiene>[0]);
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("'jti'"));
			});

			test("default verifySignedJwkSet accepts sub !== iss (regression: library does NOT over-enforce SHOULD)", async (t) => {
				const { signer, pub, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: ENTITY,
						sub: "https://other-owner.example.com",
						iat: fa_now,
						keys: [pub],
					},
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				const result = await verifySignedJwkSet(jwt, jwks, {
					engine: testEngine,
					expectedIssuer: ENTITY,
					expectedOwner: "https://other-owner.example.com",
				});
				t.true(
					result.ok,
					"verifySignedJwkSet must accept sub !== iss; that constraint is opt-in via validateSignedJwkSetSpecHygiene",
				);
			});
		});

		module("core / fetchListSubordinates", () => {
			test("parses JSON array of entity identifiers from list endpoint", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response(JSON.stringify(["https://a.example.com", "https://b.example.com"]), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				const result = await fetchListSubordinates(
					"https://ta.example.com/federation_list",
					undefined,
					{ engine: testEngine, httpClient },
				);
				t.true(result.ok);
				if (result.ok) {
					t.equal(result.value.length, 2);
					t.equal(result.value[0], "https://a.example.com");
					t.equal(result.value[1], "https://b.example.com");
				}
			});
			test("repeats entity_type query for arrays and includes other filters", async (t) => {
				let capturedUrl = "";
				const httpClient: HttpClient = async (input) => {
					capturedUrl = typeof input === "string" ? input : (input as URL).toString();
					return new Response("[]", {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				};
				const result = await fetchListSubordinates(
					"https://ta.example.com/federation_list",
					{
						entityType: [EntityType.OpenIDProvider, EntityType.OpenIDRelyingParty],
						trustMarked: true,
						intermediate: false,
						trustMarkType: "https://ta.example.com/marks/audited",
					},
					{ engine: testEngine, httpClient },
				);
				t.true(result.ok);
				const url = new URL(capturedUrl);
				const types = url.searchParams.getAll("entity_type");
				t.equal(types.length, 2);
				t.equal(types[0], EntityType.OpenIDProvider);
				t.equal(types[1], EntityType.OpenIDRelyingParty);
				t.equal(url.searchParams.get("trust_marked"), "true");
				t.equal(url.searchParams.get("intermediate"), "false");
				t.equal(url.searchParams.get("trust_mark_type"), "https://ta.example.com/marks/audited");
			});
			test("rejects when list endpoint returns a non-array body", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response(JSON.stringify({ foo: 1 }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				const result = await fetchListSubordinates(
					"https://ta.example.com/federation_list",
					undefined,
					{ engine: testEngine, httpClient },
				);
				t.false(result.ok);
			});
		});

		module("core / fetchHistoricalKeys", () => {
			test("happy path: 200 + jwk-set+jwt verifies and returns payload", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						iat: fa_now,
						keys: [{ kty: "EC", kid: "old-1", exp: fa_now - 3600 }],
					},
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				const httpClient: HttpClient = async () =>
					new Response(jwt, {
						status: 200,
						headers: { "Content-Type": "application/jwk-set+jwt;charset=UTF-8" },
					});
				const result = await fetchHistoricalKeys(
					"https://ta.example.com/federation_historical_keys",
					jwks,
					{ engine: testEngine, expectedIssuer: "https://authority.example.com", httpClient },
				);
				t.true(isOk(result));
				if (isOk(result)) t.equal(result.value.keys.length, 1);
			});

			test("rejects http endpoint URL", async (t) => {
				const { jwks } = await setupFAKeys();
				const result = await fetchHistoricalKeys(
					"http://ta.example.com/federation_historical_keys",
					jwks,
					{ engine: testEngine, expectedIssuer: "https://authority.example.com" },
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.toLowerCase().includes("https"));
			});

			test("rejects 404", async (t) => {
				const { jwks } = await setupFAKeys();
				const httpClient: HttpClient = async () =>
					new Response("not found", {
						status: 404,
						headers: { "Content-Type": "application/jwk-set+jwt" },
					});
				const result = await fetchHistoricalKeys(
					"https://ta.example.com/federation_historical_keys",
					jwks,
					{ engine: testEngine, expectedIssuer: "https://authority.example.com", httpClient },
				);
				t.true(isErr(result));
			});

			test("rejects wrong Content-Type", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						iat: fa_now,
						keys: [{ kty: "EC", kid: "k1", exp: fa_now }],
					},
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				const httpClient: HttpClient = async () =>
					new Response(jwt, {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				const result = await fetchHistoricalKeys(
					"https://ta.example.com/federation_historical_keys",
					jwks,
					{ engine: testEngine, expectedIssuer: "https://authority.example.com", httpClient },
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.toLowerCase().includes("content-type"));
			});

			test("rejects an unsupported response charset", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						iat: fa_now,
						keys: [{ kty: "EC", kid: "k1", exp: fa_now }],
					},
					signer,
					{ typ: JwtTyp.JwkSet },
				);
				const httpClient: HttpClient = async () =>
					new Response(jwt, {
						status: 200,
						headers: { "Content-Type": "application/jwk-set+jwt; charset=utf-16" },
					});
				const result = await fetchHistoricalKeys(
					"https://ta.example.com/federation_historical_keys",
					jwks,
					{ engine: testEngine, expectedIssuer: "https://authority.example.com", httpClient },
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.toLowerCase().includes("content-type"));
			});

			test("propagates verifier failure (wrong typ)", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://authority.example.com",
						iat: fa_now,
						keys: [{ kty: "EC", kid: "k1", exp: fa_now }],
					},
					signer,
					{ typ: JwtTyp.EntityStatement },
				);
				const httpClient: HttpClient = async () =>
					new Response(jwt, {
						status: 200,
						headers: { "Content-Type": "application/jwk-set+jwt" },
					});
				const result = await fetchHistoricalKeys(
					"https://ta.example.com/federation_historical_keys",
					jwks,
					{ engine: testEngine, expectedIssuer: "https://authority.example.com", httpClient },
				);
				t.true(isErr(result));
			});
		});

		module("core / fetchTrustMarkList", () => {
			test("happy path: returns array of Entity Identifiers", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response(JSON.stringify(["https://a.example.com", "https://b.example.com"]), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				const result = await fetchTrustMarkList(
					"https://issuer.example.com/federation_trust_mark_list",
					{ trustMarkType: "https://example.com/tm" },
					{ engine: testEngine, httpClient },
				);
				t.true(isOk(result));
				if (isOk(result)) {
					t.equal(result.value.length, 2);
					t.equal(result.value[0], "https://a.example.com");
				}
			});

			test("includes optional sub query parameter when provided", async (t) => {
				let capturedUrl = "";
				const httpClient: HttpClient = async (url) => {
					capturedUrl = url as string;
					return new Response(JSON.stringify(["https://leaf.example.com"]), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				};
				const result = await fetchTrustMarkList(
					"https://issuer.example.com/federation_trust_mark_list",
					{
						trustMarkType: "https://example.com/tm",
						sub: "https://leaf.example.com" as EntityId,
					},
					{ engine: testEngine, httpClient },
				);
				t.true(isOk(result));
				t.true(capturedUrl.includes("sub=https"));
				t.true(capturedUrl.includes("trust_mark_type=https"));
			});

			test("rejects http endpoint URL", async (t) => {
				const result = await fetchTrustMarkList(
					"http://issuer.example.com/federation_trust_mark_list",
					{ trustMarkType: "https://example.com/tm" },
					{ engine: testEngine },
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.toLowerCase().includes("https"));
			});

			test("rejects missing trust_mark_type", async (t) => {
				const result = await fetchTrustMarkList(
					"https://issuer.example.com/federation_trust_mark_list",
					{ trustMarkType: "" },
					{ engine: testEngine },
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.includes("trust_mark_type"));
			});

			test("rejects missing or incorrect Content-Type", async (t) => {
				const cases: Array<[string, Record<string, string> | undefined]> = [
					["missing", undefined],
					["incorrect", { "Content-Type": "text/plain" }],
				];

				for (const [name, headers] of cases) {
					const httpClient: HttpClient = async () =>
						new Response(JSON.stringify(["https://leaf.example.com"]), {
							status: 200,
							...(headers ? { headers } : {}),
						});
					const result = await fetchTrustMarkList(
						"https://issuer.example.com/federation_trust_mark_list",
						{ trustMarkType: "https://example.com/tm" },
						{ engine: testEngine, httpClient },
					);
					t.true(isErr(result), name);
					if (isErr(result))
						t.true(result.error.description.toLowerCase().includes("content-type"), name);
				}
			});

			test("rejects non-array JSON response", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response(JSON.stringify({ entities: [] }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				const result = await fetchTrustMarkList(
					"https://issuer.example.com/federation_trust_mark_list",
					{ trustMarkType: "https://example.com/tm" },
					{ engine: testEngine, httpClient },
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.includes("array"));
			});
		});

		module("core / fetchResolveResponse", () => {
			test("returns raw JWT bytes that pipe into verifyResolveResponse", async (t) => {
				const { signer, jwks } = await setupFAKeys();
				const jwt = await _signES(
					{
						iss: "https://resolver.example.com",
						sub: "https://leaf.example.com",
						iat: fa_now,
						exp: fa_now + 3600,
						metadata: { federation_entity: { organization_name: "Resolved" } },
						trust_chain: ["jwt1", "jwt2"],
					},
					signer,
					{ typ: JwtTyp.ResolveResponse },
				);
				const httpClient: HttpClient = async () =>
					new Response(jwt, {
						status: 200,
						headers: { "Content-Type": `${MediaType.ResolveResponse};charset=UTF-8` },
					});
				const fetchResult = await fetchResolveResponse(
					"https://resolver.example.com/federation_resolve",
					{
						sub: "https://leaf.example.com" as EntityId,
						trustAnchor: "https://ta.example.com" as EntityId,
					},
					{ engine: testEngine, httpClient },
				);
				t.true(fetchResult.ok);
				if (!fetchResult.ok) return;
				const verifyResult = await verifyResolveResponse(fetchResult.value, jwks, {
					engine: testEngine,
					expectedIssuer: "https://resolver.example.com",
					expectedSubject: "https://leaf.example.com",
				});
				t.true(verifyResult.ok);
				if (verifyResult.ok) {
					t.equal(verifyResult.value.sub, "https://leaf.example.com");
				}
			});
			test("repeats trust_anchor and entity_type queries for arrays alongside required sub", async (t) => {
				let capturedUrl = "";
				const httpClient: HttpClient = async (input) => {
					capturedUrl = typeof input === "string" ? input : (input as URL).toString();
					return new Response("body", {
						status: 200,
						headers: { "Content-Type": MediaType.ResolveResponse },
					});
				};
				await fetchResolveResponse(
					"https://resolver.example.com/federation_resolve",
					{
						sub: "https://leaf.example.com" as EntityId,
						trustAnchor: [
							"https://ta1.example.com" as EntityId,
							"https://ta2.example.com" as EntityId,
						],
						entityType: [EntityType.OpenIDProvider, EntityType.FederationEntity],
					},
					{ engine: testEngine, httpClient },
				);
				const url = new URL(capturedUrl);
				t.equal(url.searchParams.get("sub"), "https://leaf.example.com");
				const tas = url.searchParams.getAll("trust_anchor");
				t.equal(tas.length, 2);
				t.equal(tas[0], "https://ta1.example.com");
				t.equal(tas[1], "https://ta2.example.com");
				const types = url.searchParams.getAll("entity_type");
				t.equal(types.length, 2);
				t.equal(types[0], EntityType.OpenIDProvider);
				t.equal(types[1], EntityType.FederationEntity);
			});
			test("returns network error on HTTP non-2xx response", async (t) => {
				const httpClient: HttpClient = async () => new Response("not found", { status: 404 });
				const result = await fetchResolveResponse(
					"https://resolver.example.com/federation_resolve",
					{
						sub: "https://leaf.example.com" as EntityId,
						trustAnchor: "https://ta.example.com" as EntityId,
					},
					{ engine: testEngine, httpClient },
				);
				t.false(result.ok);
			});

			test("rejects missing, wrong, or unsupported Content-Type", async (t) => {
				const cases: Array<[string, Record<string, string> | undefined]> = [
					["missing", undefined],
					["wrong", { "Content-Type": MediaType.Json }],
					[
						"unsupported charset",
						{ "Content-Type": `${MediaType.ResolveResponse}; charset=utf-16` },
					],
				];

				for (const [name, headers] of cases) {
					const httpClient: HttpClient = async () =>
						new Response("jwt", { status: 200, ...(headers ? { headers } : {}) });
					const result = await fetchResolveResponse(
						"https://resolver.example.com/federation_resolve",
						{
							sub: "https://leaf.example.com" as EntityId,
							trustAnchor: "https://ta.example.com" as EntityId,
						},
						{ engine: testEngine, httpClient },
					);
					t.false(result.ok, name);
					if (!result.ok) t.true(result.error.description.includes("Content-Type"), name);
				}
			});
		});
	}
};
