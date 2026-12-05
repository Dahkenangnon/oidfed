import type { KeyringEntry } from "@oidfed/crypto";
import type { JWK as JoseJWK, JWTPayload, SignJWT } from "jose";
import type QUnit from "qunit";
import { JwtTyp } from "../../../../packages/core/src/constants.js";
import { isErr, isOk } from "../../../../packages/core/src/errors.js";
import { verifyClientAssertion } from "../../../../packages/core/src/jose/client-auth.js";
import { stripPrivateFields } from "../../../../packages/core/src/jose/keys.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import {
	assertTypHeader,
	decodeEntityConfiguration,
	decodeEntityStatement,
	decodeSubordinateStatement,
	verifyEntityStatement,
} from "../../../../packages/core/src/jose/verify.js";
import type { JWK } from "../../../../packages/core/src/schemas/jwk.js";
import { replayStorage } from "../../../storage-fixtures.js";
import {
	generateSigningKey,
	instrumentSigningEntry,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── jose/sign-verify ──────────────────────────────────────────────
	{
		const sv_now = Math.floor(Date.now() / 1000);

		module("core / sign and verify round-trip", () => {
			test("accepts a custom signer without exposing key material", async (t) => {
				const { publicKey, privateKey } = await generateSigningKey("ES256");
				const softwareSigner = new SigningEntryFixture(privateKey);
				const customSigner: KeyringEntry = instrumentSigningEntry(
					softwareSigner,
					(payload, protectedHeader) => softwareSigner.signJwt(payload, protectedHeader),
				);
				const jwt = await signEntityStatement(
					{
						iss: "https://custom-signer.example.com",
						sub: "https://custom-signer.example.com",
						iat: sv_now,
						exp: sv_now + 3600,
					},
					customSigner,
				);
				t.true(
					isOk(await verifyEntityStatement(jwt, { keys: [publicKey] }, { engine: testEngine })),
				);
			});

			test("signs and verifies an entity statement with ES256", async (t) => {
				const { publicKey, privateKey } = await generateSigningKey("ES256");
				const jwt = await signEntityStatement(
					{
						iss: "https://example.com",
						sub: "https://example.com",
						iat: sv_now,
						exp: sv_now + 3600,
					},
					new SigningEntryFixture(privateKey),
				);
				t.equal(typeof jwt, "string");
				t.equal(jwt.split(".").length, 3);
				const result = await verifyEntityStatement(
					jwt,
					{ keys: [publicKey] },
					{ engine: testEngine },
				);
				t.true(isOk(result));
				if (isOk(result)) {
					t.equal(result.value.payload.iss, "https://example.com");
					t.equal(result.value.payload.sub, "https://example.com");
					t.equal(result.value.header.typ, JwtTyp.EntityStatement);
				}
			});
			test("uses the injected NumericDate clock for claim verification", async (t) => {
				const { publicKey, privateKey } = await generateSigningKey("ES256");
				const jwt = await signEntityStatement(
					{
						iss: "https://clock.example.com",
						sub: "https://clock.example.com",
						iat: 1_000,
						exp: 1_100,
					},
					new SigningEntryFixture(privateKey),
				);
				const result = await verifyEntityStatement(
					jwt,
					{ keys: [publicKey] },
					{ engine: testEngine, clock: { now: () => 1_050 }, clockSkewSeconds: 0 },
				);
				t.true(isOk(result));
			});
			test("signs and verifies with PS256", async (t) => {
				const { publicKey, privateKey } = await generateSigningKey("PS256");
				const jwt = await signEntityStatement(
					{
						iss: "https://rsa.example.com",
						sub: "https://rsa.example.com",
						iat: sv_now,
						exp: sv_now + 3600,
					},
					new SigningEntryFixture(privateKey),
				);
				const result = await verifyEntityStatement(
					jwt,
					{ keys: [publicKey] },
					{ engine: testEngine },
				);
				t.true(isOk(result));
				if (isOk(result)) {
					t.equal(result.value.header.alg, "PS256");
				}
			});
			test("fails verification with wrong key", async (t) => {
				const keys1 = await generateSigningKey("ES256");
				const keys2 = await generateSigningKey("ES256");
				const jwt = await signEntityStatement(
					{
						iss: "https://example.com",
						sub: "https://example.com",
						iat: sv_now,
						exp: sv_now + 3600,
					},
					new SigningEntryFixture(keys1.privateKey),
				);
				t.true(
					isErr(
						await verifyEntityStatement(jwt, { keys: [keys2.publicKey] }, { engine: testEngine }),
					),
				);
			});
			test("fails verification with wrong typ", async (t) => {
				const { publicKey, privateKey } = await generateSigningKey("ES256");
				const jwt = await signEntityStatement(
					{
						iss: "https://example.com",
						sub: "https://example.com",
						iat: sv_now,
						exp: sv_now + 3600,
					},
					new SigningEntryFixture(privateKey),
					{ typ: "trust-mark+jwt" },
				);
				const result = await verifyEntityStatement(
					jwt,
					{ keys: [publicKey] },
					{ engine: testEngine },
				);
				t.true(isErr(result));
				if (isErr(result)) {
					t.true(result.error.description.includes("typ"));
				}
			});
			test("fails verification when kid header is missing", async (t) => {
				const { publicKey, privateKey } = await generateSigningKey("ES256");
				const jose = await import("jose");
				const cryptoKey = await jose.importJWK(privateKey as unknown as JoseJWK, "ES256");
				const jwt = await new jose.SignJWT({
					iss: "https://example.com",
					sub: "https://example.com",
					iat: sv_now,
					exp: sv_now + 3600,
				} as JWTPayload)
					.setProtectedHeader({ alg: "ES256", typ: "entity-statement+jwt" })
					.sign(cryptoKey as Parameters<SignJWT["sign"]>[0]);
				const result = await verifyEntityStatement(
					jwt,
					{ keys: [publicKey] },
					{ engine: testEngine },
				);
				t.true(isErr(result));
				if (isErr(result)) {
					t.true(result.error.description.includes("kid"));
				}
			});
			test("fails verification when kid doesn't match", async (t) => {
				const keys1 = await generateSigningKey("ES256");
				const keys2 = await generateSigningKey("ES256");
				const jwt = await signEntityStatement(
					{
						iss: "https://example.com",
						sub: "https://example.com",
						iat: sv_now,
						exp: sv_now + 3600,
					},
					new SigningEntryFixture(keys1.privateKey),
				);
				t.true(
					isErr(
						await verifyEntityStatement(jwt, { keys: [keys2.publicKey] }, { engine: testEngine }),
					),
				);
			});
		});

		module("core / decodeEntityStatement", () => {
			test("decodes a JWT without verification", async (t) => {
				const { privateKey } = await generateSigningKey("ES256");
				const jwt = await signEntityStatement(
					{
						iss: "https://decode.example.com",
						sub: "https://decode.example.com",
						iat: sv_now,
						exp: sv_now + 3600,
					},
					new SigningEntryFixture(privateKey),
				);
				const result = decodeEntityStatement(jwt);
				t.true(isOk(result));
				if (isOk(result)) {
					t.equal(result.value.payload.iss, "https://decode.example.com");
					t.equal(result.value.header.alg, "ES256");
				}
			});
			test("returns error for invalid JWT", (t) => {
				t.true(isErr(decodeEntityStatement("not-a-jwt")));
			});

			test("decodes and validates Entity Configuration JWTs", async (t) => {
				const { privateKey, publicKey } = await generateSigningKey("ES256");
				const jwt = await signEntityStatement(
					{
						iss: "https://ec-decode.example.com",
						sub: "https://ec-decode.example.com",
						iat: sv_now,
						exp: sv_now + 3600,
						jwks: { keys: [publicKey] },
						metadata: { federation_entity: { organization_name: "Decode EC" } },
					},
					new SigningEntryFixture(privateKey),
				);

				const result = decodeEntityConfiguration(jwt);
				t.true(isOk(result));
				if (!isOk(result)) return;
				t.equal(result.value.header.typ, JwtTyp.EntityStatement);
				t.equal(result.value.payload.iss, "https://ec-decode.example.com");
				t.equal(result.value.payload.sub, "https://ec-decode.example.com");
				t.equal(result.value.payload.jwks.keys[0]?.kid, publicKey.kid);
			});

			test("decodes and validates Subordinate Statement JWTs", async (t) => {
				const { privateKey, publicKey } = await generateSigningKey("ES256");
				const jwt = await signEntityStatement(
					{
						iss: "https://ta-decode.example.com",
						sub: "https://leaf-decode.example.com",
						iat: sv_now,
						exp: sv_now + 3600,
						jwks: { keys: [publicKey] },
						metadata: { federation_entity: { organization_name: "Decode SS" } },
						source_endpoint: "https://ta-decode.example.com/federation_fetch",
					},
					new SigningEntryFixture(privateKey),
				);

				const result = decodeSubordinateStatement(jwt);
				t.true(isOk(result));
				if (!isOk(result)) return;
				t.equal(result.value.header.typ, JwtTyp.EntityStatement);
				t.equal(result.value.payload.iss, "https://ta-decode.example.com");
				t.equal(result.value.payload.sub, "https://leaf-decode.example.com");
				t.equal(
					result.value.payload.source_endpoint,
					"https://ta-decode.example.com/federation_fetch",
				);
			});

			test("schema-backed decode helpers reject malformed JWTs", (t) => {
				t.true(isErr(decodeEntityConfiguration("not-a-jwt")));
				t.true(isErr(decodeSubordinateStatement("not-a-jwt")));
			});

			test("schema-backed decode helpers reject the wrong typ header", async (t) => {
				const { privateKey, publicKey } = await generateSigningKey("ES256");
				const jwt = await signEntityStatement(
					{
						iss: "https://wrong-typ.example.com",
						sub: "https://wrong-typ.example.com",
						iat: sv_now,
						exp: sv_now + 3600,
						jwks: { keys: [publicKey] },
					},
					new SigningEntryFixture(privateKey),
					{ typ: JwtTyp.TrustMark },
				);

				const ecResult = decodeEntityConfiguration(jwt);
				const ssResult = decodeSubordinateStatement(jwt);
				t.true(isErr(ecResult));
				t.true(isErr(ssResult));
				if (isErr(ecResult)) t.true(ecResult.error.description.includes("typ"));
				if (isErr(ssResult)) t.true(ssResult.error.description.includes("typ"));
			});

			test("Entity Configuration decode rejects Subordinate Statement payloads", async (t) => {
				const { privateKey, publicKey } = await generateSigningKey("ES256");
				const jwt = await signEntityStatement(
					{
						iss: "https://ta-kind.example.com",
						sub: "https://leaf-kind.example.com",
						iat: sv_now,
						exp: sv_now + 3600,
						jwks: { keys: [publicKey] },
					},
					new SigningEntryFixture(privateKey),
				);

				t.true(isErr(decodeEntityConfiguration(jwt)));
			});

			test("Subordinate Statement decode rejects Entity Configuration payloads", async (t) => {
				const { privateKey, publicKey } = await generateSigningKey("ES256");
				const jwt = await signEntityStatement(
					{
						iss: "https://ec-kind.example.com",
						sub: "https://ec-kind.example.com",
						iat: sv_now,
						exp: sv_now + 3600,
						jwks: { keys: [publicKey] },
					},
					new SigningEntryFixture(privateKey),
				);

				t.true(isErr(decodeSubordinateStatement(jwt)));
			});
		});

		module("core / assertTypHeader", () => {
			test("does not throw for matching typ", (t) => {
				try {
					assertTypHeader({ typ: "entity-statement+jwt" }, "entity-statement+jwt");
					t.ok(true);
				} catch {
					t.ok(false, "should not throw");
				}
			});
			test("throws for mismatched typ", (t) => {
				try {
					assertTypHeader({ typ: "trust-mark+jwt" }, "entity-statement+jwt");
					t.ok(false, "should have thrown");
				} catch (e: unknown) {
					t.true((e as Error).message.includes("Expected typ 'entity-statement+jwt'"));
				}
			});
			test("throws for missing typ", (t) => {
				try {
					assertTypHeader({}, "entity-statement+jwt");
					t.ok(false, "should have thrown");
				} catch {
					t.ok(true);
				}
			});
		});

		module("core / JWS serialization format", () => {
			test("rejects JWS JSON Serialization input", async (t) => {
				const { publicKey } = await generateSigningKey("ES256");
				const jsonSerialized = JSON.stringify({
					payload: "eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0",
					signatures: [{ protected: "eyJhbGciOiJFUzI1NiJ9", signature: "abc" }],
				});
				t.true(
					isErr(
						await verifyEntityStatement(
							jsonSerialized,
							{ keys: [publicKey] },
							{ engine: testEngine },
						),
					),
				);
			});
		});

		module("core / signEntityStatement algorithm validation", () => {
			test("throws for alg: 'none'", async (t) => {
				const { privateKey } = await generateSigningKey("ES256");
				try {
					await signEntityStatement({}, new SigningEntryFixture(privateKey), {
						alg: "none" as never,
					});
					t.ok(false, "should have thrown");
				} catch (e: unknown) {
					t.true(/Unsupported signing algorithm/.test((e as Error).message));
				}
			});
			test("throws for unsupported alg with descriptive message", async (t) => {
				const { privateKey } = await generateSigningKey("ES256");
				try {
					await signEntityStatement({}, new SigningEntryFixture(privateKey), {
						alg: "HS256" as never,
					});
					t.ok(false, "should have thrown");
				} catch (e: unknown) {
					t.true((e as Error).message.includes("HS256"));
				}
			});
			test("throws when no kid is available", async (t) => {
				const { privateKey } = await generateSigningKey("ES256");
				try {
					new SigningEntryFixture({
						...privateKey,
						kid: undefined,
					} as JWK);
					t.ok(false, "should have thrown");
				} catch (e: unknown) {
					t.true((e as Error).message.toLowerCase().includes("kid"));
				}
			});
			test("throws when constructed with a public JWK", async (t) => {
				const { privateKey } = await generateSigningKey("ES256");
				const publicKey = stripPrivateFields(privateKey);
				try {
					new SigningEntryFixture(publicKey);
					t.ok(false, "should have thrown");
				} catch (e: unknown) {
					t.true((e as Error).message.toLowerCase().includes("private key"));
				}
			});
		});
	}

	// ── jose/client-auth ──────────────────────────────────────────────
	{
		const CA_AUDIENCE = "https://authority.example.com";
		const CA_CLIENT_ID = "https://client.example.com";

		async function createClientAssertion(
			overrides?: {
				iss?: string;
				sub?: string;
				aud?: string | string[];
				exp?: number;
				jti?: string;
				typ?: string;
				alg?: string;
			},
			keyOverride?: Awaited<ReturnType<typeof generateSigningKey>>,
		) {
			const keys = keyOverride ?? (await generateSigningKey("ES256"));
			const n = Math.floor(Date.now() / 1000);
			const payload: Record<string, unknown> = {
				iss: overrides?.iss ?? CA_CLIENT_ID,
				sub: overrides?.sub ?? CA_CLIENT_ID,
				aud: overrides?.aud ?? CA_AUDIENCE,
				iat: n,
				exp: overrides?.exp ?? n + 60,
			};
			payload.jti = overrides?.jti ?? "assertion-id";
			const options: { typ: string; alg?: never } = { typ: overrides?.typ ?? "JWT" };
			if (overrides?.alg) options.alg = overrides.alg as never;
			const jwt = await signEntityStatement(
				payload,
				new SigningEntryFixture(keys.privateKey),
				options,
			);
			return { jwt, keys };
		}

		module("core / verifyClientAssertion", () => {
			test("rechecks expiry after asynchronous replay storage with clock skew", async (t) => {
				const start = Math.floor(Date.now() / 1000);
				const exp = start + 60;
				const { jwt, keys } = await createClientAssertion({ exp });
				for (const offset of [4, 5]) {
					let now = start;
					let calls = 0;
					const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
						engine: testEngine,
						clock: { now: () => now },
						clockSkewSeconds: 5,
						storage: replayStorage({
							async useJti(claim) {
								calls++;
								t.equal(claim.expiresAt, exp + 5);
								now = exp + offset;
								return true;
							},
						}),
					});
					t.equal(calls, 1);
					t.equal(result.ok, offset < 5);
					if (!result.ok) t.equal(result.error.code, "invalid_client");
				}
			});
			test("verifies a valid assertion and returns correct fields", async (t) => {
				const { jwt, keys } = await createClientAssertion();
				const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
					engine: testEngine,
				});
				t.true(isOk(result));
				if (!isOk(result)) return;
				t.equal(result.value.clientId, CA_CLIENT_ID);
				t.true(result.value.expiresAt > 0);
				t.true((result.value.issuedAt ?? 0) > 0);
				t.equal(result.value.jti, "assertion-id");
			});
			test("returns jti when present", async (t) => {
				const { jwt, keys } = await createClientAssertion({ jti: "unique-id-123" });
				const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
					engine: testEngine,
				});
				t.true(isOk(result));
				if (!isOk(result)) return;
				t.equal(result.value.jti, "unique-id-123");
			});
			test("rejects expired assertion", async (t) => {
				const n = Math.floor(Date.now() / 1000);
				const { jwt, keys } = await createClientAssertion({ exp: n - 120 });
				const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
					engine: testEngine,
					clockSkewSeconds: 0,
				});
				t.true(isErr(result));
				if (!isErr(result)) return;
				t.equal(result.error.code, "ERR_SIGNATURE_INVALID");
			});
			test("uses the injected NumericDate clock", async (t) => {
				const keys = await generateSigningKey("ES256");
				const jwt = await signEntityStatement(
					{
						iss: CA_CLIENT_ID,
						sub: CA_CLIENT_ID,
						aud: CA_AUDIENCE,
						iat: 1_000,
						exp: 1_100,
						jti: "clock-assertion",
					},
					new SigningEntryFixture(keys.privateKey),
					{ typ: "JWT" },
				);
				const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
					engine: testEngine,
					clock: { now: () => 1_050 },
					clockSkewSeconds: 0,
				});
				t.true(isOk(result));
			});
			test("rejects when iss !== sub", async (t) => {
				const { jwt, keys } = await createClientAssertion({
					iss: CA_CLIENT_ID,
					sub: "https://other.example.com",
				});
				const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
					engine: testEngine,
				});
				t.true(isErr(result));
				if (!isErr(result)) return;
				t.equal(result.error.code, "invalid_client");
				t.true(result.error.description.includes("iss"));
			});
			test("rejects wrong aud (single string)", async (t) => {
				const { jwt, keys } = await createClientAssertion({ aud: "https://wrong.example.com" });
				const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
					engine: testEngine,
				});
				t.true(isErr(result));
				if (!isErr(result)) return;
				t.equal(result.error.code, "invalid_client");
				t.true(result.error.description.includes("audience"));
			});
			test("rejects aud array with extra values", async (t) => {
				const { jwt, keys } = await createClientAssertion({
					aud: [CA_AUDIENCE, "https://extra.example.com"],
				});
				const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
					engine: testEngine,
				});
				t.true(isErr(result));
				if (!isErr(result)) return;
				t.equal(result.error.code, "invalid_client");
				t.true(result.error.description.includes("audience"));
			});
			test("rejects aud array with wrong single value", async (t) => {
				const { jwt, keys } = await createClientAssertion({ aud: ["https://wrong.example.com"] });
				const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
					engine: testEngine,
				});
				t.true(isErr(result));
				if (!isErr(result)) return;
				t.equal(result.error.code, "invalid_client");
			});
			test("rejects alg: 'none'", async (t) => {
				const keys = await generateSigningKey("ES256");
				const { jwt } = await createClientAssertion({}, keys);
				const parts = jwt.split(".");
				const fakeHeader = btoa(
					JSON.stringify({ alg: "none", typ: "JWT", kid: keys.privateKey.kid }),
				)
					.replace(/\+/g, "-")
					.replace(/\//g, "_")
					.replace(/=+$/, "");
				const tamperedJwt = `${fakeHeader}.${parts[1]}.${parts[2]}`;
				const result = await verifyClientAssertion(
					tamperedJwt,
					{ keys: [keys.publicKey] },
					CA_AUDIENCE,
					{ engine: testEngine },
				);
				t.true(isErr(result));
				if (!isErr(result)) return;
				t.equal(result.error.code, "ERR_UNSUPPORTED_ALG");
			});
			test("rejects unsupported algorithm", async (t) => {
				const keys = await generateSigningKey("ES256");
				const { jwt } = await createClientAssertion({}, keys);
				const parts = jwt.split(".");
				const fakeHeader = btoa(
					JSON.stringify({ alg: "HS256", typ: "JWT", kid: keys.privateKey.kid }),
				)
					.replace(/\+/g, "-")
					.replace(/\//g, "_")
					.replace(/=+$/, "");
				const tamperedJwt = `${fakeHeader}.${parts[1]}.${parts[2]}`;
				const result = await verifyClientAssertion(
					tamperedJwt,
					{ keys: [keys.publicKey] },
					CA_AUDIENCE,
					{ engine: testEngine },
				);
				t.true(isErr(result));
				if (!isErr(result)) return;
				t.equal(result.error.code, "ERR_UNSUPPORTED_ALG");
			});
			test("accepts an assertion signed with an allowed endpoint algorithm", async (t) => {
				const { jwt, keys } = await createClientAssertion();
				const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
					engine: testEngine,
					allowedAlgorithms: ["ES256"],
				});
				t.true(isOk(result));
				if (!isOk(result)) return;
				t.equal(result.value.clientId, CA_CLIENT_ID);
			});
			test("rejects an assertion signed outside the endpoint algorithm list", async (t) => {
				const { jwt, keys } = await createClientAssertion();
				const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
					engine: testEngine,
					allowedAlgorithms: ["RS256"],
				});
				t.true(isErr(result));
				if (!isErr(result)) return;
				t.equal(result.error.code, "ERR_UNSUPPORTED_ALG");
				t.true(result.error.description.includes("not allowed"));
			});
			test("rejects when no matching key in JWKS", async (t) => {
				const { jwt } = await createClientAssertion();
				const otherKeys = await generateSigningKey("ES256");
				const result = await verifyClientAssertion(
					jwt,
					{ keys: [otherKeys.publicKey] },
					CA_AUDIENCE,
					{ engine: testEngine },
				);
				t.true(isErr(result));
				if (!isErr(result)) return;
				t.equal(result.error.code, "ERR_SIGNATURE_INVALID");
			});
			test("rejects malformed JWT", async (t) => {
				const result = await verifyClientAssertion("not.a.valid-jwt", { keys: [] }, CA_AUDIENCE, {
					engine: testEngine,
				});
				t.true(isErr(result));
				if (!isErr(result)) return;
				t.equal(result.error.code, "ERR_SIGNATURE_INVALID");
			});
			test("accepts assertion with absent typ header", async (t) => {
				const keys = await generateSigningKey("ES256");
				const n = Math.floor(Date.now() / 1000);
				const payload: Record<string, unknown> = {
					iss: CA_CLIENT_ID,
					sub: CA_CLIENT_ID,
					aud: CA_AUDIENCE,
					iat: n,
					exp: n + 60,
					jti: "typ-absent",
				};
				const jose = await import("jose");
				const cryptoKey = await jose.importJWK(keys.privateKey as unknown as JoseJWK, "ES256");
				const jwt = await new jose.SignJWT(payload as JWTPayload)
					.setProtectedHeader({ alg: "ES256", kid: keys.privateKey.kid })
					.sign(cryptoKey as Parameters<SignJWT["sign"]>[0]);
				const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
					engine: testEngine,
				});
				t.true(isOk(result));
				if (!isOk(result)) return;
				t.equal(result.value.clientId, CA_CLIENT_ID);
			});
			test("accepts aud as single-element array matching expected audience", async (t) => {
				const { jwt, keys } = await createClientAssertion({ aud: [CA_AUDIENCE] });
				const result = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, CA_AUDIENCE, {
					engine: testEngine,
				});
				t.true(isOk(result));
				if (!isOk(result)) return;
				t.equal(result.value.clientId, CA_CLIENT_ID);
			});
		});
	}
};
