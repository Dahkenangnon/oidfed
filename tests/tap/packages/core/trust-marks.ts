import type { JWK as JoseJWK, JWTHeaderParameters, JWTPayload, SignJWT } from "jose";
import type QUnit from "qunit";
import { JwtTyp } from "../../../../packages/core/src/constants.js";
import { isErr, isOk } from "../../../../packages/core/src/errors.js";
import { signEntityStatement as _signES } from "../../../../packages/core/src/jose/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { decodeEntityStatement } from "../../../../packages/core/src/jose/verify.js";
import type { JWK, JWKSet } from "../../../../packages/core/src/schemas/jwk.js";
import {
	fetchTrustMark,
	fetchTrustMarkStatus,
	signTrustMarkDelegation,
	validateTrustMarkLogo,
} from "../../../../packages/core/src/trust-marks/index.js";
import { validateTrustMark } from "../../../../packages/core/src/trust-marks/validate.js";
import type { EntityId, HttpClient } from "../../../../packages/core/src/types.js";
import {
	generateSigningKey as _genKey,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── trust-marks/index ─────────────────────────────────────────────
	{
		const tm_now = Math.floor(Date.now() / 1000);
		async function tm_createJwt(
			payload: Record<string, unknown>,
			privateKey: JWK,
			typ: string = JwtTyp.TrustMark,
		) {
			return signEntityStatement(payload, new SigningEntryFixture(privateKey), { typ });
		}
		module("core / validateTrustMark", () => {
			test("validates a well-formed trust mark", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/trust-mark/certified",
						iat: tm_now,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/trust-mark/certified": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://subject.example.com" },
				);
				t.true(isOk(result));
				if (isOk(result)) {
					t.equal(result.value.trustMarkType, "https://example.com/trust-mark/certified");
					t.equal(result.value.issuer, "https://issuer.example.com");
					t.equal(result.value.subject, "https://subject.example.com");
					t.equal(result.value.issuedAt, tm_now);
				}
			});
			test("rejects trust mark with wrong typ", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
					},
					issuerKeys.privateKey,
					JwtTyp.EntityStatement,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://subject.example.com" },
				);
				t.true(isErr(result));
				if (isErr(result)) t.equal(result.error.code, "ERR_TRUST_MARK_INVALID");
			});
			test("rejects trust mark from unauthorized issuer", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{
						iss: "https://unauthorized.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://subject.example.com" },
				);
				t.true(isErr(result));
				if (isErr(result)) t.equal(result.error.code, "ERR_TRUST_MARK_INVALID");
			});
			test("rejects expired trust mark", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now - 7200,
						exp: tm_now - 3600,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://subject.example.com" },
				);
				t.true(isErr(result));
				if (isErr(result)) t.equal(result.error.code, "ERR_TRUST_MARK_INVALID");
			});
			test("rejects trust mark with missing required claims", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{ iss: "https://issuer.example.com", sub: "https://subject.example.com", iat: tm_now },
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{},
					{ keys: [issuerKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://subject.example.com" },
				);
				t.true(isErr(result));
				if (isErr(result)) t.equal(result.error.code, "ERR_TRUST_MARK_INVALID");
			});
			test("rejects malformed trust mark payload claims", async (t) => {
				const invalidCases: Array<{ name: string; overrides: Record<string, unknown> }> = [
					{ name: "invalid issuer", overrides: { iss: "http://issuer.example.com" } },
					{ name: "invalid subject", overrides: { sub: "http://subject.example.com" } },
					{ name: "invalid logo URI", overrides: { logo_uri: "not-a-url" } },
					{ name: "invalid reference URI", overrides: { ref: "not-a-url" } },
					{ name: "non-number issued-at", overrides: { iat: "1000" } },
					{ name: "null issued-at", overrides: { iat: null } },
					{ name: "non-number expiration", overrides: { exp: "1000" } },
					{ name: "null expiration", overrides: { exp: null } },
					{ name: "non-string delegation", overrides: { delegation: { jwt: "not-a-jwt" } } },
				];

				for (const invalidCase of invalidCases) {
					const issuerKeys = await generateSigningKey("ES256");
					const payload = {
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						...invalidCase.overrides,
					};
					const jwt = await tm_createJwt(payload, issuerKeys.privateKey);
					const result = await validateTrustMark(
						jwt,
						{ "https://example.com/tm": ["https://issuer.example.com"] },
						{ keys: [issuerKeys.publicKey] },
						{ engine: testEngine, expectedSubject: "https://subject.example.com" },
					);
					t.true(isErr(result), invalidCase.name);
					if (isErr(result)) {
						t.equal(result.error.code, "ERR_TRUST_MARK_INVALID", invalidCase.name);
						t.true(result.error.description.includes("Invalid Trust Mark payload"));
					}
				}
			});
			test("accepts trust mark with exp in the future", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						exp: tm_now + 3600,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://subject.example.com" },
				);
				t.true(isOk(result));
				if (isOk(result)) t.equal(result.value.expiresAt, tm_now + 3600);
			});
			test("rejects trust mark with iat in the future (beyond clock skew)", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now + 3600,
						exp: tm_now + 7200,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://subject.example.com" },
				);
				t.true(isErr(result));
			});
			test("rejects trust mark with signature verified against wrong JWKS", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const otherKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [otherKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://subject.example.com" },
				);
				t.true(isErr(result));
				if (isErr(result))
					t.true(result.error.description.includes("Signature verification failed"));
			});
			test("rejects delegation where iss doesn't match owner sub", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const issuerKeys = await generateSigningKey("ES256");
				const delegationJwt = await signEntityStatement(
					{
						iss: "https://wrong-owner.example.com",
						sub: "https://issuer.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						exp: tm_now + 86400,
					},
					new SigningEntryFixture(ownerKeys.privateKey),
					{ typ: JwtTyp.TrustMarkDelegation },
				);
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						delegation: delegationJwt,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{
						engine: testEngine,
						expectedSubject: "https://subject.example.com",
						trustMarkOwners: {
							"https://example.com/tm": {
								sub: "https://owner.example.com",
								jwks: { keys: [ownerKeys.publicKey] },
							},
						},
					},
				);
				t.true(isErr(result));
				if (isErr(result))
					t.true(result.error.description.includes("does not match trust_mark_owners sub"));
			});
			test("rejects malformed trust mark delegation payload claims", async (t) => {
				const invalidCases: Array<{ name: string; overrides: Record<string, unknown> }> = [
					{ name: "invalid issuer", overrides: { iss: "http://owner.example.com" } },
					{ name: "invalid subject", overrides: { sub: "http://issuer.example.com" } },
					{ name: "invalid reference URI", overrides: { ref: "not-a-url" } },
					{ name: "non-number issued-at", overrides: { iat: "1000" } },
					{ name: "null issued-at", overrides: { iat: null } },
					{ name: "non-number expiration", overrides: { exp: "1000" } },
					{ name: "null expiration", overrides: { exp: null } },
				];

				for (const invalidCase of invalidCases) {
					const ownerKeys = await generateSigningKey("ES256");
					const issuerKeys = await generateSigningKey("ES256");
					const delegationJwt = await signEntityStatement(
						{
							iss: "https://owner.example.com",
							sub: "https://issuer.example.com",
							trust_mark_type: "https://example.com/tm",
							iat: tm_now,
							...invalidCase.overrides,
						},
						new SigningEntryFixture(ownerKeys.privateKey),
						{ typ: JwtTyp.TrustMarkDelegation },
					);
					const jwt = await tm_createJwt(
						{
							iss: "https://issuer.example.com",
							sub: "https://subject.example.com",
							trust_mark_type: "https://example.com/tm",
							iat: tm_now,
							delegation: delegationJwt,
						},
						issuerKeys.privateKey,
					);
					const result = await validateTrustMark(
						jwt,
						{ "https://example.com/tm": ["https://issuer.example.com"] },
						{ keys: [issuerKeys.publicKey] },
						{
							engine: testEngine,
							expectedSubject: "https://subject.example.com",
							trustMarkOwners: {
								"https://example.com/tm": {
									sub: "https://owner.example.com",
									jwks: { keys: [ownerKeys.publicKey] },
								},
							},
						},
					);
					t.true(isErr(result), invalidCase.name);
					if (isErr(result)) {
						t.equal(result.error.code, "ERR_TRUST_MARK_INVALID", invalidCase.name);
						t.true(result.error.description.includes("Invalid Trust Mark delegation payload"));
					}
				}
			});
			test("rejects delegation with iat in the future", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const issuerKeys = await generateSigningKey("ES256");
				const delegationJwt = await signEntityStatement(
					{
						iss: "https://owner.example.com",
						sub: "https://issuer.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now + 7200,
						exp: tm_now + 86400,
					},
					new SigningEntryFixture(ownerKeys.privateKey),
					{ typ: JwtTyp.TrustMarkDelegation },
				);
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						delegation: delegationJwt,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{
						engine: testEngine,
						expectedSubject: "https://subject.example.com",
						trustMarkOwners: {
							"https://example.com/tm": {
								sub: "https://owner.example.com",
								jwks: { keys: [ownerKeys.publicKey] },
							},
						},
					},
				);
				t.true(isErr(result));
				if (isErr(result))
					t.true(result.error.description.includes("Delegation iat is in the future"));
			});
			test("validates trust mark with delegation", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const issuerKeys = await generateSigningKey("ES256");
				const delegationJwt = await signEntityStatement(
					{
						iss: "https://owner.example.com",
						sub: "https://issuer.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						exp: tm_now + 86400,
					},
					new SigningEntryFixture(ownerKeys.privateKey),
					{ typ: JwtTyp.TrustMarkDelegation },
				);
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						delegation: delegationJwt,
					},
					issuerKeys.privateKey,
				);
				const taJwks: JWKSet = { keys: [issuerKeys.publicKey] };
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					taJwks,
					{
						engine: testEngine,
						expectedSubject: "https://subject.example.com",
						trustMarkOwners: {
							"https://example.com/tm": {
								sub: "https://owner.example.com",
								jwks: { keys: [ownerKeys.publicKey] },
							},
						},
					},
				);
				t.true(isOk(result));
				if (isOk(result)) {
					t.notEqual(result.value.delegation, undefined);
					t.equal(result.value.delegation?.issuer, "https://owner.example.com");
					t.equal(result.value.delegation?.subject, "https://issuer.example.com");
				}
			});
			test("rejects trust mark without kid header", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const jose = await import("jose");
				const cryptoKey = await jose.importJWK(
					issuerKeys.privateKey as unknown as JoseJWK,
					"ES256",
				);
				const jwt = await new jose.SignJWT({
					iss: "https://issuer.example.com",
					sub: "https://subject.example.com",
					trust_mark_type: "https://example.com/tm",
					iat: tm_now,
				} as JWTPayload)
					.setProtectedHeader({ alg: "ES256", typ: JwtTyp.TrustMark } as JWTHeaderParameters)
					.sign(cryptoKey as Parameters<SignJWT["sign"]>[0]);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://subject.example.com" },
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.includes("kid"));
			});
			test("rejects trust mark where sub does not match expectedSubject", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://wrong-subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://correct-subject.example.com" },
				);
				t.true(isErr(result));
				if (isErr(result))
					t.true(result.error.description.includes("does not match expected entity"));
			});
			test("accepts trust mark where sub matches expectedSubject", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://subject.example.com" },
				);
				t.true(isOk(result));
			});
			test("rejects trust mark when trust_mark_type in trustMarkOwners but no delegation", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const ownerKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{
						engine: testEngine,
						expectedSubject: "https://subject.example.com",
						trustMarkOwners: {
							"https://example.com/tm": {
								sub: "https://owner.example.com",
								jwks: { keys: [ownerKeys.publicKey] },
							},
						},
					},
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.includes("requires delegation"));
			});
			test("rejects delegation without kid header", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const issuerKeys = await generateSigningKey("ES256");
				const jose = await import("jose");
				const ownerCryptoKey = await jose.importJWK(
					ownerKeys.privateKey as unknown as JoseJWK,
					"ES256",
				);
				const delegationJwt = await new jose.SignJWT({
					iss: "https://owner.example.com",
					sub: "https://issuer.example.com",
					trust_mark_type: "https://example.com/tm",
					iat: tm_now,
					exp: tm_now + 86400,
				} as JWTPayload)
					.setProtectedHeader({
						alg: "ES256",
						typ: JwtTyp.TrustMarkDelegation,
					} as JWTHeaderParameters)
					.sign(ownerCryptoKey as Parameters<SignJWT["sign"]>[0]);
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						delegation: delegationJwt,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{
						engine: testEngine,
						expectedSubject: "https://subject.example.com",
						trustMarkOwners: {
							"https://example.com/tm": {
								sub: "https://owner.example.com",
								jwks: { keys: [ownerKeys.publicKey] },
							},
						},
					},
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.includes("kid"));
			});
			test("allows any issuer when trust_mark_issuers has empty array", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{
						iss: "https://anyone.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": [] },
					{ keys: [issuerKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://subject.example.com" },
				);
				t.true(isOk(result));
			});
			test("rejects trust mark with unrecognized type (not in trust_mark_issuers)", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/unknown-type",
						iat: tm_now,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{ engine: testEngine, expectedSubject: "https://subject.example.com" },
				);
				t.true(isErr(result));
				if (isErr(result)) t.equal(result.error.description, "Trust mark type not recognized");
			});
			test("rejects delegation with alg=none (signEntityStatement blocks it)", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				await t.rejects(
					signEntityStatement(
						{
							iss: "https://owner.example.com",
							sub: "https://issuer.example.com",
							trust_mark_type: "https://example.com/tm",
							iat: tm_now,
							exp: tm_now + 86400,
						},
						new SigningEntryFixture(ownerKeys.privateKey),
						{ typ: JwtTyp.TrustMarkDelegation, alg: "none" as never },
					),
					/Unsupported signing algorithm/,
				);
			});
			test("rejects trust mark with alg=none (signEntityStatement blocks it)", async (t) => {
				const issuerKeys = await generateSigningKey("ES256");
				await t.rejects(
					signEntityStatement(
						{
							iss: "https://issuer.example.com",
							sub: "https://subject.example.com",
							trust_mark_type: "https://example.com/tm",
							iat: tm_now,
						},
						new SigningEntryFixture(issuerKeys.privateKey),
						{ typ: JwtTyp.TrustMark, alg: "none" as never },
					),
					/Unsupported signing algorithm/,
				);
			});
			test("rejects delegation with wrong typ value", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const issuerKeys = await generateSigningKey("ES256");
				const wrongTypDelegation = await signEntityStatement(
					{
						iss: "https://owner.example.com",
						sub: "https://issuer.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
					},
					new SigningEntryFixture(ownerKeys.privateKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						delegation: wrongTypDelegation,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{
						engine: testEngine,
						expectedSubject: "https://subject.example.com",
						trustMarkOwners: {
							"https://example.com/tm": {
								sub: "https://owner.example.com",
								jwks: { keys: [ownerKeys.publicKey] },
							},
						},
					},
				);
				t.true(isErr(result));
				if (isErr(result)) {
					t.true(result.error.description.includes("Invalid delegation typ"));
				}
			});
			test("rejects delegation where sub does not match trust mark issuer", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const issuerKeys = await generateSigningKey("ES256");
				const delegationJwt = await signTrustMarkDelegation({
					issuer: "https://owner.example.com",
					subject: "https://other-issuer.example.com",
					trustMarkType: "https://example.com/tm",
					signer: new SigningEntryFixture(ownerKeys.privateKey),
				});
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						delegation: delegationJwt,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{
						engine: testEngine,
						expectedSubject: "https://subject.example.com",
						trustMarkOwners: {
							"https://example.com/tm": {
								sub: "https://owner.example.com",
								jwks: { keys: [ownerKeys.publicKey] },
							},
						},
					},
				);
				t.true(isErr(result));
				if (isErr(result)) {
					t.true(result.error.description.includes("does not match trust mark issuer"));
				}
			});
			test("rejects expired delegation (exp in past)", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const issuerKeys = await generateSigningKey("ES256");
				const delegationJwt = await signEntityStatement(
					{
						iss: "https://owner.example.com",
						sub: "https://issuer.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now - 7200,
						exp: tm_now - 3600,
					},
					new SigningEntryFixture(ownerKeys.privateKey),
					{ typ: JwtTyp.TrustMarkDelegation },
				);
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						delegation: delegationJwt,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{
						engine: testEngine,
						expectedSubject: "https://subject.example.com",
						trustMarkOwners: {
							"https://example.com/tm": {
								sub: "https://owner.example.com",
								jwks: { keys: [ownerKeys.publicKey] },
							},
						},
					},
				);
				t.true(isErr(result));
				if (isErr(result)) {
					// jwtVerify may reject the expired exp before the explicit guard runs;
					// either error path is acceptable if the delegation is rejected.
					const desc = result.error.description;
					t.true(
						desc.includes("Delegation has expired") ||
							desc.includes("Delegation signature verification failed"),
						`expected expired-delegation rejection, got: ${desc}`,
					);
				}
			});
			test("rejects delegation where trust_mark_type mismatches the trust mark", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const issuerKeys = await generateSigningKey("ES256");
				const delegationJwt = await signTrustMarkDelegation({
					issuer: "https://owner.example.com",
					subject: "https://issuer.example.com",
					trustMarkType: "https://example.com/tm-other",
					signer: new SigningEntryFixture(ownerKeys.privateKey),
				});
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						delegation: delegationJwt,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{
						engine: testEngine,
						expectedSubject: "https://subject.example.com",
						trustMarkOwners: {
							"https://example.com/tm": {
								sub: "https://owner.example.com",
								jwks: { keys: [ownerKeys.publicKey] },
							},
						},
					},
				);
				t.true(isErr(result));
				if (isErr(result)) {
					t.true(result.error.description.includes("does not match"));
				}
			});
		});
		module("core / signTrustMarkDelegation", () => {
			test("creates a valid delegation JWT with correct typ header", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const delegationJwt = await signTrustMarkDelegation({
					issuer: "https://owner.example.com",
					subject: "https://issuer.example.com",
					trustMarkType: "https://example.com/tm",
					signer: new SigningEntryFixture(ownerKeys.privateKey),
				});
				const decoded = decodeEntityStatement(delegationJwt);
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				t.equal(decoded.value.header.typ, JwtTyp.TrustMarkDelegation);
				const payload = decoded.value.payload as Record<string, unknown>;
				t.equal(payload.iss, "https://owner.example.com");
				t.equal(payload.sub, "https://issuer.example.com");
				t.equal(payload.trust_mark_type, "https://example.com/tm");
				t.equal(typeof payload.iat, "number");
				t.equal(typeof payload.exp, "number");
			});
			test("roundtrips through validateTrustMark when embedded in a trust mark", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const issuerKeys = await generateSigningKey("ES256");
				const delegationJwt = await signTrustMarkDelegation({
					issuer: "https://owner.example.com",
					subject: "https://issuer.example.com",
					trustMarkType: "https://example.com/tm",
					signer: new SigningEntryFixture(ownerKeys.privateKey),
				});
				const jwt = await tm_createJwt(
					{
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						trust_mark_type: "https://example.com/tm",
						iat: tm_now,
						delegation: delegationJwt,
					},
					issuerKeys.privateKey,
				);
				const result = await validateTrustMark(
					jwt,
					{ "https://example.com/tm": ["https://issuer.example.com"] },
					{ keys: [issuerKeys.publicKey] },
					{
						engine: testEngine,
						expectedSubject: "https://subject.example.com",
						trustMarkOwners: {
							"https://example.com/tm": {
								sub: "https://owner.example.com",
								jwks: { keys: [ownerKeys.publicKey] },
							},
						},
					},
				);
				t.true(isOk(result));
				if (isOk(result)) {
					t.notEqual(result.value.delegation, undefined);
					t.equal(result.value.delegation?.issuer, "https://owner.example.com");
					t.equal(result.value.delegation?.subject, "https://issuer.example.com");
					t.equal(result.value.delegation?.trustMarkType, "https://example.com/tm");
				}
			});
			test("respects custom ttlSeconds", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const delegationJwt = await signTrustMarkDelegation({
					issuer: "https://owner.example.com",
					subject: "https://issuer.example.com",
					trustMarkType: "https://example.com/tm",
					signer: new SigningEntryFixture(ownerKeys.privateKey),
					ttlSeconds: 3600,
				});
				const decoded = decodeEntityStatement(delegationJwt);
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const payload = decoded.value.payload as Record<string, unknown>;
				t.equal((payload.exp as number) - (payload.iat as number), 3600);
			});
			test("uses the injected NumericDate clock", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const delegationJwt = await signTrustMarkDelegation({
					issuer: "https://owner.example.com",
					subject: "https://issuer.example.com",
					trustMarkType: "https://example.com/tm",
					signer: new SigningEntryFixture(ownerKeys.privateKey),
					clock: { now: () => 123_456 },
				});
				const decoded = decodeEntityStatement(delegationJwt);
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const payload = decoded.value.payload as Record<string, unknown>;
				t.equal(payload.iat, 123_456);
				t.equal(payload.exp, 123_456 + 86400);
			});
		});

		module("core / validateTrustMarkLogo", () => {
			test("happy path: 200 + image/png Content-Type", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response("\x89PNG\r\n", {
						status: 200,
						headers: { "Content-Type": "image/png" },
					});
				const result = await validateTrustMarkLogo("https://example.com/logo.png", {
					engine: testEngine,
					httpClient,
				});
				t.true(isOk(result));
				if (isOk(result)) t.equal(result.value.contentType, "image/png");
			});

			test("rejects http URL (helper https-only)", async (t) => {
				const result = await validateTrustMarkLogo("http://example.com/logo.png", {
					engine: testEngine,
				});
				t.true(isErr(result));
				if (isErr(result)) {
					t.true(result.error.description.toLowerCase().includes("https"));
				}
			});

			test("rejects URL with fragment", async (t) => {
				const result = await validateTrustMarkLogo("https://example.com/logo.png#layer-1", {
					engine: testEngine,
				});
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.includes("fragment"));
			});

			test("rejects non-image Content-Type", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response("<html>not an image</html>", {
						status: 200,
						headers: { "Content-Type": "text/html" },
					});
				const result = await validateTrustMarkLogo("https://example.com/page", {
					engine: testEngine,
					httpClient,
				});
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.includes("not an image"));
			});

			test("rejects HTTP 404", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response("not found", {
						status: 404,
						headers: { "Content-Type": "text/plain" },
					});
				const result = await validateTrustMarkLogo("https://example.com/missing.png", {
					engine: testEngine,
					httpClient,
				});
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.includes("404"));
			});
		});

		module("core / fetchTrustMark", () => {
			test("happy path: GET returns trust mark JWT", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response("eyJ.fake.jwt", {
						status: 200,
						headers: { "Content-Type": "application/trust-mark+jwt;charset=UTF-8" },
					});
				const result = await fetchTrustMark(
					"https://ta.example.com/federation_trust_mark",
					{
						trustMarkType: "https://example.com/tm",
						sub: "https://leaf.example.com" as EntityId,
					},
					{ engine: testEngine, httpClient },
				);
				t.true(isOk(result));
				if (isOk(result)) t.equal(result.value, "eyJ.fake.jwt");
			});

			test("rejects http endpoint URL", async (t) => {
				const result = await fetchTrustMark(
					"http://ta.example.com/federation_trust_mark",
					{
						trustMarkType: "https://example.com/tm",
						sub: "https://leaf.example.com" as EntityId,
					},
					{ engine: testEngine },
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.toLowerCase().includes("https"));
			});

			test("rejects 404", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response("not found", {
						status: 404,
						headers: { "Content-Type": "application/trust-mark+jwt" },
					});
				const result = await fetchTrustMark(
					"https://ta.example.com/federation_trust_mark",
					{
						trustMarkType: "https://example.com/tm",
						sub: "https://leaf.example.com" as EntityId,
					},
					{ engine: testEngine, httpClient },
				);
				t.true(isErr(result));
			});

			test("rejects wrong Content-Type", async (t) => {
				const httpClient: HttpClient = async () =>
					new Response("eyJ.fake.jwt", {
						status: 200,
						headers: { "Content-Type": "application/jwt" },
					});
				const result = await fetchTrustMark(
					"https://ta.example.com/federation_trust_mark",
					{
						trustMarkType: "https://example.com/tm",
						sub: "https://leaf.example.com" as EntityId,
					},
					{ engine: testEngine, httpClient },
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.includes("Content-Type"));
			});

			test("rejects missing trust_mark_type", async (t) => {
				const result = await fetchTrustMark(
					"https://ta.example.com/federation_trust_mark",
					{
						trustMarkType: "",
						sub: "https://leaf.example.com" as EntityId,
					},
					{ engine: testEngine },
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.includes("trust_mark_type"));
			});

			test("rejects missing or unsupported Content-Type", async (t) => {
				const cases: Array<[string, Record<string, string> | undefined]> = [
					["missing", undefined],
					["unsupported charset", { "Content-Type": "application/trust-mark+jwt; charset=utf-16" }],
				];

				for (const [name, headers] of cases) {
					const httpClient: HttpClient = async () =>
						new Response("eyJ.fake.jwt", { status: 200, ...(headers ? { headers } : {}) });
					const result = await fetchTrustMark(
						"https://ta.example.com/federation_trust_mark",
						{
							trustMarkType: "https://example.com/tm",
							sub: "https://leaf.example.com" as EntityId,
						},
						{ engine: testEngine, httpClient },
					);
					t.true(isErr(result), name);
					if (isErr(result)) t.true(result.error.description.includes("Content-Type"), name);
				}
			});
		});

		module("core / fetchTrustMarkStatus", () => {
			async function buildStatusResponseJwt(
				status: string,
				signerKeys: { privateKey: JWK; publicKey: JWK },
			): Promise<string> {
				const now = Math.floor(Date.now() / 1000);
				return _signES(
					{
						iss: "https://ta.example.com",
						iat: now,
						trust_mark: "eyJ.original.jwt",
						status,
					} as Parameters<typeof _signES>[0],
					new SigningEntryFixture(signerKeys.privateKey),
					{ typ: JwtTyp.TrustMarkStatusResponse },
				);
			}

			test("happy path: POST returns status JWT (active)", async (t) => {
				const signerKeys = await _genKey("ES256");
				const responseJwt = await buildStatusResponseJwt("active", signerKeys);
				const httpClient: HttpClient = async () =>
					new Response(responseJwt, {
						status: 200,
						headers: { "Content-Type": "application/trust-mark-status-response+jwt;charset=UTF-8" },
					});
				const result = await fetchTrustMarkStatus(
					"https://ta.example.com/federation_trust_mark_status",
					"eyJ.original.jwt",
					{ keys: [signerKeys.publicKey] },
					{ engine: testEngine, expectedIssuer: "https://ta.example.com", httpClient },
				);
				t.true(isOk(result));
				if (isOk(result)) {
					t.equal(result.value.status, "active");
					t.equal(result.value.issuer, "https://ta.example.com");
				}
			});

			test("returns expired status pass-through", async (t) => {
				const signerKeys = await _genKey("ES256");
				const responseJwt = await buildStatusResponseJwt("expired", signerKeys);
				const httpClient: HttpClient = async () =>
					new Response(responseJwt, {
						status: 200,
						headers: { "Content-Type": "application/trust-mark-status-response+jwt" },
					});
				const result = await fetchTrustMarkStatus(
					"https://ta.example.com/federation_trust_mark_status",
					"eyJ.original.jwt",
					{ keys: [signerKeys.publicKey] },
					{ engine: testEngine, expectedIssuer: "https://ta.example.com", httpClient },
				);
				t.true(isOk(result));
				if (isOk(result)) t.equal(result.value.status, "expired");
			});

			test("rejects wrong Content-Type", async (t) => {
				const signerKeys = await _genKey("ES256");
				const responseJwt = await buildStatusResponseJwt("active", signerKeys);
				const httpClient: HttpClient = async () =>
					new Response(responseJwt, {
						status: 200,
						headers: { "Content-Type": "application/jwt" },
					});
				const result = await fetchTrustMarkStatus(
					"https://ta.example.com/federation_trust_mark_status",
					"eyJ.original.jwt",
					{ keys: [signerKeys.publicKey] },
					{ engine: testEngine, expectedIssuer: "https://ta.example.com", httpClient },
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.includes("Content-Type"));
			});

			test("rejects missing or unsupported Content-Type", async (t) => {
				const signerKeys = await _genKey("ES256");
				const responseJwt = await buildStatusResponseJwt("active", signerKeys);
				const cases: Array<[string, Record<string, string> | undefined]> = [
					["missing", undefined],
					[
						"unsupported charset",
						{ "Content-Type": "application/trust-mark-status-response+jwt; charset=utf-16" },
					],
				];

				for (const [name, headers] of cases) {
					const httpClient: HttpClient = async () =>
						new Response(responseJwt, { status: 200, ...(headers ? { headers } : {}) });
					const result = await fetchTrustMarkStatus(
						"https://ta.example.com/federation_trust_mark_status",
						"eyJ.original.jwt",
						{ keys: [signerKeys.publicKey] },
						{ engine: testEngine, expectedIssuer: "https://ta.example.com", httpClient },
					);
					t.true(isErr(result), name);
					if (isErr(result)) t.true(result.error.description.includes("Content-Type"), name);
				}
			});

			test("rejects signature failure (wrong signer key)", async (t) => {
				const signerKeys = await _genKey("ES256");
				const wrongKeys = await _genKey("ES256");
				const responseJwt = await buildStatusResponseJwt("active", signerKeys);
				const httpClient: HttpClient = async () =>
					new Response(responseJwt, {
						status: 200,
						headers: { "Content-Type": "application/trust-mark-status-response+jwt;charset=UTF-8" },
					});
				const result = await fetchTrustMarkStatus(
					"https://ta.example.com/federation_trust_mark_status",
					"eyJ.original.jwt",
					{ keys: [wrongKeys.publicKey] },
					{ engine: testEngine, expectedIssuer: "https://ta.example.com", httpClient },
				);
				t.true(isErr(result));
			});

			test("rejects http endpoint URL", async (t) => {
				const signerKeys = await _genKey("ES256");
				const result = await fetchTrustMarkStatus(
					"http://ta.example.com/federation_trust_mark_status",
					"eyJ.original.jwt",
					{ keys: [signerKeys.publicKey] },
					{ engine: testEngine, expectedIssuer: "https://ta.example.com" },
				);
				t.true(isErr(result));
				if (isErr(result)) t.true(result.error.description.toLowerCase().includes("https"));
			});
		});
	}
};
