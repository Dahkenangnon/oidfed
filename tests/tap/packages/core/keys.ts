import type QUnit from "qunit";
import {
	isValidAlgorithm,
	JWK_PUBLIC_FIELDS,
	selectVerificationKey,
	stripPrivateFields,
	timingSafeEqual,
} from "../../../../packages/core/src/jose/keys.js";
import type { JWK, JWKSet } from "../../../../packages/core/src/schemas/jwk.js";
import { generateSigningKey } from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── jose/keys ─────────────────────────────────────────────────────
	module("core / keys / generateSigningKey", () => {
		const privateFields = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] as const;

		test("generates an ES256 key pair by default", async (t) => {
			const { publicKey, privateKey } = await generateSigningKey();
			t.equal(publicKey.kty, "EC");
			t.notEqual(publicKey.kid, undefined);
			t.equal(publicKey.alg, "ES256");
			t.equal(publicKey.use, "sig");
			t.equal(privateKey.kid, publicKey.kid);
			t.equal(privateKey.alg, "ES256");
			t.notEqual((privateKey as Record<string, unknown>).d, undefined);
			for (const field of privateFields) {
				t.equal((publicKey as Record<string, unknown>)[field], undefined);
			}
		});
		test("generates a PS256 key pair", async (t) => {
			const { publicKey, privateKey } = await generateSigningKey("PS256");
			t.equal(publicKey.kty, "RSA");
			t.equal(publicKey.alg, "PS256");
			t.equal(privateKey.kty, "RSA");
			for (const field of privateFields) {
				t.equal((publicKey as Record<string, unknown>)[field], undefined);
			}
		});
		test("generates unique kids for different keys", async (t) => {
			const key1 = await generateSigningKey();
			const key2 = await generateSigningKey();
			t.notEqual(key1.publicKey.kid, key2.publicKey.kid);
		});
	});

	module("core / keys / selectVerificationKey", () => {
		const ecKey: JWK = {
			kty: "EC",
			kid: "ec-key-1",
			alg: "ES256",
			use: "sig",
			crv: "P-256",
			x: "abc",
			y: "def",
		} as JWK;
		const rsaKey: JWK = {
			kty: "RSA",
			kid: "rsa-key-1",
			alg: "PS256",
			use: "sig",
			n: "modulus",
			e: "AQAB",
		} as JWK;
		const jwks: JWKSet = { keys: [ecKey, rsaKey] };

		test("selects key by kid", (t) => {
			t.deepEqual(selectVerificationKey({ kid: "ec-key-1" }, jwks), ecKey);
		});
		test("selects RSA key by kid", (t) => {
			t.deepEqual(selectVerificationKey({ kid: "rsa-key-1" }, jwks), rsaKey);
		});
		test("falls back to algorithm-based selection", (t) => {
			t.deepEqual(selectVerificationKey({ alg: "ES256" }, { keys: [ecKey] }), ecKey);
		});
		test("returns undefined when no key matches", (t) => {
			t.equal(selectVerificationKey({ kid: "nonexistent" }, jwks), undefined);
		});
		test("returns key when kid matches and alg matches", (t) => {
			t.deepEqual(selectVerificationKey({ kid: "ec-key-1", alg: "ES256" }, jwks), ecKey);
		});
		test("returns undefined when kid matches but alg differs", (t) => {
			t.equal(selectVerificationKey({ kid: "ec-key-1", alg: "RS256" }, jwks), undefined);
		});
		test("returns key when kid matches and key has no alg restriction", (t) => {
			const keyNoAlg = {
				kty: "EC",
				kid: "no-alg-key",
				use: "sig",
				crv: "P-256",
				x: "abc",
				y: "def",
			} as JWK;
			t.deepEqual(
				selectVerificationKey({ kid: "no-alg-key", alg: "ES256" }, { keys: [keyNoAlg] }),
				keyNoAlg,
			);
		});
		test("rejects key with use: 'enc' even when kid matches", (t) => {
			const encKey = {
				kty: "EC",
				kid: "enc-key",
				use: "enc",
				crv: "P-256",
				x: "abc",
				y: "def",
			} as unknown as JWK;
			t.equal(selectVerificationKey({ kid: "enc-key" }, { keys: [encKey] }), undefined);
		});
	});

	module("core / keys / isValidAlgorithm", () => {
		test("returns true for supported algorithms", (t) => {
			t.true(isValidAlgorithm("ES256"));
			t.true(isValidAlgorithm("PS256"));
			t.true(isValidAlgorithm("RS256"));
		});
		test('rejects "none"', (t) => {
			t.false(isValidAlgorithm("none"));
		});
		test("rejects empty/undefined/null", (t) => {
			t.false(isValidAlgorithm(""));
			t.false(isValidAlgorithm(undefined));
			t.false(isValidAlgorithm(null));
		});
		test("rejects unsupported algorithms", (t) => {
			t.false(isValidAlgorithm("HS256"));
			t.true(isValidAlgorithm("EdDSA"));
			t.true(isValidAlgorithm("Ed25519"));
		});
	});

	module("core / keys / timingSafeEqual", () => {
		test("returns true for equal strings", (t) => {
			t.true(timingSafeEqual("hello", "hello"));
		});
		test("returns false for different strings same length", (t) => {
			t.false(timingSafeEqual("hello", "world"));
		});
		test("returns false for different length strings", (t) => {
			t.false(timingSafeEqual("short", "longer"));
		});
		test("returns true for empty strings", (t) => {
			t.true(timingSafeEqual("", ""));
		});
		test("returns true for equal HTTPS URLs", (t) => {
			t.true(timingSafeEqual("https://example.com", "https://example.com"));
		});
		test("returns false for different HTTPS URLs", (t) => {
			t.false(timingSafeEqual("https://example.com", "https://other.com"));
		});
	});

	module("core / keys / stripPrivateFields", () => {
		test("strips EC private key field (d) and preserves public fields", (t) => {
			const ecPrivate = {
				kty: "EC",
				crv: "P-256",
				x: "x-coord",
				y: "y-coord",
				d: "secret-d",
				kid: "ec-1",
				alg: "ES256",
				use: "sig",
			} as unknown as JWK;
			const pub = stripPrivateFields(ecPrivate);
			t.deepEqual(pub, {
				kty: "EC",
				crv: "P-256",
				x: "x-coord",
				y: "y-coord",
				kid: "ec-1",
				alg: "ES256",
				use: "sig",
			});
			t.equal((pub as Record<string, unknown>).d, undefined);
		});
		test("strips all RSA private key fields", (t) => {
			const rsaPrivate = {
				kty: "RSA",
				n: "modulus",
				e: "AQAB",
				d: "pd",
				p: "pp",
				q: "pq",
				dp: "pdp",
				dq: "pdq",
				qi: "pqi",
				kid: "rsa-1",
				alg: "PS256",
				use: "sig",
			} as unknown as JWK;
			const pub = stripPrivateFields(rsaPrivate);
			t.deepEqual(pub, {
				kty: "RSA",
				n: "modulus",
				e: "AQAB",
				kid: "rsa-1",
				alg: "PS256",
				use: "sig",
			});
			const raw = pub as Record<string, unknown>;
			for (const f of ["d", "p", "q", "dp", "dq", "qi"]) {
				t.equal(raw[f], undefined);
			}
		});
		test("strips RSA multi-prime 'oth' field", (t) => {
			const key = {
				kty: "RSA",
				n: "modulus",
				e: "AQAB",
				d: "pd",
				p: "pp",
				q: "pq",
				dp: "pdp",
				dq: "pdq",
				qi: "pqi",
				oth: [{ r: "r", d: "d", t: "t" }],
				kid: "rsa-multi",
			} as unknown as JWK;
			const pub = stripPrivateFields(key);
			t.equal((pub as Record<string, unknown>).oth, undefined);
			t.equal((pub as Record<string, unknown>).d, undefined);
			t.equal(pub.n, "modulus");
			t.equal(pub.e, "AQAB");
		});
		test("strips OKP private key field (d) and preserves crv, x", (t) => {
			const okpPrivate = {
				kty: "OKP",
				crv: "Ed25519",
				x: "x-value",
				d: "secret-d",
				kid: "okp-1",
			} as unknown as JWK;
			const pub = stripPrivateFields(okpPrivate);
			t.deepEqual(pub, { kty: "OKP", crv: "Ed25519", x: "x-value", kid: "okp-1" });
		});
		test("throws TypeError for symmetric keys (kty 'oct')", (t) => {
			const sym = { kty: "oct", k: "secret", kid: "sym-1" } as unknown as JWK;
			try {
				stripPrivateFields(sym);
				t.ok(false, "should have thrown");
			} catch (e: unknown) {
				t.true(e instanceof TypeError);
				t.true(/symmetric key/i.test((e as Error).message));
			}
		});
		test("excludes unknown/arbitrary fields not in the public allowlist", (t) => {
			const key = {
				kty: "EC",
				crv: "P-256",
				x: "x-coord",
				y: "y-coord",
				kid: "ec-extra",
				custom_field: "drop",
				internal_secret: "drop",
			} as unknown as JWK;
			const pub = stripPrivateFields(key) as Record<string, unknown>;
			t.equal(pub.custom_field, undefined);
			t.equal(pub.internal_secret, undefined);
			t.equal(pub.kty, "EC");
		});
		test("preserves all common JWK fields", (t) => {
			const fullKey = {
				kty: "EC",
				use: "sig",
				key_ops: ["verify"],
				alg: "ES256",
				kid: "full-key",
				x5u: "https://example.com/cert",
				x5c: ["base64cert"],
				x5t: "thumbprint",
				"x5t#S256": "thumbprint256",
				crv: "P-256",
				x: "x-coord",
				y: "y-coord",
				d: "secret",
			} as unknown as JWK;
			const pub = stripPrivateFields(fullKey) as Record<string, unknown>;
			t.equal(pub.kty, "EC");
			t.equal(pub.use, "sig");
			t.deepEqual(pub.key_ops, ["verify"]);
			t.equal(pub.alg, "ES256");
			t.equal(pub.kid, "full-key");
			t.equal(pub.x5u, "https://example.com/cert");
			t.deepEqual(pub.x5c, ["base64cert"]);
			t.equal(pub.x5t, "thumbprint");
			t.equal(pub["x5t#S256"], "thumbprint256");
			t.equal(pub.crv, "P-256");
			t.equal(pub.x, "x-coord");
			t.equal(pub.y, "y-coord");
			t.equal(pub.d, undefined);
		});
		test("handles minimal key with only kty", (t) => {
			t.deepEqual(stripPrivateFields({ kty: "EC" } as unknown as JWK), { kty: "EC" });
		});
		test("works with a real generated key pair", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			t.notEqual((privateKey as Record<string, unknown>).d, undefined);
			const pub = stripPrivateFields(privateKey);
			t.equal((pub as Record<string, unknown>).d, undefined);
			t.equal(pub.kty, "EC");
			t.equal(pub.kid, privateKey.kid);
			t.equal(pub.alg, "ES256");
		});
		test("JWK_PUBLIC_FIELDS contains only recognized public JWK fields", (t) => {
			t.equal(JWK_PUBLIC_FIELDS.size, 15);
			for (const f of [
				"pub",
				"kty",
				"use",
				"key_ops",
				"alg",
				"kid",
				"x5u",
				"x5c",
				"x5t",
				"x5t#S256",
				"crv",
				"x",
				"y",
				"n",
				"e",
			]) {
				t.true(JWK_PUBLIC_FIELDS.has(f));
			}
		});
	});
};
