import {
	assertPublicJwk,
	assertSigningPublicJwk,
	assertSupportedHeader,
	assertVerificationKey,
	type BuiltinJwsAlgorithm,
	CryptoError,
	createJwsAlgorithmRegistry,
	decodeBase64url,
	decodeCompactJws,
	derToJws,
	encodeBase64url,
	isJwsAlgorithm,
	type Jwk,
	jwkThumbprint,
	jwsToDer,
	parseCompactJws,
	toPublicJwk,
	utf8Decode,
	utf8Encode,
} from "@oidfed/crypto";
import * as fc from "fast-check";
import type QUnit from "qunit";
import { cryptoFixture } from "../../fixtures/crypto.js";
import { engine, errorCode } from "./fixtures.js";

export default (qunit: QUnit) => {
	const { module, test } = qunit;

	module("crypto / codecs and public keys", () => {
		test("AKP keys use the validator registered for their bound algorithm", async (t) => {
			const alg = "https://example.test/signatures/custom";
			const key = { kty: "AKP", alg, pub: "AQ" };
			const registry = createJwsAlgorithmRegistry({
				algorithms: [
					{
						id: alg,
						keyType: "AKP",
						signature: { byteLength: 64 },
						validatePublicKey(input) {
							if (input.pub !== "AQ") throw new TypeError("Unexpected key material");
						},
					},
				],
			});
			t.deepEqual(assertPublicJwk(key, registry), key);
			t.deepEqual(assertVerificationKey(key, alg, registry), key);
			t.equal((await jwkThumbprint(engine, key, registry)).length, 32);
			t.throws(() => assertPublicJwk(key));
			for (const pub of ["Ag", "AQ==", ""]) {
				t.throws(() => assertPublicJwk({ ...key, pub }, registry));
			}
			t.throws(() => assertVerificationKey(key, "ML-DSA-65", registry));
		});

		test("matches native UTF-8 encoding and fatal decoding across Unicode and malformed bytes", (a) => {
			const encoder = new TextEncoder();
			const decoder = new TextDecoder("utf-8", { fatal: true });
			for (const value of [
				"",
				"ASCII\u0000",
				"é中😀",
				"\ufeffstart",
				"\ufeff\ufeff",
				"\ud800",
				"\udfff",
				"\ud800a",
				"\ud800\ud800",
				"\u007f\u0080\u07ff\u0800\ud7ff\ue000\uffff",
				"\ud800\udc00\udbff\udfff",
			]) {
				const expected = encoder.encode(value);
				a.deepEqual(utf8Encode(value), expected);
				a.equal(utf8Decode(expected), decoder.decode(expected));
			}
			fc.assert(
				fc.property(fc.array(fc.integer({ min: 0, max: 0xffff }), { maxLength: 256 }), (units) => {
					const value = String.fromCharCode(...units);
					const expected = encoder.encode(value);
					const actual = utf8Encode(value);
					return (
						actual.length === expected.length &&
						actual.every((byte, index) => byte === expected[index]) &&
						utf8Decode(actual) === decoder.decode(expected)
					);
				}),
				{ numRuns: 500 },
			);
			fc.assert(
				fc.property(fc.uint8Array({ maxLength: 128 }), (bytes) => {
					let expected: string;
					try {
						expected = decoder.decode(bytes);
					} catch {
						try {
							utf8Decode(bytes);
							return false;
						} catch (error) {
							return errorCode("MALFORMED_JWS")(error);
						}
					}
					return utf8Decode(bytes) === expected;
				}),
				{ numRuns: 1000 },
			);
			for (const bytes of [
				[0x80],
				[0xc0, 0x80],
				[0xc1, 0xbf],
				[0xe0, 0x9f, 0xbf],
				[0xed, 0xa0, 0x80],
				[0xf0, 0x8f, 0xbf, 0xbf],
				[0xf4, 0x90, 0x80, 0x80],
				[0xf5, 0x80, 0x80, 0x80],
				[0xff],
				[0xc2],
				[0xe2, 0x28, 0xa1],
				[0xf0, 0x90, 0x80],
			])
				a.throws(() => utf8Decode(new Uint8Array(bytes)), errorCode("MALFORMED_JWS"));
			a.throws(() => utf8Encode(undefined as unknown as string), errorCode("MALFORMED_JWS"));
			a.throws(() => utf8Decode("a" as unknown as Uint8Array), errorCode("MALFORMED_JWS"));
		});
		test("decodes JSON for inspection without applying signing policy or interpreting signatures", (a) => {
			const encode = (value: unknown) => encodeBase64url(utf8Encode(JSON.stringify(value)));
			for (const h of [
				{ alg: "future-alg", typ: "entity-statement+jwt" },
				{ alg: "none" },
				{ alg: 42 },
				{},
				{ alg: "ES256", crit: ["future"], future: true },
				{ alg: "ES256", b64: false },
			]) {
				for (const signature of ["", "not a signature!", "💡", "AQ="]) {
					const compact = `${encode(h)}.${encode({ message: "inspection" })}.${signature}`;
					const decoded = decodeCompactJws(compact);
					a.deepEqual(decoded.header, h);
					a.deepEqual(decoded.payload, { message: "inspection" });
					a.equal(decoded.compact, compact);
					a.throws(() => parseCompactJws(compact), CryptoError);
				}
			}
			for (const compact of [
				"a.b",
				"a.b.c.d",
				`${encode([])}.e30.`,
				`${encode({})}.${encode(null)}.`,
				"_w.e30.",
				"e30._w.",
				"a.e30.",
			])
				a.throws(() => decodeCompactJws(compact), errorCode("MALFORMED_JWS"));
			const unicodeSignature = `${encode({})}.e30.💡`;
			a.throws(
				() => decodeCompactJws(unicodeSignature, { maxBytes: unicodeSignature.length }),
				errorCode("MALFORMED_JWS"),
			);
			a.equal(
				decodeCompactJws(unicodeSignature, { maxBytes: utf8Encode(unicodeSignature).length })
					.compact,
				unicodeSignature,
			);
			a.throws(() => decodeCompactJws(1 as unknown as string), errorCode("MALFORMED_JWS"));
			a.throws(() => decodeCompactJws("e30.e30.", { maxBytes: 0 }), errorCode("MALFORMED_JWS"));
		});
		test("matches unpadded RFC 4648 vectors and generated byte round trips", (a) => {
			for (const [plain, encoded] of [
				["", ""],
				["f", "Zg"],
				["fo", "Zm8"],
				["foo", "Zm9v"],
				["foobar", "Zm9vYmFy"],
			]) {
				a.equal(encodeBase64url(utf8Encode(plain!)), encoded);
				a.equal(utf8Decode(decodeBase64url(encoded!)), plain);
			}
			fc.assert(
				fc.property(fc.uint8Array({ maxLength: 512 }), (bytes) => {
					const decoded = decodeBase64url(encodeBase64url(bytes));
					return decoded.length === bytes.length && decoded.every((value, i) => value === bytes[i]);
				}),
				{ numRuns: 100 },
			);
			a.true(true);
			for (const invalid of ["a", "AB", "AAB", "AA=", "AA ", "+A", "/A", "é"])
				a.throws(() => decodeBase64url(invalid), CryptoError);
			a.throws(() => decodeBase64url(1 as unknown as string), CryptoError);
			a.throws(() => encodeBase64url("x" as unknown as Uint8Array), CryptoError);
			a.throws(() => utf8Decode(new Uint8Array([255])), Error);
		});
		test("rejects malformed JWT structure, JSON, critical headers and unencoded payloads", (a) => {
			const encode = (value: unknown) => encodeBase64url(utf8Encode(JSON.stringify(value)));
			for (const h of [
				{ alg: "none" },
				{ alg: "HS256" },
				{ alg: "ES256", kid: "" },
				{ alg: "ES256", typ: 1 },
				{ alg: "ES256", crit: [] },
				{ alg: "ES256", crit: ["x"], x: true },
				{ alg: "ES256", crit: ["b64", "b64"], b64: true },
				{ alg: "ES256", b64: false },
				{ alg: "ES256", b64: true },
				{ alg: "ES256", crit: ["b64"] },
				{ alg: "ES256", b64: false, crit: ["b64"] },
			])
				a.throws(() => assertSupportedHeader(h), CryptoError);
			assertSupportedHeader({ alg: "ES256", b64: true, crit: ["b64"] });
			a.true(true);
			for (const token of [
				"",
				"a.b",
				"a.b.c.d",
				`${encode([])}.${encode({})}.AA`,
				`${encode({ alg: "ES256" })}.${encode([])}.AA`,
				`${encode({ alg: "ES256" })}..AA`,
				`${encode({ alg: "ES256" })}.${encode({})}.`,
				`__.${encode({})}.AA`,
			])
				a.throws(() => parseCompactJws(token), CryptoError);
			a.throws(() => parseCompactJws(null as unknown as string), CryptoError);
		});
		test("rejects mismatched key material, usage and private parameters", async (a) => {
			const f = await cryptoFixture();
			for (const changes of [
				{ d: undefined },
				{ d: "private" },
				{ kid: "" },
				{ use: "enc" },
				{ alg: "ES384" },
				{ key_ops: ["sign"] },
				{ key_ops: [1] },
				{ crv: "P-384" },
				{ x: "AA" },
				{ x: "!" },
				{ y: "" },
				{ x5c: [1] },
			])
				a.throws(
					() => assertVerificationKey({ ...f.publicJwk, ...changes } as Jwk, "ES256"),
					CryptoError,
				);
			a.throws(
				() => assertVerificationKey(f.publicJwk, "none" as BuiltinJwsAlgorithm),
				CryptoError,
			);
			a.throws(() => assertVerificationKey(null as unknown as Jwk, "ES256"), CryptoError);
			a.throws(() => assertSigningPublicJwk({ kty: "EC" }), CryptoError);
			a.throws(() => toPublicJwk({ kty: "oct", k: "secret" }), CryptoError);
			const extracted = toPublicJwk({
				...f.privateJwk,
				unknownSecret: "never publish",
				x5c: ["certificate"],
			});
			a.equal(extracted.d, undefined);
			a.equal(extracted.unknownSecret, undefined);
			a.deepEqual(extracted.x5c, ["certificate"]);
			const rsa = (await cryptoFixture("RS256")).publicJwk;
			for (const changes of [
				{ n: "AQ" },
				{ n: "AAE" },
				{ e: "Ag" },
				{ e: "AQ" },
				{ e: "AAE" },
				{ kty: "EC" },
			])
				a.throws(() => assertVerificationKey({ ...rsa, ...changes }, "RS256"), CryptoError);
			a.throws(() => assertVerificationKey(f.publicJwk, "RS256"), CryptoError);
		});
		test("requires valid thumbprint members and the engine's exact digest size", async (a) => {
			const f = await cryptoFixture();
			for (const key of [
				{ kty: "oct" },
				{ kty: "EC" },
				{ ...f.publicJwk, crv: "unknown" },
				{ kty: "OKP", crv: "Ed448", x: "AA" },
			])
				await a.rejects(jwkThumbprint(engine, key), CryptoError);
			await a.rejects(
				jwkThumbprint(
					{
						...engine,
						digest: async () => new Uint8Array(1),
					},
					f.publicJwk,
				),
				errorCode("ENGINE_CONTRACT_VIOLATION"),
			);
			a.true(isJwsAlgorithm("Ed25519"));
			a.false(isJwsAlgorithm("__proto__"));
			a.false(isJwsAlgorithm(undefined));
		});
		test("rejects malformed DER instead of truncating or normalizing it", (a) => {
			for (const der of [
				[],
				[0x31, 0],
				[0x30, 0x80],
				[0x30, 0x83],
				[0x30, 0x81, 1, 0],
				[0x30, 0x82, 0, 0x80],
				[0x30, 6, 2, 1, 1, 2, 1],
				[0x30, 0, 2, 1, 1, 2, 1, 1, 255],
				[0x30, 6, 2, 1, 128, 2, 1, 1],
				[0x30, 6, 2, 1, 0, 2, 1, 1],
				[0x30, 7, 2, 2, 0, 1, 2, 1, 1],
				[0x30, 6, 4, 1, 1, 2, 1, 1],
				[0x30, 5, 2, 0, 2, 1, 1],
				[0x30, 9, 2, 1, 1, 2, 1, 1, 0, 0, 0],
			])
				a.throws(() => derToJws(new Uint8Array(der), "ES256"), CryptoError);
			for (const alg of ["ES256", "ES384", "ES512"] as const) {
				const width = alg === "ES256" ? 64 : alg === "ES384" ? 96 : 132;
				fc.assert(
					fc.property(fc.uint8Array({ minLength: width, maxLength: width }), (bytes) => {
						bytes[0] = 0x80;
						bytes[width / 2] = 0x80;
						return derToJws(jwsToDer(bytes, alg), alg).every((value, i) => value === bytes[i]);
					}),
					{ numRuns: 30 },
				);
			}
			for (const alg of ["RS256", "constructor", "__proto__", "toString"])
				a.throws(
					() => derToJws(new Uint8Array(), alg as BuiltinJwsAlgorithm),
					errorCode("UNSUPPORTED_ALGORITHM"),
				);
			a.throws(() => jwsToDer(new Uint8Array(1), "ES256"), CryptoError);
			a.throws(() => jwsToDer(new Uint8Array(64), "ES256"), CryptoError);
			a.true(true);
		});
	});
};
