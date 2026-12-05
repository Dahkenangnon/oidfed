import { CryptoError, decodeCompactJws, encodeBase64url, StaticKeyring } from "@oidfed/crypto";
import { createJoseEngine } from "@oidfed/crypto/jose";
import { createWebCryptoEngine } from "@oidfed/crypto/web";
import type QUnit from "qunit";
import { cryptoFixture } from "../../fixtures/crypto.js";
import { signProtocolFixture } from "../../fixtures/protocol-jwt.js";

export default async function register(qunit: QUnit) {
	const engine = createWebCryptoEngine();
	const f = await cryptoFixture();
	const entry = await new StaticKeyring({ signers: { federation: f.signer } }).entry("federation");
	const payload = { iss: "https://issuer.example", iat: 1000, exp: 2000 };
	qunit.module("core / injected JWT service", () => {
		qunit.test("both adapters reject invalid NIST curve points before native use", async (a) => {
			for (const alg of ["ES256", "ES384", "ES512"] as const) {
				const key = (await cryptoFixture(alg)).publicJwk;
				const width = alg === "ES256" ? 32 : alg === "ES384" ? 48 : 66;
				const outOfRange = encodeBase64url(new Uint8Array(width).fill(255));
				const zero = encodeBase64url(new Uint8Array(width));
				for (const backend of [engine, createJoseEngine()]) {
					await backend.validatePublicKey(key, alg);
					for (const invalid of [
						{ ...key, x: outOfRange },
						{ ...key, y: outOfRange },
						{ ...key, x: zero, y: zero },
					]) {
						await a.rejects(
							backend.validatePublicKey(invalid, alg),
							(e: unknown) => e instanceof CryptoError && e.code === "MALFORMED_KEY",
						);
					}
				}
			}
		});
		qunit.test(
			"inspection remains algorithm neutral and native key validation checks curve points",
			async (a) => {
				const inspected = await signProtocolFixture(payload, entry, {
					extraHeaders: { alg: "future-algorithm" },
				});
				a.equal(decodeCompactJws(inspected).header.alg, "future-algorithm");
				await engine.validatePublicKey(f.publicJwk, "ES256");
				await a.rejects(
					engine.validatePublicKey(
						{
							...f.publicJwk,
							x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
							y: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
						},
						"ES256",
					),
					CryptoError,
				);
			},
		);
	});
}
