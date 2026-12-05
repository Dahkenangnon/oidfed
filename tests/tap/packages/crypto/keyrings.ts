import {
	CryptoError,
	MemoryRotatingKeyring,
	type Signer,
	StaticKeyring,
	signCompactJws,
} from "@oidfed/crypto";
import { SoftwareSigner } from "@oidfed/crypto/web";
import type QUnit from "qunit";
import { cryptoFixture, cryptoInput } from "../../fixtures/crypto.js";
import { engine, errorCode, header, payload } from "./fixtures.js";

export default (qunit: QUnit) => {
	const { module, test } = qunit;

	module("crypto / keyrings", () => {
		test("supports purpose-specific keys, aliases, snapshots, and hostile property names", async (a) => {
			const f = await cryptoFixture();
			const source = { ...f.signer.publicJwk, key_ops: ["verify"], x5c: ["certificate"] };
			const signers: Record<string, Signer> = {
				request_object: { publicJwk: source, sign: f.signer.sign.bind(f.signer) },
			};
			const aliases = { client_assertion: "request_object" };
			const ring = new StaticKeyring({ signers, aliases });
			source.kid = "changed";
			source.key_ops.push("encrypt");
			source.x5c.push("changed");
			delete signers.request_object;
			const snapshot = await ring.entry("client_assertion", { subject: "https://subject.example" });
			a.equal(snapshot.signer.publicJwk.kid, f.publicJwk.kid);
			a.deepEqual(snapshot.publishedJwks.keys[0]?.x5c, ["certificate"]);
			a.true(Object.isFrozen(snapshot));
			a.true(Object.isFrozen(snapshot.signer.publicJwk));
			a.true(Object.isFrozen(snapshot.publishedJwks.keys));
			const token = await signCompactJws(payload, header(snapshot.signer), snapshot.signer);
			a.true(await engine.verify(cryptoInput(token, f.publicJwk)));
			for (const purpose of ["federation", "unknown", "__proto__", "toString"])
				await a.rejects(ring.entry(purpose), errorCode("KEY_NOT_FOUND"));
			await a.rejects(new StaticKeyring({ signers: {} }).entry("anything"), CryptoError);
			a.throws(() => new StaticKeyring({ signers: {}, aliases: { x: "missing" } }), CryptoError);
			a.throws(
				() => new StaticKeyring({ signers: { x: f.signer }, aliases: { x: "x" } }),
				CryptoError,
			);
			a.throws(
				() =>
					new StaticKeyring({
						signers: { x: f.signer },
						additionalPublishedKeys: { x: [f.publicJwk] },
					}),
				CryptoError,
			);
			a.throws(
				() => new StaticKeyring({ signers: {}, additionalPublishedKeys: { x: [] } }),
				CryptoError,
			);
			a.throws(
				() =>
					new StaticKeyring({
						signers: { x: { publicJwk: f.signer.publicJwk, sign: undefined } as unknown as Signer },
					}),
				CryptoError,
			);
		});
		test("retains signer snapshots and recorded lifetimes across rotation and revocation", async (a) => {
			const f = await cryptoFixture();
			const other = new SoftwareSigner({ ...f.privateJwk, kid: "next", alg: "ES256" });
			let now = 1000.25;
			const ring = new MemoryRotatingKeyring({ federation: f.signer }, { nowSeconds: () => now });
			const before = await ring.entry("federation");
			now = 1001.5;
			await ring.publish("federation", other);
			a.equal((await ring.entry("federation")).publishedJwks.keys.length, 2);
			a.equal(
				(await ring.history("federation")).length,
				1,
				"unactivated published keys are not historical records",
			);
			now = 1002.75;
			await ring.activate("federation", "next");
			a.equal((await ring.entry("federation")).signer.publicJwk.kid, "next");
			a.true(
				await engine.verify(
					cryptoInput(
						await signCompactJws(payload, header(before.signer), before.signer),
						f.publicJwk,
					),
				),
			);
			now = 1003.5;
			await ring.retire("federation", f.signer.publicJwk.kid);
			await ring.retire("federation", f.signer.publicJwk.kid);
			a.equal((await ring.entry("federation")).publishedJwks.keys.length, 1);
			now = 1004.5;
			await ring.revoke("federation", "next", "compromised");
			await ring.revoke("federation", "next", "repeat");
			await a.rejects(ring.entry("federation"), CryptoError);
			const history = await ring.history("federation");
			a.equal(history[0]?.publishedAt, 1000.25);
			a.equal(history[0]?.activatedAt, 1000.25);
			a.equal(history[0]?.retiredAt, 1003.5);
			a.equal(history[1]?.activatedAt, 1002.75);
			a.equal(
				history[1]?.publishedAt,
				1001.5,
				"Activation preserves the earlier publication event",
			);
			a.equal(history[1]?.revokedAt, 1004.5);
			a.equal(history[1]?.revocationReason, "compromised");
			a.true(Object.isFrozen(history[0]?.publicJwk));
			await a.rejects(ring.activate("federation", f.signer.publicJwk.kid), CryptoError);
			await a.rejects(ring.retire("federation", "next"), CryptoError);
			await a.rejects(ring.publish("federation", f.signer), CryptoError);
		});
		test("rejects lifecycle failures without partial mutations and permits recovery", async (a) => {
			const f = await cryptoFixture();
			let now = 100;
			const ring = new MemoryRotatingKeyring({}, { nowSeconds: () => now });
			await a.rejects(ring.entry("unknown"), CryptoError);
			await a.rejects(ring.history("unknown"), CryptoError);
			await ring.publish("wallet_attestation", f.signer);
			await a.rejects(ring.entry("wallet_attestation"), CryptoError);
			now = NaN;
			await a.rejects(ring.activate("wallet_attestation", f.signer.publicJwk.kid), CryptoError);
			a.deepEqual(await ring.history("wallet_attestation"), []);
			now = 101;
			await ring.activate("wallet_attestation", f.signer.publicJwk.kid);
			a.equal((await ring.history("wallet_attestation"))[0]?.publishedAt, 100);
			now = 99;
			await a.rejects(ring.revoke("wallet_attestation", f.signer.publicJwk.kid, "x"), CryptoError);
			a.equal(
				(await ring.entry("wallet_attestation")).signer.publicJwk.kid,
				f.signer.publicJwk.kid,
			);
			now = 102;
			await ring.revoke("wallet_attestation", f.signer.publicJwk.kid, "x");
			const replacement = new SoftwareSigner({ ...f.privateJwk, kid: "replacement", alg: "ES256" });
			now = NaN;
			await a.rejects(ring.publish("wallet_attestation", replacement), CryptoError);
			now = 102;
			await ring.publish("wallet_attestation", replacement);
			await ring.activate("wallet_attestation", "replacement");
			a.equal((await ring.entry("wallet_attestation")).signer.publicJwk.kid, "replacement");
			await a.rejects(ring.retire("wallet_attestation", "replacement"), CryptoError);
			await a.rejects(ring.activate("wallet_attestation", "missing"), CryptoError);
			const unused = new SoftwareSigner({ ...f.privateJwk, kid: "unused", alg: "ES256" });
			await ring.publish("wallet_attestation", unused);
			await ring.retire("wallet_attestation", "unused");
			a.equal(
				(await ring.history("wallet_attestation")).find(
					(record) => record.publicJwk.kid === "unused",
				)?.publishedAt,
				102,
			);
			a.equal(
				(await ring.history("wallet_attestation")).find(
					(record) => record.publicJwk.kid === "unused",
				)?.activatedAt,
				undefined,
			);
			a.throws(() => new MemoryRotatingKeyring({}, { nowSeconds: () => Infinity }), CryptoError);
		});
	});
};
