import type QUnit from "qunit";
import {
	FixtureCrypto,
	fixtureSigner,
	generateSigningKey,
	SigningEntryFixture,
} from "../../fixtures/software-crypto.js";
import { createFederationSigningKey } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("authority / compromised key rollover", (hooks) => {
		let crypto: FixtureCrypto;

		hooks.beforeEach(async () => {
			const { privateKey } = await generateSigningKey("ES256");
			crypto = new FixtureCrypto(
				createFederationSigningKey({ ...privateKey, kid: "compromised-key" }),
			);
		});

		test("revokes old key after switching to replacement", async (t) => {
			const { privateKey: newKey } = await generateSigningKey("ES256");
			await crypto.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey({ ...newKey, kid: "new-key" })),
			);
			await crypto.keyring.activate("federation", "new-key");
			await crypto.keyring.revoke("federation", "compromised-key", "keyCompromise");
			const keySet = await crypto.keyring.entry("federation");
			t.equal(keySet.signer.publicJwk.kid, "new-key");
			const history = await crypto.history.getHistoricalKeys();
			const oldKey = history.find((k) => k.kid === "compromised-key");
			t.ok(oldKey?.revoked);
			t.equal(oldKey?.revoked?.reason, "keyCompromise");
		});

		test("revoked key is not in active keys", async (t) => {
			const { privateKey: newKey } = await generateSigningKey("ES256");
			await crypto.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey({ ...newKey, kid: "new-key" })),
			);
			await crypto.keyring.activate("federation", "new-key");
			await crypto.keyring.revoke("federation", "compromised-key", "keyCompromise");
			const keySet = await crypto.keyring.entry("federation");
			t.equal(keySet.publishedJwks.keys.length, 1);
			t.equal(keySet.publishedJwks.keys[0]!.kid, "new-key");
		});
	});

	module("authority / key rotation validation", () => {
		test("published key must have a kid", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const { privateKey: newKey } = await generateSigningKey("ES256");
			const keyWithoutKid = { ...newKey };
			delete (keyWithoutKid as { kid?: string }).kid;
			new FixtureCrypto(createFederationSigningKey({ ...privateKey, kid: "existing" }));
			t.throws(() => new SigningEntryFixture(keyWithoutKid), /kid/);
		});

		test("replacement key must have a kid", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			new FixtureCrypto(createFederationSigningKey({ ...privateKey, kid: "compromised" }));
			const { privateKey: newKey } = await generateSigningKey("ES256");
			const keyWithoutKid = { ...newKey };
			delete (keyWithoutKid as { kid?: string }).kid;
			t.throws(() => new SigningEntryFixture(keyWithoutKid), /kid/);
		});
	});
};
