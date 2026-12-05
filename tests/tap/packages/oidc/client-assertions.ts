import { createClientAssertion } from "@oidfed/core";
import type QUnit from "qunit";
import { decodeEntityStatement } from "../../../../packages/core/src/index.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// client-auth/assertion
	// -------------------------------------------------------------------------
	module("oidc / createClientAssertion", () => {
		const clientId = "https://rp.example.com";
		const audience = "https://op.example.com";

		test("produces valid JWT with correct claims", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const { payload, header } = decoded.value;
			t.equal(payload.iss, clientId);
			t.equal(payload.sub, clientId);
			t.equal(header.typ, "JWT");
			t.equal(header.alg, "ES256");
			t.equal(header.kid, privateKey.kid);
			const p = payload as Record<string, unknown>;
			t.equal(p.aud, audience);
			t.equal(typeof p.jti, "string");
			t.equal(typeof p.iat, "number");
			t.equal(typeof p.exp, "number");
		});

		test("sets iss === sub === clientId", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iss, clientId);
			t.equal(decoded.value.payload.sub, clientId);
		});

		test("generates unique jti across calls", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const signer = new SigningEntryFixture(privateKey);
			const d1 = decodeEntityStatement(
				await createClientAssertion(clientId, audience, signer, { engine: testEngine }),
			);
			const d2 = decodeEntityStatement(
				await createClientAssertion(clientId, audience, signer, { engine: testEngine }),
			);
			t.true(d1.ok && d2.ok);
			if (!d1.ok || !d2.ok) return;
			const jti1 = (d1.value.payload as Record<string, unknown>).jti;
			const jti2 = (d2.value.payload as Record<string, unknown>).jti;
			t.notEqual(jti1, jti2);
		});

		test("respects expiresInSeconds option", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine, expiresInSeconds: 120 },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.equal((p.exp as number) - (p.iat as number), 120);
		});

		test("uses the injected NumericDate clock", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine, expiresInSeconds: 120, clock: { now: () => 1_700_000_000 } },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iat, 1_700_000_000);
			t.equal(decoded.value.payload.exp, 1_700_000_120);
		});

		test("defaults expiresInSeconds to 60", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.equal((p.exp as number) - (p.iat as number), 60);
		});

		test("signs with the provided key", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.header.kid, privateKey.kid);
			t.equal(jwt.split(".").length, 3);
		});

		test("works with RS256 key", async (t) => {
			const { privateKey } = await generateSigningKey("RS256");
			const jwt = await createClientAssertion(
				clientId,
				audience,
				new SigningEntryFixture(privateKey),
				{ engine: testEngine },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.header.alg, "RS256");
			t.equal(decoded.value.header.typ, "JWT");
			t.equal(decoded.value.payload.iss, clientId);
		});

		test("throws if signing key has no kid", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const keyWithoutKid = { ...privateKey, kid: undefined } as unknown as typeof privateKey;
			try {
				await createClientAssertion(clientId, audience, new SigningEntryFixture(keyWithoutKid), {
					engine: testEngine,
				});
				t.ok(false, "should have thrown");
			} catch (e) {
				t.ok((e as Error).message.includes("kid"), (e as Error).message);
			}
		});
	});
};
