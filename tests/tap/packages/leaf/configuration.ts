import type QUnit from "qunit";
import {
	decodeEntityStatement,
	type EntityId,
	entityId,
	type JWK,
	JwtTyp,
	stripPrivateFields,
	verifyEntityStatement,
} from "../../../../packages/core/src/index.js";
import { Leaf } from "../../../../packages/leaf/src/index.js";
import { LEAF_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureCryptoFailureAfterStartup,
	fixtureCryptoFromKeys,
	fixtureCryptoFromRead,
	fixtureHostConfig,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { createFederationSigningKey, createLeafConfig } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// Leaf — validation
	// -------------------------------------------------------------------------
	module("leaf / Leaf / validation", () => {
		test("rejects empty metadata — requires at least one Entity Type", async (t) => {
			const { config } = await createLeafConfig({ metadata: {} as never });
			await t.rejects(
				(async () => await Leaf.create(fixtureHostConfig(config)))(),
				/metadata MUST contain at least one Entity Type/,
			);
		});

		test("throws on empty authorityHints", async (t) => {
			const { config } = await createLeafConfig({
				authorityHints: [] as unknown as [EntityId, ...EntityId[]],
			});
			await t.rejects(
				(async () => await Leaf.create(fixtureHostConfig(config)))(),
				/authorityHints/,
			);
		});

		test("rejects non-HTTPS authorityHint — requires valid Entity Identifiers", async (t) => {
			const { config } = await createLeafConfig({
				authorityHints: ["http://ta.example.com" as EntityId],
			});
			await t.rejects(
				(async () => await Leaf.create(fixtureHostConfig(config)))(),
				/authorityHint/,
			);
		});

		test("throws on empty trustAnchorHints", async (t) => {
			const { config } = await createLeafConfig({
				trustAnchorHints: [],
			});
			await t.rejects(
				(async () => await Leaf.create(fixtureHostConfig(config)))(),
				/trustAnchorHints/,
			);
		});

		test("rejects non-HTTPS trustAnchorHint — requires valid Entity Identifiers", async (t) => {
			const { config } = await createLeafConfig({
				trustAnchorHints: ["http://ta.example.com" as EntityId],
			});
			await t.rejects(
				(async () => await Leaf.create(fixtureHostConfig(config)))(),
				/trustAnchorHint/,
			);
		});

		test("throws when crypto is missing", async (t) => {
			const { config } = await createLeafConfig({ crypto: undefined });
			await t.rejects((async () => await Leaf.create(fixtureHostConfig(config)))(), /crypto/);
		});

		test("throws on signer key without kid", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			const keyWithoutKid = { ...privateKey } as Record<string, unknown>;
			delete keyWithoutKid.kid;
			t.throws(() => new SigningEntryFixture(keyWithoutKid as unknown as JWK), /kid/);
		});

		test("throws when metadata includes federation_fetch_endpoint", async (t) => {
			const { config } = await createLeafConfig({
				metadata: {
					openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] },
					federation_entity: { federation_fetch_endpoint: "https://rp.example.com/fetch" },
				} as never,
			});
			await t.rejects(
				(async () => await Leaf.create(fixtureHostConfig(config)))(),
				/Leaf entities MUST NOT publish federation_fetch_endpoint/,
			);
		});

		test("throws when metadata includes federation_list_endpoint", async (t) => {
			const { config } = await createLeafConfig({
				metadata: {
					openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] },
					federation_entity: { federation_list_endpoint: "https://rp.example.com/list" },
				} as never,
			});
			await t.rejects(
				(async () => await Leaf.create(fixtureHostConfig(config)))(),
				/Leaf entities MUST NOT publish federation_list_endpoint/,
			);
		});

		test("rejects extended listing endpoint metadata directly and through roles", async (t) => {
			const endpoint = { federation_extended_list_endpoint: "https://rp.example.com/extended" };
			for (const overrides of [
				{ metadata: { federation_entity: endpoint } },
				{ roles: [{ type: "federation_entity", metadata: endpoint }] },
			]) {
				const { config } = await createLeafConfig(overrides);
				await t.rejects(
					(async () => await Leaf.create(fixtureHostConfig(config)))(),
					/Leaf entities MUST NOT publish federation_extended_list_endpoint/,
				);
			}
		});

		test("throws on duplicate kid values", async (t) => {
			const { privateKey: key1 } = await generateSigningKey("ES256");
			const { privateKey: key2 } = await generateSigningKey("ES256");
			const key2WithSameKid = { ...key2, kid: key1.kid } as unknown as JWK;
			await t.rejects(
				(async () =>
					await fixtureCryptoFromKeys([
						createFederationSigningKey(key1),
						createFederationSigningKey(key2WithSameKid),
					]))(),
				/identifiers cannot be reused/,
			);
		});

		test("rejects symmetric key (kty 'oct') — requires asymmetric keys", async (t) => {
			t.throws(
				() =>
					new SigningEntryFixture({ kty: "oct", kid: "sym-1", k: "c2VjcmV0" } as unknown as JWK),
				/private key material/,
			);
		});

		test("rejects private material in the published federation JWK", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			t.throws(
				() =>
					new FixtureCrypto({
						signer: new SigningEntryFixture(privateKey),
						publicJwk: privateKey,
					}),
				/public JWK/,
			);
		});

		test("rejects a federation public JWK whose kid differs from the signer", async (t) => {
			const { privateKey } = await generateSigningKey("ES256");
			t.throws(
				() =>
					new FixtureCrypto({
						signer: new SigningEntryFixture(privateKey),
						publicJwk: { ...stripPrivateFields(privateKey), kid: "different-key" },
					}),
				/selected signer/,
			);
		});

		test("rejects non-HTTPS entityId — requires https scheme", async (t) => {
			const { config } = await createLeafConfig({
				entityId: "http://rp.example.com" as EntityId,
			});
			await t.rejects((async () => await Leaf.create(fixtureHostConfig(config)))(), /HTTPS URL/);
		});

		test("rejects entityId with query parameter", async (t) => {
			const { config } = await createLeafConfig({
				entityId: "https://rp.example.com?foo=bar" as EntityId,
			});
			await t.rejects((async () => await Leaf.create(fixtureHostConfig(config)))(), /HTTPS URL/);
		});

		test("rejects entityId with fragment", async (t) => {
			const { config } = await createLeafConfig({
				entityId: "https://rp.example.com#frag" as EntityId,
			});
			await t.rejects((async () => await Leaf.create(fixtureHostConfig(config)))(), /HTTPS URL/);
		});

		test("rejects empty entityId", async (t) => {
			const { config } = await createLeafConfig({ entityId: "" as EntityId });
			await t.rejects((async () => await Leaf.create(fixtureHostConfig(config)))());
		});

		test("rejects ttlSeconds of 0", async (t) => {
			const { config } = await createLeafConfig({ entityConfigurationTtlSeconds: 0 });
			await t.rejects(
				(async () => await Leaf.create(fixtureHostConfig(config)))(),
				/entityConfigurationTtlSeconds must be positive/,
			);
		});

		test("rejects negative ttlSeconds", async (t) => {
			const { config } = await createLeafConfig({ entityConfigurationTtlSeconds: -1 });
			await t.rejects(
				(async () => await Leaf.create(fixtureHostConfig(config)))(),
				/entityConfigurationTtlSeconds must be positive/,
			);
		});
	});

	// -------------------------------------------------------------------------
	// Leaf — entity ID preservation
	// -------------------------------------------------------------------------
	module("leaf / Leaf / entity ID preservation", () => {
		test("preserves trailing slash in iss/sub", async (t) => {
			const { config } = await createLeafConfig({
				entityId: "https://rp.example.com/" as EntityId,
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			t.equal(entity.entityId, "https://rp.example.com/");
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iss, "https://rp.example.com/");
			t.equal(decoded.value.payload.sub, "https://rp.example.com/");
		});

		test("preserves entityId without trailing slash", async (t) => {
			const { config } = await createLeafConfig({
				entityId: "https://rp.example.com" as EntityId,
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iss, "https://rp.example.com");
		});
	});

	// -------------------------------------------------------------------------
	// Leaf — getEntityConfiguration
	// -------------------------------------------------------------------------
	module("leaf / Leaf / getEntityConfiguration", () => {
		test("returns a valid signed JWT", async (t) => {
			const { config, publicKey } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			t.equal(jwt.split(".").length, 3);
			const result = await verifyEntityStatement(
				jwt,
				{ keys: [publicKey] },
				{ engine: testEngine },
			);
			t.true(result.ok);
		});

		test("has iss === sub === entityId", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iss, LEAF_ID);
			t.equal(decoded.value.payload.sub, LEAF_ID);
		});

		test("includes typ: entity-statement+jwt", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.header.typ, JwtTyp.EntityStatement);
		});

		test("contains public keys only in jwks (no d field)", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const jwks = decoded.value.payload.jwks;
			t.ok(jwks, "jwks present");
			if (!jwks) return;
			t.ok(jwks.keys.length > 0, "has keys");
			for (const key of jwks.keys) {
				const k = key as Record<string, unknown>;
				t.equal(k.d, undefined, "no d");
				t.equal(k.p, undefined, "no p");
				t.equal(k.q, undefined, "no q");
				t.equal(k.dp, undefined, "no dp");
				t.equal(k.dq, undefined, "no dq");
				t.equal(k.qi, undefined, "no qi");
			}
		});

		test("includes authority_hints", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.deepEqual(p.authority_hints, [TA_ID]);
		});

		test("includes trust_anchor_hints when configured", async (t) => {
			const trustAnchorHint = entityId("https://preferred-ta.example.com");
			const { config } = await createLeafConfig({ trustAnchorHints: [trustAnchorHint] });
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.deepEqual(p.trust_anchor_hints, [trustAnchorHint]);
		});

		test("includes metadata", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.deepEqual(
				decoded.value.payload.metadata,
				config.metadata as Record<string, Record<string, unknown>>,
			);
		});

		test("includes trust_marks when configured", async (t) => {
			const trustMarks = [{ trust_mark_type: "https://example.com/tm1", trust_mark: "jwt-value" }];
			const { config } = await createLeafConfig({ trustMarks });
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.deepEqual(p.trust_marks, trustMarks);
		});

		test("omits trust_marks when not configured", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.equal(p.trust_marks, undefined);
		});

		test("sets exp = iat + ttlSeconds (default 86400)", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const { iat, exp } = decoded.value.payload;
			t.equal(exp - iat, 86400);
		});

		test("respects custom entityConfigurationTtlSeconds", async (t) => {
			const { config } = await createLeafConfig({ entityConfigurationTtlSeconds: 3600 });
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const { iat, exp } = decoded.value.payload;
			t.equal(exp - iat, 3600);
		});

		test("caches the signed JWT", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt1 = await entity.getEntityConfiguration();
			const jwt2 = await entity.getEntityConfiguration();
			t.equal(jwt1, jwt2);
		});

		test("includes all public keys for multi-key config", async (t) => {
			const { privateKey: key1 } = await generateSigningKey("ES256");
			const { privateKey: key2 } = await generateSigningKey("ES256");
			const { config } = await createLeafConfig({
				crypto: await fixtureCryptoFromKeys([
					createFederationSigningKey(key1),
					createFederationSigningKey(key2),
				]),
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.jwks?.keys.length, 2);
			t.equal(decoded.value.header.kid, key2.kid);
		});

		test("concurrent calls share one signing operation (stampede protection)", async (t) => {
			const { config: baseConfig } = await createLeafConfig();
			let providerCalls = 0;
			const keySet = await baseConfig.crypto.keyring.entry("federation");
			const { config } = await createLeafConfig({
				crypto: fixtureCryptoFromRead(async () => {
					providerCalls++;
					return keySet;
				}),
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			providerCalls = 0;
			const [jwt1, jwt2] = await Promise.all([
				entity.getEntityConfiguration(),
				entity.getEntityConfiguration(),
			]);
			t.equal(jwt1, jwt2);
			t.equal(providerCalls, 1);
		});

		test("propagates key provider rejection", async (t) => {
			const { config } = await createLeafConfig({
				crypto: await fixtureCryptoFailureAfterStartup(new Error("key provider failure")),
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			try {
				await entity.getEntityConfiguration();
				t.ok(false, "should have thrown");
			} catch (e) {
				t.ok((e as Error).message.includes("key provider failure"), (e as Error).message);
			}
		});
	});

	// -------------------------------------------------------------------------
	// Leaf — isEntityConfigurationExpired
	// -------------------------------------------------------------------------
	module("leaf / Leaf / isEntityConfigurationExpired", () => {
		test("returns false for fresh EC", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			await entity.getEntityConfiguration();
			t.false(entity.isEntityConfigurationExpired());
		});

		test("returns true when no EC has been generated", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			t.true(entity.isEntityConfigurationExpired());
		});

		test("returns true at exact expiry boundary (now === exp)", async (t) => {
			const ttl = 3600;
			let nowMs = Date.now();
			const clock = { now: () => Math.floor(nowMs / 1000) };
			const { config } = await createLeafConfig({
				entityConfigurationTtlSeconds: ttl,
				options: { clock },
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			await entity.getEntityConfiguration();
			nowMs += ttl * 1000;
			t.true(entity.isEntityConfigurationExpired());
		});
	});

	// -------------------------------------------------------------------------
	// Leaf — cache expiry
	// -------------------------------------------------------------------------
	module("leaf / Leaf / cache expiry", () => {
		test("rebuilds EC after TTL expires", async (t) => {
			const ttl = 60;
			let nowMs = Date.now();
			const clock = { now: () => Math.floor(nowMs / 1000) };
			const { config } = await createLeafConfig({
				entityConfigurationTtlSeconds: ttl,
				options: { clock },
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			const jwt1 = await entity.getEntityConfiguration();
			nowMs += (ttl + 1) * 1000;
			const jwt2 = await entity.getEntityConfiguration();
			t.notEqual(jwt1, jwt2, "rebuilt after TTL");
		});
	});

	// -------------------------------------------------------------------------
	// Leaf — refreshEntityConfiguration
	// -------------------------------------------------------------------------
	module("leaf / Leaf / refreshEntityConfiguration", () => {
		test("produces a new JWT", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			await entity.getEntityConfiguration();
			const jwt2 = await entity.refreshEntityConfiguration();
			t.equal(typeof jwt2, "string");
			t.equal(jwt2.split(".").length, 3);
		});

		test("replaces the cached EC", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			await entity.getEntityConfiguration();
			const refreshed = await entity.refreshEntityConfiguration();
			const cached = await entity.getEntityConfiguration();
			t.equal(cached, refreshed);
		});
	});
};
