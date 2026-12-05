import type QUnit from "qunit";
import { selectHistoricalVerificationKey } from "../../../../packages/core/src/federation-api/historical-keys.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import { verifyClientAssertion } from "../../../../packages/core/src/jose/client-auth.js";
import { stripPrivateFields } from "../../../../packages/core/src/jose/keys.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { decodeEntityStatement } from "../../../../packages/core/src/jose/verify.js";
import {
	HistoricalKeyEntrySchema,
	HistoricalKeysPayloadSchema,
} from "../../../../packages/core/src/schemas/endpoints.js";
import type { JWK } from "../../../../packages/core/src/schemas/jwk.js";
import { ecCacheKey, MemoryCache } from "../../../../packages/core/src/storage/cache.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import { resolveTrustChains } from "../../../../packages/core/src/trust-chain/resolve.js";
import { validateTrustChain } from "../../../../packages/core/src/trust-chain/validate.js";
import type { HttpClient } from "../../../../packages/core/src/types.js";
import { cacheStorage, replayStorage } from "../../../storage-fixtures.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixedCryptoFixture,
	FixtureCrypto,
	fixtureCryptoFromKeys,
	fixtureSigner,
	generateSigningKey,
	SigningEntryFixture,
	signingKeyFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("core / assertion claims and replay", () => {
		test("requires exp and jti while allowing absent iat and finite fractional dates", async (t) => {
			const keys = await generateSigningKey("ES256");
			const base = {
				iss: "https://client.example",
				sub: "https://client.example",
				aud: "https://receiver.example",
			};
			for (const claims of [
				{},
				{ exp: 2000 },
				{ jti: "a" },
				{ exp: 2000, jti: "" },
				{ exp: "2000", jti: "a" },
				{ exp: 2000, jti: "a", iat: 1600 },
			]) {
				const jwt = await signEntityStatement(
					{ ...base, ...claims },
					new SigningEntryFixture(keys.privateKey),
					{ typ: "JWT" },
				);
				t.false(
					(
						await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, base.aud, {
							engine: testEngine,
							clock: { now: () => 1500 },
							clockSkewSeconds: 0,
						})
					).ok,
					JSON.stringify(claims),
				);
			}
			for (const claims of [
				{ exp: 2000.5, jti: "a" },
				{ exp: 2000.5, jti: "a", iat: -0.5 },
			]) {
				const jwt = await signEntityStatement(
					{ ...base, ...claims },
					new SigningEntryFixture(keys.privateKey),
					{ typ: "JWT" },
				);
				const checked = await verifyClientAssertion(jwt, { keys: [keys.publicKey] }, base.aud, {
					engine: testEngine,
					clock: { now: () => 1500 },
				});
				t.true(checked.ok);
				if (checked.ok)
					t.strictEqual(checked.value.issuedAt, "iat" in claims ? claims.iat : undefined);
			}
		});
		test("claims once through clock skew and fails closed on replay storage errors", async (t) => {
			const keys = await generateSigningKey("ES256");
			let now = 1500;
			const clock = { now: () => now };
			const jwt = await signEntityStatement(
				{
					iss: "https://client.example",
					sub: "https://client.example",
					aud: "https://receiver.example",
					exp: 1490.5,
					jti: "same",
				},
				new SigningEntryFixture(keys.privateKey),
				{ typ: "JWT" },
			);
			const replayStore = new MemoryReplayStore({ engine: testEngine, clock });
			const verify = () =>
				verifyClientAssertion(jwt, { keys: [keys.publicKey] }, "https://receiver.example", {
					engine: testEngine,
					clock,
					clockSkewSeconds: 20,
					storage: replayStorage(replayStore),
				});
			const checked = await Promise.all([verify(), verify()]);
			t.equal(checked.filter((r) => r.ok).length, 1);
			now = 1510;
			t.false((await verify()).ok, "claim survives until expiry including skew");
			now = 1510.5;
			t.false((await verify()).ok, "assertion expires at the skew boundary");
			now = 1500;
			const failed = await verifyClientAssertion(
				jwt,
				{ keys: [keys.publicKey] },
				"https://receiver.example",
				{
					engine: testEngine,
					clock,
					clockSkewSeconds: 20,
					storage: replayStorage({
						useJti: async () => {
							throw new Error("offline");
						},
					}),
				},
			);
			t.false(failed.ok);
			if (!failed.ok) t.equal(failed.error.code, "server_error");
		});
	});
	module("core / historical key lifetimes", () => {
		async function fixture() {
			const a = await generateSigningKey("ES256");
			const b = await generateSigningKey("ES256");
			const time = { ms: 1_000_250 };
			const provider = FixtureCrypto.fromJWK(
				{ ...a.privateKey, kid: "old" },
				{ nowMs: () => time.ms },
			);
			const next = signingKeyFixture({ ...b.privateKey, kid: "next" });
			return { provider, next, time };
		}
		test("publishes history only at retirement, with stable fractional lifetimes", async (t) => {
			const { provider, next, time } = await fixture();
			t.deepEqual(await provider.history.getHistoricalKeys(), []);
			await provider.keyring.publish("federation", fixtureSigner(next));
			t.deepEqual(await provider.history.getHistoricalKeys(), []);
			await provider.keyring.activate("federation", "next");
			time.ms = 1_001_249;
			t.deepEqual(
				(await provider.keyring.entry("federation")).publishedJwks.keys.map((k) => k.kid),
				["next", "old"],
			);
			t.deepEqual(await provider.history.getHistoricalKeys(), []);
			time.ms++;
			await provider.keyring.retire("federation", "old");
			t.deepEqual(
				(await provider.keyring.entry("federation")).publishedJwks.keys.map((k) => k.kid),
				["next"],
			);
			const history = await provider.history.getHistoricalKeys();
			t.equal(history.length, 1);
			t.equal(history[0]?.kid, "old");
			t.equal(history[0]?.exp, 1001.25);
			t.strictEqual(history[0]?.iat, undefined);
			t.strictEqual(history[0]?.nbf, undefined);
			t.true(selectHistoricalVerificationKey(history, { kid: "old", validAt: 1001.249 }).ok);
			t.false(selectHistoricalVerificationKey(history, { kid: "old", validAt: 1001.25 }).ok);
			time.ms += 5000;
			t.deepEqual(await provider.history.getHistoricalKeys(), history);
			if (history[0]) (history[0] as Record<string, unknown>).exp = 0;
			t.equal(
				(await provider.history.getHistoricalKeys())[0]?.exp,
				1001.25,
				"returned records are detached",
			);
		});
		test("overlap lasts until the host explicitly retires a key", async (t) => {
			const { provider, next, time } = await fixture();
			await provider.keyring.publish("federation", fixtureSigner(next));
			await provider.keyring.activate("federation", "next");
			time.ms += 8 * 24 * 60 * 60 * 1000;
			t.deepEqual(await provider.history.getHistoricalKeys(), []);
			t.equal((await provider.keyring.entry("federation")).publishedJwks.keys.length, 2);
			await provider.keyring.retire("federation", "old");
			t.equal((await provider.history.getHistoricalKeys())[0]?.exp, time.ms / 1000);
		});
		test("invalid lifecycle clocks leave activation state unchanged", async (t) => {
			for (const invalid of [NaN, Infinity, -Infinity, 1000]) {
				const { provider, next, time } = await fixture();
				await provider.keyring.publish("federation", fixtureSigner(next));
				time.ms = invalid;
				await t.rejects(provider.keyring.activate("federation", "next"), /clock/i);
				t.equal((await provider.keyring.entry("federation")).signer.publicJwk.kid, "old");
				time.ms = 1000250;
				await provider.keyring.activate("federation", "next");
				t.equal((await provider.keyring.entry("federation")).signer.publicJwk.kid, "next");
			}
		});
		test("revocation preserves expiry and its first timestamp across lifecycle states", async (t) => {
			for (const state of ["published", "active", "retiring", "expired"]) {
				const { provider, next, time } = await fixture();
				await provider.keyring.publish("federation", fixtureSigner(next));
				const kid = state === "published" ? "next" : "old";
				const scheduled = state === "retiring" || state === "expired";
				if (scheduled) await provider.keyring.activate("federation", "next");
				if (state === "expired") {
					time.ms += 10000;
					await provider.keyring.retire("federation", "old");
				}
				time.ms += state === "expired" ? 20000 : 1000;
				const revokedAt = time.ms / 1000;
				await provider.keyring.revoke("federation", kid, "superseded");
				const history = await provider.history.getHistoricalKeys();
				t.equal(history.length, 1, state);
				const entry = history[0]!;
				t.equal(entry.exp, state === "expired" ? 1010.25 : revokedAt, state);
				t.equal(entry.revoked?.revoked_at, revokedAt, state);
				t.strictEqual(entry.nbf, undefined, state);
				time.ms += 2000;
				await provider.keyring.revoke("federation", kid, "compromised");
				t.deepEqual(
					(await provider.history.getHistoricalKeys())[0],
					{
						...entry,
						revoked: { revoked_at: revokedAt, reason: "superseded" },
					},
					state,
				);
				if (state === "active") await t.rejects(provider.keyring.entry("federation"), /No active/);
				else
					t.false(
						(await provider.keyring.entry("federation")).publishedJwks.keys.some(
							(k) => k.kid === kid,
						),
					);
			}
		});
		test("historical schemas accept finite NumericDates and future expiry", (t) => {
			for (const date of [-0.5, 0, 1000.25]) {
				const key = {
					kty: "EC",
					kid: "history",
					iat: date,
					nbf: date,
					exp: date + 10,
					revoked: { revoked_at: date },
				};
				t.true(
					HistoricalKeysPayloadSchema.safeParse({ iss: TA_ID, iat: date, keys: [key] }).success,
				);
				for (const invalid of [NaN, Infinity, -Infinity]) {
					for (const field of ["iat", "nbf", "exp"])
						t.false(HistoricalKeyEntrySchema.safeParse({ ...key, [field]: invalid }).success);
					t.false(
						HistoricalKeyEntrySchema.safeParse({ ...key, revoked: { revoked_at: invalid } })
							.success,
					);
					t.false(
						HistoricalKeysPayloadSchema.safeParse({ iss: TA_ID, iat: invalid, keys: [] }).success,
					);
				}
			}
		});
	});
	module("core / federation key ownership and ordering", () => {
		test("historical revocation at epoch zero remains stable on later reads", async (t) => {
			const key = await generateSigningKey("ES256");
			let nowMs = 0;
			const provider = FixtureCrypto.fromJWK(key.privateKey, {
				nowMs: () => nowMs,
			});
			await provider.keyring.revoke("federation", key.privateKey.kid!, "compromised");
			for (const time of [0, 5000, 10000]) {
				nowMs = time;
				const historical = (await provider.history.getHistoricalKeys())[0]!;
				t.equal(historical.revoked?.revoked_at, 0);
				t.equal(historical.exp, 0);
			}
		});

		test("selects the requested signer when activations share a clock tick", async (t) => {
			const keys = await Promise.all([
				generateSigningKey("ES256"),
				generateSigningKey("ES256"),
				generateSigningKey("ES256"),
			]);
			const managed = keys.map((key) => signingKeyFixture(key.privateKey));
			const provider = await fixtureCryptoFromKeys([managed[0]!, managed[1]!], {
				nowMs: () => 1000000,
			});
			t.equal(
				(await provider.keyring.entry("federation")).signer.publicJwk.kid,
				managed[1]!.signer.kid,
			);
			await provider.keyring.publish("federation", fixtureSigner(managed[2]!));
			await provider.keyring.activate("federation", managed[2]!.signer.kid);
			t.equal(
				(await provider.keyring.entry("federation")).signer.publicJwk.kid,
				managed[2]!.signer.kid,
			);
			await provider.keyring.retire("federation", managed[1]!.signer.kid);
			const history = await provider.history.getHistoricalKeys();
			t.equal(history.length, 1);
			t.equal(history[0]?.kid, managed[1]!.signer.kid);
			t.strictEqual(history[0]?.nbf, undefined, "activation does not invent key issuance");
		});
		test("revocation wins over an overlapping activation", async (t) => {
			const a = await generateSigningKey("ES256"),
				b = await generateSigningKey("ES256");
			const provider = FixtureCrypto.fromJWK(a.privateKey);
			await provider.keyring.publish("federation", fixtureSigner(signingKeyFixture(b.privateKey)));
			await Promise.all([
				provider.keyring.activate("federation", b.privateKey.kid!),
				provider.keyring.revoke("federation", b.privateKey.kid!, "compromised"),
			]);
			t.ok(
				(await provider.history.getHistoricalKeys()).find((key) => key.kid === b.privateKey.kid)
					?.revoked,
			);
			await t.rejects(provider.keyring.entry("federation"), /No active/);
			await t.rejects(provider.keyring.activate("federation", b.privateKey.kid!), /published/);
		});
		test("native WebCrypto signing JWKs publish verification-capable public keys", async (t) => {
			const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
				"sign",
				"verify",
			]);
			const privateJwk = {
				...(await crypto.subtle.exportKey("jwk", keys.privateKey)),
				kid: "native",
				alg: "ES256",
			} as JWK;
			for (const provider of [
				FixtureCrypto.fromJWK(privateJwk),
				new FixtureCrypto(signingKeyFixture(privateJwk)),
			]) {
				const set = await provider.keyring.entry("federation");
				t.deepEqual(set.publishedJwks.keys[0]!.key_ops, ["verify"]);
				const jwt = await signEntityStatement(
					{
						iss: "https://a.example",
						sub: "https://a.example",
						iat: 1000,
						exp: 2000,
						jwks: set.publishedJwks,
					},
					set,
				);
				t.true(
					(
						await CorePublic.verifyEntityStatement(jwt, set.publishedJwks, {
							engine: testEngine,
							clock: { now: () => 1500 },
						})
					).ok,
				);
			}
		});
		test("signers and providers detach supplied and returned JWK data", async (t) => {
			const keys = await generateSigningKey("ES256");
			const original = structuredClone(keys.publicKey);
			const signer = new SigningEntryFixture(keys.privateKey);
			const staticSet = { signer, jwks: { keys: [keys.publicKey] } };
			const fixed = new FixedCryptoFixture(staticSet);
			const memory = new FixtureCrypto({
				signer,
				publicJwk: keys.publicKey,
			});
			keys.privateKey.d = "changed";
			keys.publicKey.kid = "changed";
			for (const provider of [fixed, memory]) {
				const set = await provider.keyring.entry("federation");
				t.deepEqual(set.publishedJwks.keys, [original]);
				t.throws(() => {
					(set.publishedJwks.keys[0] as Record<string, unknown>).x = "changed";
				}, TypeError);
				t.deepEqual((await provider.keyring.entry("federation")).publishedJwks.keys, [original]);
				const jwt = await signEntityStatement(
					{
						iss: "https://a.example",
						sub: "https://a.example",
						iat: 1000,
						exp: 2000,
						jwks: { keys: [original] },
					},
					set,
				);
				t.true(
					(
						await CorePublic.verifyEntityStatement(
							jwt,
							{ keys: [original] },
							{ engine: testEngine, clock: { now: () => 1500 } },
						)
					).ok,
				);
			}
			t.throws(
				() =>
					new FixtureCrypto({
						signer,
						publicJwk: { ...original, key_ops: ["sign"] },
					}),
				/selected signature algorithm/,
			);
			t.deepEqual(
				stripPrivateFields({ ...original, key_ops: ["verify"] }).key_ops,
				["verify"],
				"public key restrictions remain intact",
			);
		});
	});
	module("core / supplied registration configuration", () => {
		test("starts from a supplied EC without replacing the published cache entry", async (t) => {
			const fed = await createMockFederation();
			const cache = new MemoryCache();
			const key = await ecCacheKey(LEAF_ID, testEngine);
			await cache.set(key, fed.leafEcJwt, 300);
			const decoded = decodeEntityStatement(fed.leafEcJwt);
			if (!decoded.ok) throw new Error(decoded.error.description);
			const submitted = await signEntityStatement(
				{
					...decoded.value.payload,
					aud: OP_ID,
					metadata: {
						openid_relying_party: { redirect_uris: ["https://rp.example.com/tailored"] },
					},
				},
				new SigningEntryFixture(fed.leafSigningKey),
			);
			let calls = 0;
			const options = {
				...fed.options,
				storage: cacheStorage(cache),
				entityConfigurationJwt: submitted,
				explicitRegistrationAudience: OP_ID,
				maxTotalFetches: 2,
				httpClient: (async (input, init) => {
					calls++;
					return fed.httpClient(input, init);
				}) as HttpClient,
			};
			const chains = await resolveTrustChains(LEAF_ID, fed.trustAnchors, options);
			t.equal(chains.chains.length, 1);
			t.equal(chains.chains[0]?.statements[0], submitted);
			t.equal(calls, 2, "only anchor EC and subordinate statement require HTTP");
			t.equal(await cache.get(key), fed.leafEcJwt);
			const ordinary = await resolveTrustChains(LEAF_ID, fed.trustAnchors, {
				...fed.options,
				storage: cacheStorage(cache),
			});
			t.equal(ordinary.chains[0]?.statements[0], fed.leafEcJwt);
		});

		test("keeps identity, fetch-budget, and cancellation checks for supplied ECs", async (t) => {
			const fed = await createMockFederation();
			let calls = 0;
			const httpClient: HttpClient = async (input, init) => {
				calls++;
				return fed.httpClient(input, init);
			};
			const wrong = await resolveTrustChains(OP_ID, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
				entityConfigurationJwt: fed.leafEcJwt,
			});
			t.equal(wrong.chains.length, 0);
			t.equal(calls, 0);
			const limited = await resolveTrustChains(LEAF_ID, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
				entityConfigurationJwt: fed.leafEcJwt,
				maxTotalFetches: 1,
			});
			t.equal(limited.chains.length, 0);
			t.true(limited.incomplete);
			t.equal(calls, 1);
			const controller = new AbortController();
			controller.abort();
			const cancelled = await resolveTrustChains(TA_ID, fed.trustAnchors, {
				engine: testEngine,
				httpClient,
				entityConfigurationJwt: fed.taEcJwt,
				signal: controller.signal,
			});
			t.equal(cancelled.chains.length, 0);
			t.true(cancelled.incomplete);
		});

		test("registration context keeps the signed request and ordinary chain restrictions", async (t) => {
			const fed = await createMockFederation();
			const evidence = [fed.leafEcJwt, fed.taSubStatementForLeaf, fed.taEcJwt];
			const decoded = decodeEntityStatement(fed.leafEcJwt);
			if (!decoded.ok) throw new Error(decoded.error.description);
			const submitted = await signEntityStatement(
				{ ...decoded.value.payload, aud: OP_ID },
				new SigningEntryFixture(fed.leafSigningKey),
				{ extraHeaders: { trust_chain: evidence } },
			);
			const ordinary = await validateTrustChain(
				[submitted, ...evidence.slice(1)],
				fed.trustAnchors,
				{ ...fed.options, explicitRegistrationAudience: OP_ID },
			);
			t.false(ordinary.valid, "the audience option alone does not permit nested headers");
			const registration = await validateTrustChain(evidence, fed.trustAnchors, {
				...fed.options,
				explicitRegistrationRequest: { jwt: submitted, audience: OP_ID },
			});
			t.true(registration.valid, JSON.stringify(registration.errors));
			if (registration.valid)
				t.deepEqual(registration.chain.statements[0]?.header.trust_chain, evidence);
			const wrongAudience = await validateTrustChain(evidence, fed.trustAnchors, {
				...fed.options,
				explicitRegistrationRequest: { jwt: submitted, audience: LEAF_ID },
			});
			t.false(wrongAudience.valid);
			t.true(
				(await validateTrustChain([fed.taEcJwt], fed.trustAnchors, fed.options)).valid,
				"ordinary direct-anchor validation remains available",
			);
			const anchor = decodeEntityStatement(fed.taEcJwt);
			if (!anchor.ok) throw new Error(anchor.error.description);
			const anchorRequest = await signEntityStatement(
				{ ...anchor.value.payload, aud: OP_ID, authority_hints: [TA_ID] },
				new SigningEntryFixture(fed.taSigningKey),
			);
			const repeatedAnchor = await validateTrustChain(
				[fed.taEcJwt, fed.taEcJwt],
				fed.trustAnchors,
				{
					engine: testEngine,
					explicitRegistrationRequest: { jwt: anchorRequest, audience: OP_ID },
				},
			);
			t.false(
				repeatedAnchor.valid,
				"a second EC cannot substitute for an Immediate Superior's statement",
			);
		});
	});

	module("core / Entity Statement NumericDates", () => {
		test("schemas and builders preserve finite fractional, zero, and negative dates", async (t) => {
			const { publicKey } = await generateSigningKey("ES256");
			for (const issuedAt of [-0.5, 0, 1500.25]) {
				const payload = CorePublic.buildEntityConfigurationPayload({
					entityId: LEAF_ID,
					metadata: { federation_entity: { organization_name: "NumericDate fixture" } },
					jwks: { keys: [publicKey] },
					authorityHints: [TA_ID],
					issuedAt,
					ttlSeconds: 2,
				});
				t.equal(payload.iat, issuedAt);
				t.equal(payload.exp, issuedAt + 2);
				t.true(CorePublic.EntityConfigurationSchema.safeParse(payload).success);
				t.true(
					CorePublic.validateEntityStatementTimeClaims(payload, {
						clock: { now: () => issuedAt + 0.25 },
						clockSkewSeconds: 0,
					}).ok,
				);
			}
			for (const value of [NaN, Infinity, -Infinity, "1500", null]) {
				t.false(
					CorePublic.validateEntityStatementTimeClaims(
						{ iat: value, exp: 2000 },
						{ clock: { now: () => 1500 } },
					).ok,
				);
				t.false(
					CorePublic.validateEntityStatementTimeClaims(
						{ iat: 1000, exp: value },
						{ clock: { now: () => 1500 } },
					).ok,
				);
			}
			t.false(
				CorePublic.validateEntityStatementTimeClaims(
					{ iat: 1500.5, exp: 1600 },
					{ clock: { now: () => 1500.25 }, clockSkewSeconds: 0 },
				).ok,
			);
			t.false(
				CorePublic.validateEntityStatementTimeClaims(
					{ iat: 1490, exp: 1500.25 },
					{ clock: { now: () => 1500.25 }, clockSkewSeconds: 0 },
				).ok,
			);
		});
		test("validates signed fractional and epoch-crossing chains and keeps their exact expiry", async (t) => {
			const fed = await createMockFederation();
			for (const iat of [-0.5, 0, 1500.25]) {
				const exp = iat + 2.5;
				const statements: string[] = [];
				for (const [jwt, key] of [
					[fed.leafEcJwt, fed.leafSigningKey],
					[fed.taSubStatementForLeaf, fed.taSigningKey],
					[fed.taEcJwt, fed.taSigningKey],
				] as const) {
					const parsed = decodeEntityStatement(jwt);
					if (!parsed.ok) throw new Error(parsed.error.description);
					const payload = { ...parsed.value.payload, iat, exp };
					t.true(CorePublic.EntityStatementPayloadSchema.safeParse(payload).success);
					t.false(
						CorePublic.EntityStatementPayloadSchema.safeParse({ ...payload, exp: iat }).success,
					);
					statements.push(await signEntityStatement(payload, new SigningEntryFixture(key)));
				}
				const result = await validateTrustChain(statements, fed.trustAnchors, {
					engine: testEngine,
					clock: { now: () => iat + 0.25 },
					clockSkewSeconds: 0,
				});
				t.true(result.valid, JSON.stringify(result.errors));
				if (result.valid) t.equal(result.chain.expiresAt, exp);
			}
		});
	});
};
