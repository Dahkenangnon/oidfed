import type { TrustMarkRecord } from "@oidfed/core";
import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import type { HandlerContext } from "../../../../packages/authority/src/endpoints/context.js";
import { createTrustMarkHandler } from "../../../../packages/authority/src/endpoints/trust-mark.js";
import { createTrustMarkListHandler } from "../../../../packages/authority/src/endpoints/trust-mark-list.js";
import { createTrustMarkStatusHandler } from "../../../../packages/authority/src/endpoints/trust-mark-status.js";
import { TrustAnchor } from "../../../../packages/authority/src/index.js";
import {
	createHistoricalKeysHandler,
	decodeEntityStatement,
	entityId,
	isOk,
	type JWK,
	JwtTyp,
	signEntityStatement,
	signTrustMarkDelegation,
	TrustMarkStatus,
	validateTrustMark,
	verifyHistoricalKeysResponse,
} from "../../../../packages/core/src/index.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import {
	FixtureCrypto,
	fixtureCryptoFromRead,
	fixtureHostConfig,
	fixtureSigner,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import {
	createAuthorityServer,
	createFederationSigningKey,
	createTestContext,
	ENTITY_ID,
	hostConfig,
	putTestMark,
} from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// endpoints/historical-keys
	// -------------------------------------------------------------------------
	module("authority / createHistoricalKeysHandler", () => {
		test("publishes revocation history after explicit recovery with a replacement", async (t) => {
			const { ctx, crypto } = await createTestContext();
			await crypto.keyring.revoke("federation", "test-key-1", "compromised");
			const handler = createHistoricalKeysHandler(ctx);
			t.equal((await handler(new Request(`${ENTITY_ID}/federation_historical_keys`))).status, 500);
			for (const kid of ["replacement", "spare"]) {
				const key = await generateSigningKey("ES256");
				await crypto.keyring.publish(
					"federation",
					fixtureSigner(createFederationSigningKey({ ...key.privateKey, kid })),
				);
			}
			await crypto.keyring.activate("federation", "replacement");
			const response = await handler(new Request(`${ENTITY_ID}/federation_historical_keys`));
			t.equal(response.status, 200);
			const keys = await crypto.keyring.entry("federation");
			t.equal(keys.signer.publicJwk.kid, "replacement");
			const verified = await verifyHistoricalKeysResponse(
				await response.text(),
				keys.publishedJwks,
				{ engine: testEngine, expectedIssuer: ENTITY_ID },
			);
			t.true(verified.ok);
			if (verified.ok) {
				t.equal(verified.value.keys.length, 1);
				t.equal(verified.value.keys[0]?.kid, "test-key-1");
				t.equal(verified.value.keys[0]?.revoked?.reason, "compromised");
			}
		});

		test("returns signed JWT with jwk-set+jwt content type", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createHistoricalKeysHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/federation_historical_keys"),
			);
			t.equal(res.status, 200);
			t.equal(res.headers.get("Content-Type"), "application/jwk-set+jwt");
		});

		test("response JWT includes kid header parameter", async (t) => {
			// §8.7.2 (lines 1138–1140): Historical Keys JWTs MUST include kid header.
			const { ctx } = await createTestContext();
			const handler = createHistoricalKeysHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/federation_historical_keys"),
			);
			t.equal(res.status, 200);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			const header = decoded.value.header as Record<string, unknown>;
			t.equal(typeof header.kid, "string");
			t.true((header.kid as string).length > 0);
		});

		test("excludes active, prepublished, and overlapping keys", async (t) => {
			const { ctx, crypto } = await createTestContext();
			for (const kid of ["published-key", "new-active-key"]) {
				const { privateKey } = await generateSigningKey("ES256");
				await crypto.keyring.publish(
					"federation",
					fixtureSigner(createFederationSigningKey({ ...privateKey, kid })),
				);
			}
			await crypto.keyring.activate("federation", "new-active-key");
			const response = await createHistoricalKeysHandler(ctx)(
				new Request(`${ENTITY_ID}/federation_historical_keys`),
			);
			t.equal(response.status, 200);
			const verified = await verifyHistoricalKeysResponse(
				await response.text(),
				(await crypto.keyring.entry("federation")).publishedJwks,
				{ engine: testEngine, expectedIssuer: "https://authority.example.com" },
			);
			t.true(verified.ok);
			if (verified.ok) t.deepEqual(verified.value.keys, []);
		});

		test("revoked keys have revoked metadata", async (t) => {
			const { ctx, crypto } = await createTestContext();
			const { privateKey: pk2 } = await generateSigningKey("ES256");
			await crypto.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey({ ...pk2, kid: "new-active" })),
			);
			await crypto.keyring.activate("federation", "new-active");
			await crypto.keyring.revoke("federation", "test-key-1", "keyCompromise");
			const handler = createHistoricalKeysHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/federation_historical_keys"),
			);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			const keys = (decoded.value.payload as Record<string, unknown>).keys as Array<
				Record<string, unknown>
			>;
			const revokedKey = keys.find((k) => k.kid === "test-key-1");
			t.ok(revokedKey);
			const revoked = revokedKey?.revoked as Record<string, unknown>;
			t.ok(revoked);
			t.true((revoked.revoked_at as number) > 0);
			t.equal(revoked.reason, "keyCompromise");
		});

		test("signs stable historical lifetimes with fresh response issuance times", async (t) => {
			const initial = await generateSigningKey("ES256");
			const next = await generateSigningKey("ES256");
			let nowMs = 1_000_250;
			const crypto = FixtureCrypto.fromJWK(
				{ ...initial.privateKey, kid: "old" },
				{ nowMs: () => nowMs },
			);
			const options = { clock: { now: () => nowMs / 1000 }, clockSkewSeconds: 0 };
			const { ctx } = await createTestContext({
				crypto,
				options: { ...options, engine: testEngine },
			});
			await crypto.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey({ ...next.privateKey, kid: "next" })),
			);
			await crypto.keyring.activate("federation", "next");
			const handler = createHistoricalKeysHandler(ctx);
			for (const time of [1_001_249, 1_001_250, 1_002_750]) {
				nowMs = time;
				if (time === 1001250) await crypto.keyring.retire("federation", "old");
				const response = await handler(new Request(`${ENTITY_ID}/federation_historical_keys`));
				const verified = await verifyHistoricalKeysResponse(
					await response.text(),
					(await crypto.keyring.entry("federation")).publishedJwks,
					{ engine: testEngine, expectedIssuer: "https://authority.example.com", ...options },
				);
				t.true(verified.ok);
				if (!verified.ok) continue;
				t.equal(verified.value.iat, time / 1000);
				if (time < 1_001_250) {
					t.deepEqual(verified.value.keys, []);
					continue;
				}
				t.equal(verified.value.keys.length, 1);
				const key = verified.value.keys[0]!;
				t.equal(key.kid, "old");
				t.strictEqual(key.iat, undefined);
				t.strictEqual(key.nbf, undefined);
				t.equal(key.exp, 1001.25);
				t.strictEqual(key.revoked, undefined);
				for (const field of ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]) t.false(field in key);
			}
		});

		test("revoked prepublished keys have no activation date", async (t) => {
			const { ctx, crypto } = await createTestContext();
			const { privateKey } = await generateSigningKey("ES256");
			await crypto.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey({ ...privateKey, kid: "published" })),
			);
			await crypto.keyring.revoke("federation", "published", "compromised");
			const response = await createHistoricalKeysHandler(ctx)(
				new Request(`${ENTITY_ID}/federation_historical_keys`),
			);
			const verified = await verifyHistoricalKeysResponse(
				await response.text(),
				(await crypto.keyring.entry("federation")).publishedJwks,
				{ engine: testEngine, expectedIssuer: "https://authority.example.com" },
			);
			t.true(verified.ok);
			if (!verified.ok) return;
			t.equal(verified.value.keys.length, 1);
			const key = verified.value.keys[0]!;
			t.equal(key.kid, "published");
			t.strictEqual(key.nbf, undefined);
			t.equal(key.exp, key.revoked?.revoked_at);
			t.false("d" in key);
		});

		test("preserves a custom provider's recorded future expiry", async (t) => {
			const { ctx, crypto, publicKey } = await createTestContext({
				options: { clock: { now: () => 1000.5 }, engine: testEngine },
			});
			const historical = { ...publicKey, kid: publicKey.kid!, iat: 900.25, exp: 2000.75 };
			const custom: HandlerContext["crypto"] = fixtureCryptoFromRead(
				() => crypto.keyring.entry("federation"),
				async () => [historical],
			);
			const response = await createHistoricalKeysHandler({ ...ctx, crypto: custom })(
				new Request(`${ENTITY_ID}/federation_historical_keys`),
			);
			const verified = await verifyHistoricalKeysResponse(
				await response.text(),
				(await crypto.keyring.entry("federation")).publishedJwks,
				{ expectedIssuer: "https://authority.example.com", ...ctx.options },
			);
			t.true(verified.ok);
			if (verified.ok) t.deepEqual<unknown>(verified.value.keys, [historical]);
		});

		test("includes security headers", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createHistoricalKeysHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/federation_historical_keys"),
			);
			t.equal(res.headers.get("Cache-Control"), "no-store");
			t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
		});

		test("returns 405 for POST", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createHistoricalKeysHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/federation_historical_keys", { method: "POST" }),
			);
			t.equal(res.status, 405);
		});
	});

	// -------------------------------------------------------------------------
	// endpoints/trust-mark-list
	// -------------------------------------------------------------------------
	{
		const TML_SUB1 = entityId("https://sub1.example.com");
		const TML_SUB2 = entityId("https://sub2.example.com");
		const TML_MARK_TYPE = "https://trust.example.com/mark-a";

		module("authority / createTrustMarkListHandler", () => {
			test("returns entity IDs of active trust marks", async (t) => {
				const { ctx } = await createTestContext();
				await putTestMark(ctx, {
					trustMarkType: TML_MARK_TYPE,
					subject: TML_SUB1,
					jwt: "jwt1",
					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				});
				await putTestMark(ctx, {
					trustMarkType: TML_MARK_TYPE,
					subject: TML_SUB2,
					jwt: "jwt2",
					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				});
				const handler = createTrustMarkListHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark_list?trust_mark_type=${encodeURIComponent(TML_MARK_TYPE)}`,
					),
				);
				t.equal(res.status, 200);
				t.equal(res.headers.get("Content-Type"), "application/json");
				const body = (await res.json()) as string[];
				t.true(body.includes(TML_SUB1));
				t.true(body.includes(TML_SUB2));
			});

			test("includes every eligible candidate instead of truncating at a batch size", async (t) => {
				const { ctx } = await createTestContext();
				for (let index = 0; index < 501; index += 1) {
					const subject = entityId(`https://subject-${String(index).padStart(3, "0")}.example.com`);
					await putTestMark(ctx, {
						trustMarkType: TML_MARK_TYPE,
						subject,
						jwt: `jwt-${index}`,
						issuedAt: index,
						active: true,
					});
				}
				const handler = createTrustMarkListHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark_list?trust_mark_type=${encodeURIComponent(TML_MARK_TYPE)}`,
					),
				);
				const body = (await res.json()) as string[];
				t.equal(body.length, 501);
			});

			test("storage snapshot failures do not become an empty successful listing", async (t) => {
				const { ctx, storage } = await createTestContext();
				storage.readSnapshot = async () => {
					throw new Error("Store unavailable");
				};
				const response = await createTrustMarkListHandler(ctx)(
					new Request(`${ENTITY_ID}/marks?trust_mark_type=${encodeURIComponent(TML_MARK_TYPE)}`),
				);
				t.equal(response.status, 500);
			});

			test("filters by sub", async (t) => {
				const { ctx } = await createTestContext();
				await putTestMark(ctx, {
					trustMarkType: TML_MARK_TYPE,
					subject: TML_SUB1,
					jwt: "jwt1",
					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				});
				await putTestMark(ctx, {
					trustMarkType: TML_MARK_TYPE,
					subject: TML_SUB2,
					jwt: "jwt2",
					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				});
				const handler = createTrustMarkListHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark_list?trust_mark_type=${encodeURIComponent(TML_MARK_TYPE)}&sub=${encodeURIComponent(TML_SUB1)}`,
					),
				);
				t.deepEqual(await res.json(), [TML_SUB1]);
			});

			test("ignores unknown query parameters on trust mark list", async (t) => {
				const { ctx } = await createTestContext();
				await putTestMark(ctx, {
					trustMarkType: TML_MARK_TYPE,
					subject: TML_SUB1,
					jwt: "jwt1",
					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				});
				const handler = createTrustMarkListHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark_list?trust_mark_type=${encodeURIComponent(TML_MARK_TYPE)}&unknown_param=ignored`,
					),
				);
				t.equal(res.status, 200);
				t.deepEqual(await res.json(), [TML_SUB1]);
			});

			test("excludes revoked trust marks", async (t) => {
				const { ctx, trustMark: trustMarks } = await createTestContext();
				await putTestMark(ctx, {
					trustMarkType: TML_MARK_TYPE,
					subject: TML_SUB1,
					jwt: "jwt1",
					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				});
				await putTestMark(ctx, {
					trustMarkType: TML_MARK_TYPE,
					subject: TML_SUB2,
					jwt: "jwt2",
					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				});
				await trustMarks.revoke(TML_MARK_TYPE, TML_SUB2, Math.floor(Date.now() / 1000));
				const handler = createTrustMarkListHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark_list?trust_mark_type=${encodeURIComponent(TML_MARK_TYPE)}`,
					),
				);
				t.deepEqual(await res.json(), [TML_SUB1]);
			});

			test("returns 400 when trust_mark_type is missing", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createTrustMarkListHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_trust_mark_list"),
				);
				t.equal(res.status, 400);
				t.equal(((await res.json()) as Record<string, string>).error, "invalid_request");
			});

			test("returns 501 when no trust mark store", async (t) => {
				const { ctx } = await createTestContext({
					storage: memoryStorage({ engine: testEngine }),
				});
				const handler = createTrustMarkListHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark_list?trust_mark_type=${encodeURIComponent(TML_MARK_TYPE)}`,
					),
				);
				t.equal(res.status, 501);
			});

			test("includes security headers", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createTrustMarkListHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark_list?trust_mark_type=${encodeURIComponent(TML_MARK_TYPE)}`,
					),
				);
				t.equal(res.headers.get("Cache-Control"), "no-store");
				t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
			});

			test("returns 400 for invalid sub parameter", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createTrustMarkListHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark_list?trust_mark_type=${encodeURIComponent(TML_MARK_TYPE)}&sub=not-a-valid-url`,
					),
				);
				t.equal(res.status, 400);
				t.equal(((await res.json()) as Record<string, string>).error, "invalid_request");
			});

			test("returns 405 for POST", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createTrustMarkListHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_trust_mark_list", {
						method: "POST",
					}),
				);
				t.equal(res.status, 405);
			});
		});
	}

	// -------------------------------------------------------------------------
	// endpoints/trust-mark-status
	// -------------------------------------------------------------------------
	{
		const TMS_SUB1 = entityId("https://sub1.example.com");
		const TMS_MARK_TYPE = "https://trust.example.com/mark-a";

		async function issueTrustMarkJwt(
			iss: string,
			sub: string,
			trustMarkType: string,
			signingKey: JWK,
			overrides?: Record<string, unknown>,
		): Promise<string> {
			const now = Math.floor(Date.now() / 1000);
			return signEntityStatement(
				{ iss, sub, trust_mark_type: trustMarkType, iat: now, exp: now + 3600, ...overrides },
				new SigningEntryFixture(signingKey),
				{ typ: JwtTyp.TrustMark },
			);
		}

		function storedStatusMark(jwt: string, active: boolean): TrustMarkRecord {
			const decoded = decodeEntityStatement(jwt);
			if (!decoded.ok) throw new Error(decoded.error.description);
			const { iat, exp } = decoded.value.payload;
			return {
				trustMarkType: TMS_MARK_TYPE,
				subject: TMS_SUB1,
				jwt,
				issuedAt: iat,
				...(exp === undefined ? {} : { expiresAt: exp }),
				active,
			};
		}

		function postRequest(body: string): Request {
			return createFederationRequest("https://authority.example.com/federation_trust_mark_status", {
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body,
			});
		}

		async function decodeStatusResponse(res: Response): Promise<{ status: string }> {
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			if (!isOk(decoded)) throw new Error("Failed to decode");
			return decoded.value.payload as unknown as { status: string };
		}

		module("authority / createTrustMarkStatusHandler", () => {
			test("returns status: active for active trust mark", async (t) => {
				const { ctx, signingKey, trustMark: trustMarks } = await createTestContext();
				const jwt = await issueTrustMarkJwt(ENTITY_ID, TMS_SUB1, TMS_MARK_TYPE, signingKey);
				await trustMarks.issue(storedStatusMark(jwt, true));
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(`trust_mark=${encodeURIComponent(jwt)}`));
				t.equal(res.status, 200);
				t.equal(res.headers.get("Content-Type"), "application/trust-mark-status-response+jwt");
				const payload = await decodeStatusResponse(res);
				t.equal(payload.status, TrustMarkStatus.Active);
			});

			test("ignores unknown form parameters on trust mark status", async (t) => {
				const { ctx, signingKey, trustMark: trustMarks } = await createTestContext();
				const jwt = await issueTrustMarkJwt(ENTITY_ID, TMS_SUB1, TMS_MARK_TYPE, signingKey);
				await trustMarks.issue(storedStatusMark(jwt, true));
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(
					postRequest(`trust_mark=${encodeURIComponent(jwt)}&unknown_param=ignored`),
				);
				t.equal(res.status, 200);
				t.equal((await decodeStatusResponse(res)).status, TrustMarkStatus.Active);
			});

			test("returns status: revoked for revoked trust mark", async (t) => {
				const { ctx, signingKey, trustMark: trustMarks } = await createTestContext();
				const jwt = await issueTrustMarkJwt(ENTITY_ID, TMS_SUB1, TMS_MARK_TYPE, signingKey);
				await trustMarks.issue(storedStatusMark(jwt, true));
				await trustMarks.revoke(TMS_MARK_TYPE, TMS_SUB1, Math.floor(Date.now() / 1000));
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(`trust_mark=${encodeURIComponent(jwt)}`));
				t.equal(res.status, 200);
				t.equal((await decodeStatusResponse(res)).status, TrustMarkStatus.Revoked);
			});

			test("keeps an older revoked JWT revoked after a new mark is issued", async (t) => {
				const { ctx, signingKey, trustMark: trustMarks } = await createTestContext();
				const first = await issueTrustMarkJwt(ENTITY_ID, TMS_SUB1, TMS_MARK_TYPE, signingKey, {
					jti: "first",
				});
				const second = await issueTrustMarkJwt(ENTITY_ID, TMS_SUB1, TMS_MARK_TYPE, signingKey, {
					jti: "second",
				});
				const now = Math.floor(Date.now() / 1000);
				await trustMarks.issue(storedStatusMark(first, true));
				await trustMarks.revoke(TMS_MARK_TYPE, TMS_SUB1, now);
				await trustMarks.issue(storedStatusMark(second, true));
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(`trust_mark=${encodeURIComponent(first)}`));
				t.equal((await decodeStatusResponse(res)).status, TrustMarkStatus.Revoked);
			});

			test("returns status: expired for expired trust mark", async (t) => {
				const { ctx, signingKey, trustMark: trustMarks } = await createTestContext();
				const now = Math.floor(Date.now() / 1000);
				const jwt = await issueTrustMarkJwt(ENTITY_ID, TMS_SUB1, TMS_MARK_TYPE, signingKey, {
					iat: now - 7200,
					exp: now - 3600,
				});
				await trustMarks.issue(storedStatusMark(jwt, true));
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(`trust_mark=${encodeURIComponent(jwt)}`));
				t.equal(res.status, 200);
				t.equal((await decodeStatusResponse(res)).status, TrustMarkStatus.Expired);
			});

			test("returns 404 for unknown trust mark", async (t) => {
				const { ctx, signingKey } = await createTestContext();
				const jwt = await issueTrustMarkJwt(ENTITY_ID, TMS_SUB1, TMS_MARK_TYPE, signingKey);
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(`trust_mark=${encodeURIComponent(jwt)}`));
				t.equal(res.status, 404);
			});

			test("returns 404 for wrong issuer", async (t) => {
				const { ctx, trustMark: trustMarks } = await createTestContext();
				const { privateKey: otherKey } = await generateSigningKey("ES256");
				const wrongIssuer = entityId("https://other-authority.example.com");
				const jwt = await issueTrustMarkJwt(wrongIssuer, TMS_SUB1, TMS_MARK_TYPE, otherKey);
				await trustMarks.issue(storedStatusMark(jwt, true));
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(`trust_mark=${encodeURIComponent(jwt)}`));
				t.equal(res.status, 404);
			});

			test("returns 400 for missing trust_mark body", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(""));
				t.equal(res.status, 400);
				t.equal(((await res.json()) as Record<string, string>).error, "invalid_request");
			});

			test("returns 405 for GET", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_trust_mark_status"),
				);
				t.equal(res.status, 405);
				t.equal(res.headers.get("Allow"), "POST");
			});

			test("returns expired before checking revocation status", async (t) => {
				const { ctx, signingKey, trustMark: trustMarks } = await createTestContext();
				const now = Math.floor(Date.now() / 1000);
				const jwt = await issueTrustMarkJwt(ENTITY_ID, TMS_SUB1, TMS_MARK_TYPE, signingKey, {
					iat: now - 7200,
					exp: now - 3600,
				});
				await trustMarks.issue(storedStatusMark(jwt, true));
				await trustMarks.revoke(TMS_MARK_TYPE, TMS_SUB1, Math.floor(Date.now() / 1000));
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(`trust_mark=${encodeURIComponent(jwt)}`));
				t.equal(res.status, 200);
				t.equal((await decodeStatusResponse(res)).status, TrustMarkStatus.Expired);
			});

			test("returns 404 for a tampered JWT that was never issued", async (t) => {
				const { ctx, signingKey, trustMark: trustMarks } = await createTestContext();
				const jwt = await issueTrustMarkJwt(ENTITY_ID, TMS_SUB1, TMS_MARK_TYPE, signingKey);
				await trustMarks.issue(storedStatusMark(jwt, true));
				const parts = jwt.split(".");
				const sig = parts[2] ?? "";
				const flipped = sig.charAt(0) === "A" ? "B" : "A";
				const tamperedJwt = `${parts[0]}.${parts[1]}.${flipped}${sig.slice(1)}`;
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(`trust_mark=${encodeURIComponent(tamperedJwt)}`));
				t.equal(res.status, 404);
			});

			test("returns 413 for body exceeding 64KB", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createTrustMarkStatusHandler(ctx);
				const oversized = "x".repeat(65 * 1024);
				const res = await handler(
					createFederationRequest("https://authority.example.com/federation_trust_mark_status", {
						method: "POST",
						headers: {
							"Content-Type": "application/x-www-form-urlencoded",
							"Content-Length": String(oversized.length),
						},
						body: oversized,
					}),
				);
				t.equal(res.status, 413);
			});

			test("returns not_found for an unissued custom Trust Mark type", async (t) => {
				const { ctx, signingKey } = await createTestContext();
				const now = Math.floor(Date.now() / 1000);
				const jwt = await signEntityStatement(
					{
						iss: ENTITY_ID,
						sub: TMS_SUB1,
						trust_mark_type: "not-a-url",
						iat: now,
						exp: now + 3600,
					},
					new SigningEntryFixture(signingKey),
					{ typ: JwtTyp.TrustMark },
				);
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(`trust_mark=${encodeURIComponent(jwt)}`));
				t.equal(res.status, 404);
				t.equal(((await res.json()) as { error: string }).error, "not_found");
			});

			test("returns expired for trust mark with exp: 0 (epoch)", async (t) => {
				const { ctx, signingKey, trustMark: trustMarks } = await createTestContext();
				const jwt = await issueTrustMarkJwt(ENTITY_ID, TMS_SUB1, TMS_MARK_TYPE, signingKey, {
					iat: 0,
					exp: 0,
				});
				await trustMarks.issue(storedStatusMark(jwt, true));
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(`trust_mark=${encodeURIComponent(jwt)}`));
				t.equal(res.status, 200);
				t.equal((await decodeStatusResponse(res)).status, TrustMarkStatus.Expired);
			});

			test("validates trust mark signed with retiring key as active", async (t) => {
				const { ctx, signingKey, trustMark: trustMarks, crypto } = await createTestContext();
				const jwt = await issueTrustMarkJwt(ENTITY_ID, TMS_SUB1, TMS_MARK_TYPE, signingKey);
				await trustMarks.issue(storedStatusMark(jwt, true));
				const { privateKey: newKey } = await generateSigningKey("ES256");
				await crypto.keyring.publish(
					"federation",
					fixtureSigner(createFederationSigningKey({ ...newKey, kid: "rotated-key-1" })),
				);
				await crypto.keyring.activate("federation", "rotated-key-1");
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(`trust_mark=${encodeURIComponent(jwt)}`));
				t.equal(res.status, 200);
				t.equal((await decodeStatusResponse(res)).status, TrustMarkStatus.Active);
			});

			test("returns invalid for trust mark signed with revoked key", async (t) => {
				const { ctx, signingKey, trustMark: trustMarks, crypto } = await createTestContext();
				const jwt = await issueTrustMarkJwt(ENTITY_ID, TMS_SUB1, TMS_MARK_TYPE, signingKey);
				await trustMarks.issue(storedStatusMark(jwt, true));
				const { privateKey: newKey } = await generateSigningKey("ES256");
				await crypto.keyring.publish(
					"federation",
					fixtureSigner(createFederationSigningKey({ ...newKey, kid: "new-key-1" })),
				);
				await crypto.keyring.activate("federation", "new-key-1");
				await crypto.keyring.revoke("federation", "test-key-1", "keyCompromise");
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(postRequest(`trust_mark=${encodeURIComponent(jwt)}`));
				t.equal(res.status, 200);
				t.equal((await decodeStatusResponse(res)).status, TrustMarkStatus.Invalid);
			});

			test("returns 501 when no trust mark store", async (t) => {
				const { ctx } = await createTestContext({
					storage: memoryStorage({ engine: testEngine }),
				});
				const handler = createTrustMarkStatusHandler(ctx);
				const res = await handler(
					createFederationRequest("https://authority.example.com/federation_trust_mark_status", {
						method: "POST",
						body: "trust_mark=foo",
					}),
				);
				t.equal(res.status, 501);
			});
		});
	}

	// -------------------------------------------------------------------------
	// endpoints/trust-mark
	// -------------------------------------------------------------------------
	{
		const TM_SUB1 = entityId("https://sub1.example.com");
		const TM_MARK_TYPE = "https://trust.example.com/mark-a";

		module("authority / createTrustMarkHandler (retrieval)", () => {
			test("returns existing active trust mark", async (t) => {
				const { ctx } = await createTestContext();
				const storedJwt = await putTestMark(ctx, {
					trustMarkType: TM_MARK_TYPE,
					subject: TM_SUB1,
					jwt: "existing.jwt.token",
					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				});
				const handler = createTrustMarkHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark?trust_mark_type=${encodeURIComponent(TM_MARK_TYPE)}&sub=${encodeURIComponent(TM_SUB1)}`,
					),
				);
				t.equal(res.status, 200);
				t.equal(res.headers.get("Content-Type"), "application/trust-mark+jwt");
				t.equal(await res.text(), storedJwt);
			});

			test("ignores unknown query parameters on trust mark retrieval", async (t) => {
				const { ctx } = await createTestContext();
				const storedJwt = await putTestMark(ctx, {
					trustMarkType: TM_MARK_TYPE,
					subject: TM_SUB1,
					jwt: "existing.jwt.token",
					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				});
				const handler = createTrustMarkHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark?trust_mark_type=${encodeURIComponent(TM_MARK_TYPE)}&sub=${encodeURIComponent(TM_SUB1)}&unknown_param=ignored`,
					),
				);
				t.equal(res.status, 200);
				t.equal(await res.text(), storedJwt);
			});

			test("returns 404 when trust mark is expired", async (t) => {
				const { ctx } = await createTestContext();
				const now = Math.floor(Date.now() / 1000);
				const _storedJwt = await putTestMark(ctx, {
					trustMarkType: TM_MARK_TYPE,
					subject: TM_SUB1,
					jwt: "expired.jwt.token",
					issuedAt: now - 7200,
					expiresAt: now - 3600,
					active: true,
				});
				const handler = createTrustMarkHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark?trust_mark_type=${encodeURIComponent(TM_MARK_TYPE)}&sub=${encodeURIComponent(TM_SUB1)}`,
					),
				);
				t.equal(res.status, 404);
			});

			test("returns 404 when entity does not have the trust mark", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createTrustMarkHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark?trust_mark_type=${encodeURIComponent(TM_MARK_TYPE)}&sub=${encodeURIComponent(TM_SUB1)}`,
					),
				);
				t.equal(res.status, 404);
				t.equal(((await res.json()) as Record<string, string>).error, "not_found");
			});

			test("returns 404 when trust mark is revoked", async (t) => {
				const { ctx, trustMark: trustMarks } = await createTestContext();
				const _storedJwt = await putTestMark(ctx, {
					trustMarkType: TM_MARK_TYPE,
					subject: TM_SUB1,
					jwt: "revoked.jwt.token",
					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				});
				await trustMarks.revoke(TM_MARK_TYPE, TM_SUB1, Math.floor(Date.now() / 1000));
				const handler = createTrustMarkHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark?trust_mark_type=${encodeURIComponent(TM_MARK_TYPE)}&sub=${encodeURIComponent(TM_SUB1)}`,
					),
				);
				t.equal(res.status, 404);
			});

			test("returns 400 for missing trust_mark_type", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createTrustMarkHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark?sub=${encodeURIComponent(TM_SUB1)}`,
					),
				);
				t.equal(res.status, 400);
			});

			test("returns 400 for missing sub", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createTrustMarkHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark?trust_mark_type=${encodeURIComponent(TM_MARK_TYPE)}`,
					),
				);
				t.equal(res.status, 400);
			});

			test("returns 501 when no trust mark store", async (t) => {
				const { ctx } = await createTestContext({
					storage: memoryStorage({ engine: testEngine }),
				});
				const handler = createTrustMarkHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_trust_mark?trust_mark_type=${encodeURIComponent(TM_MARK_TYPE)}&sub=${encodeURIComponent(TM_SUB1)}`,
					),
				);
				t.equal(res.status, 501);
			});

			test("returns 405 for POST", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createTrustMarkHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_trust_mark", { method: "POST" }),
				);
				t.equal(res.status, 405);
			});
		});

		module("authority / managed Trust Mark issuance", () => {
			test("issues a new trust mark", async (t) => {
				const { ctx } = await createTestContext({
					trustMarkIssuers: { [TM_MARK_TYPE]: [ENTITY_ID] },
				});
				const issuer = await TrustAnchor.create(fixtureHostConfig(hostConfig(ctx)));
				const jwt = await issuer.issueTrustMark(TM_SUB1, TM_MARK_TYPE);
				const decoded = decodeEntityStatement(jwt);
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const payload = decoded.value.payload as Record<string, unknown>;
				t.equal(payload.iss, ENTITY_ID);
				t.equal(payload.sub, TM_SUB1);
				t.equal(payload.trust_mark_type, TM_MARK_TYPE);
				t.equal(typeof payload.iat, "number");
				t.equal(typeof payload.exp, "number");
				t.equal((payload.exp as number) - (payload.iat as number), 86400);
			});

			test("respects custom trustMarkTtlSeconds", async (t) => {
				const { ctx } = await createTestContext({
					trustMarkIssuers: { [TM_MARK_TYPE]: [ENTITY_ID] },
					trustMarkTtlSeconds: 3600,
				});
				const issuer = await TrustAnchor.create(fixtureHostConfig(hostConfig(ctx)));
				const jwt = await issuer.issueTrustMark(TM_SUB1, TM_MARK_TYPE);
				const decoded = decodeEntityStatement(jwt);
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const payload = decoded.value.payload as Record<string, unknown>;
				t.equal((payload.exp as number) - (payload.iat as number), 3600);
			});

			test("returns existing active trust mark", async (t) => {
				const { ctx } = await createTestContext({
					trustMarkIssuers: { [TM_MARK_TYPE]: [ENTITY_ID] },
				});
				const storedJwt = await putTestMark(ctx, {
					trustMarkType: TM_MARK_TYPE,
					subject: TM_SUB1,
					jwt: "existing.jwt.token",
					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				});
				const issuer = await TrustAnchor.create(fixtureHostConfig(hostConfig(ctx)));
				const jwt = await issuer.issueTrustMark(TM_SUB1, TM_MARK_TYPE);
				t.equal(jwt, storedJwt);
			});

			test("rejects when authority is not in the authorized issuers list", async (t) => {
				const otherAuthority = entityId("https://other-authority.example.com");
				const { ctx } = await createTestContext({
					trustMarkIssuers: { [TM_MARK_TYPE]: [otherAuthority] },
				});
				const issuer = await TrustAnchor.create(fixtureHostConfig(hostConfig(ctx)));
				await t.rejects(issuer.issueTrustMark(TM_SUB1, TM_MARK_TYPE), /not authorized/);
			});

			test("allows issuance when trust mark type is not in issuers map", async (t) => {
				const { ctx } = await createTestContext({
					trustMarkIssuers: { "https://other.example.com/mark": [ENTITY_ID] },
				});
				const issuer = await TrustAnchor.create(fixtureHostConfig(hostConfig(ctx)));
				t.true(decodeEntityStatement(await issuer.issueTrustMark(TM_SUB1, TM_MARK_TYPE)).ok);
			});

			test("embeds delegation when trustMarkDelegations is configured for the type", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const delegationJwt = await signTrustMarkDelegation({
					issuer: "https://owner.example.com",
					subject: ENTITY_ID,
					trustMarkType: TM_MARK_TYPE,
					signer: new SigningEntryFixture(ownerKeys.privateKey),
				});
				const { ctx } = await createTestContext({
					trustMarkIssuers: { [TM_MARK_TYPE]: [ENTITY_ID] },
					trustMarkDelegations: { [TM_MARK_TYPE]: delegationJwt },
					trustMarkOwners: {
						[TM_MARK_TYPE]: {
							sub: "https://owner.example.com",
							jwks: { keys: [ownerKeys.publicKey] },
						},
					},
				});
				const issuer = await TrustAnchor.create(fixtureHostConfig(hostConfig(ctx)));
				const jwt = await issuer.issueTrustMark(TM_SUB1, TM_MARK_TYPE);
				const decoded = decodeEntityStatement(jwt);
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				t.equal((decoded.value.payload as Record<string, unknown>).delegation, delegationJwt);
			});

			test("does NOT embed delegation when trustMarkDelegations is not configured", async (t) => {
				const { ctx } = await createTestContext({
					trustMarkIssuers: { [TM_MARK_TYPE]: [ENTITY_ID] },
				});
				const issuer = await TrustAnchor.create(fixtureHostConfig(hostConfig(ctx)));
				const jwt = await issuer.issueTrustMark(TM_SUB1, TM_MARK_TYPE);
				const decoded = decodeEntityStatement(jwt);
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				t.equal((decoded.value.payload as Record<string, unknown>).delegation, undefined);
			});

			test("issued trust mark with delegation passes validateTrustMark", async (t) => {
				const ownerKeys = await generateSigningKey("ES256");
				const delegationJwt = await signTrustMarkDelegation({
					issuer: "https://owner.example.com",
					subject: ENTITY_ID,
					trustMarkType: TM_MARK_TYPE,
					signer: new SigningEntryFixture(ownerKeys.privateKey),
				});
				const { ctx, publicKey } = await createTestContext({
					trustMarkIssuers: { [TM_MARK_TYPE]: [ENTITY_ID] },
					trustMarkDelegations: { [TM_MARK_TYPE]: delegationJwt },
					trustMarkOwners: {
						[TM_MARK_TYPE]: {
							sub: "https://owner.example.com",
							jwks: { keys: [ownerKeys.publicKey] },
						},
					},
				});
				const issuer = await TrustAnchor.create(fixtureHostConfig(hostConfig(ctx)));
				const jwt = await issuer.issueTrustMark(TM_SUB1, TM_MARK_TYPE);
				const result = await validateTrustMark(
					jwt,
					{ [TM_MARK_TYPE]: [ENTITY_ID] },
					{ keys: [publicKey] },
					{
						engine: testEngine,
						expectedSubject: TM_SUB1,
						trustMarkOwners: {
							[TM_MARK_TYPE]: {
								sub: "https://owner.example.com",
								jwks: { keys: [ownerKeys.publicKey] },
							},
						},
					},
				);
				t.true(isOk(result));
				if (isOk(result)) {
					t.ok(result.value.delegation);
					t.equal(result.value.delegation?.issuer, "https://owner.example.com");
					t.equal(result.value.delegation?.subject, ENTITY_ID);
				}
			});

			test("issueTrustMarkDelegation() server method returns valid delegation JWT", async (t) => {
				const keys = await generateSigningKey("ES256");
				const signingKey = { ...keys.privateKey, kid: "delegation-key-1" };
				const crypto = new FixtureCrypto(createFederationSigningKey(signingKey));
				const server = await createAuthorityServer({
					entityId: entityId("https://owner.example.com"),
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://owner.example.com/federation_fetch",
							federation_list_endpoint: "https://owner.example.com/federation_list",
						},
					},
					storage: memoryStorage({ engine: testEngine }),
					crypto,
				});
				const delegationJwt = await (await server).issueTrustMarkDelegation(
					"https://issuer.example.com",
					"https://example.com/tm",
				);
				const decoded = decodeEntityStatement(delegationJwt);
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				t.equal(decoded.value.header.typ, JwtTyp.TrustMarkDelegation);
				const payload = decoded.value.payload as Record<string, unknown>;
				t.equal(payload.iss, "https://owner.example.com");
				t.equal(payload.sub, "https://issuer.example.com");
				t.equal(payload.trust_mark_type, "https://example.com/tm");
			});
		});
	}
};
