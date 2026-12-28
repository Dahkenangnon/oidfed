import type {
	SubordinateRecord,
	SubordinateStore,
	TrustMarkRecord,
	TrustMarkStore,
} from "@oidfed/core";
import { sanitizeSubordinateMetadata } from "@oidfed/core";
import type QUnit from "qunit";
import * as AuthorityPublic from "../../../../packages/authority/src/index.js";
import { TrustAnchor } from "../../../../packages/authority/src/index.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	EntityType,
	entityId,
	verifyEntityStatement,
} from "../../../../packages/core/src/index.js";
import { memoryStorage, storedTrustMarkToken } from "../../../storage-fixtures.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	fixtureSigner,
	generateSigningKey,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { createFederationSigningKey, ENTITY_ID, testPublicJwk } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("authority / public root exports", () => {
		test("keeps shared utilities in Core", async (t) => {
			t.false("sanitizeSubordinateMetadata" in AuthorityPublic);
			t.false("rotateKey" in AuthorityPublic);
			t.false("rotateKeyCompromise" in AuthorityPublic);
			t.false("AuthorityClientKeyProvider" in AuthorityPublic);

			const sanitized = sanitizeSubordinateMetadata({
				federation_entity: {
					organization_name: "Example Leaf",
					federation_fetch_endpoint: "https://leaf.example.com/federation_fetch",
				},
			});
			t.deepEqual(sanitized, {
				federation_entity: {
					organization_name: "Example Leaf",
				},
			});

			const { privateKey } = await generateSigningKey("ES256");
			const { privateKey: nextKey } = await generateSigningKey("ES256");
			const crypto = new FixtureCrypto(
				createFederationSigningKey({ ...privateKey, kid: "authority-key-1" }),
			);
			const ta = await AuthorityPublic.TrustAnchor.create(
				fixtureHostConfig({
					entityId: ENTITY_ID,
					crypto,
					storage: memoryStorage({ engine: testEngine }),
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${ENTITY_ID}/federation_fetch`,
							federation_list_endpoint: `${ENTITY_ID}/federation_list`,
						},
					},
				}),
			);

			t.false("rotateSigningKey" in ta);
			await crypto.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey({ ...nextKey, kid: "authority-key-2" })),
			);
			await crypto.keyring.activate("federation", "authority-key-2");
			const rotated = await crypto.keyring.entry("federation");
			t.equal(rotated.signer.publicJwk.kid, "authority-key-2");
		});
	});

	// -------------------------------------------------------------------------
	// handler — compose
	// -------------------------------------------------------------------------

	// -------------------------------------------------------------------------
	// storage/memory-subordinate-store
	// -------------------------------------------------------------------------
	{
		const SUB1 = entityId("https://sub1.example.com");
		const SUB2 = entityId("https://sub2.example.com");
		const SUB3 = entityId("https://sub3.example.com");

		function makeSubRecord(
			id: ReturnType<typeof entityId>,
			overrides?: Partial<SubordinateRecord>,
		): SubordinateRecord {
			const now = Math.floor(Date.now() / 1000);
			return {
				entityId: id,
				jwks: { keys: [testPublicJwk()] },
				createdAt: now,
				updatedAt: now,
				...overrides,
			};
		}

		module("authority / SubordinateStore", (hooks) => {
			let store: SubordinateStore;
			hooks.beforeEach(() => {
				store = memoryStorage({ engine: testEngine }).subordinate;
			});

			module("add & get", () => {
				test("adds and retrieves a record", async (t) => {
					const record = makeSubRecord(SUB1);
					await store.register(record);
					const result = await store.fetch(SUB1);
					t.deepEqual(result, record);
				});

				test("returns undefined for unknown entity", async (t) => {
					const result = await store.fetch(SUB1);
					t.equal(result, undefined);
				});

				test("rejects duplicate entityId", async (t) => {
					await store.register(makeSubRecord(SUB1));
					try {
						await store.register(makeSubRecord(SUB1));
						t.ok(false, "should have thrown");
					} catch (e) {
						t.true((e as Error).message.includes("already exists"));
					}
				});
			});

			module("list", () => {
				test("returns ListPage with all records when no filter", async (t) => {
					await store.register(makeSubRecord(SUB1));
					await store.register(makeSubRecord(SUB2));
					const page = await store.list();
					t.equal(page.items.length, 2);
					t.equal(page.nextCursor, undefined);
				});

				test("returns empty ListPage for empty store", async (t) => {
					const page = await store.list();
					t.deepEqual(page.items, []);
					t.equal(page.nextCursor, undefined);
				});

				test("filters by entityType", async (t) => {
					await store.register(makeSubRecord(SUB1, { entityTypes: [EntityType.OpenIDProvider] }));
					await store.register(
						makeSubRecord(SUB2, { entityTypes: [EntityType.OpenIDRelyingParty] }),
					);
					const page = await store.list({ entityTypes: [EntityType.OpenIDProvider] });
					t.equal(page.items.length, 1);
					t.equal(page.items[0]!.entityId, SUB1);
				});

				test("matches only explicit classifications when filtering by intermediate", async (t) => {
					await store.register(makeSubRecord(SUB1, { isIntermediate: true }));
					await store.register(makeSubRecord(SUB2, { isIntermediate: false }));
					await store.register(makeSubRecord(SUB3));
					const all = await store.list();
					const intermediates = await store.list({ intermediate: true });
					const nonIntermediates = await store.list({ intermediate: false });
					t.deepEqual(
						all.items.map((record) => record.entityId),
						[SUB1, SUB2, SUB3],
					);
					t.deepEqual(
						intermediates.items.map((record) => record.entityId),
						[SUB1],
					);
					t.deepEqual(
						nonIntermediates.items.map((record) => record.entityId),
						[SUB2],
					);
				});

				test("orders results by entityId ascending (lex)", async (t) => {
					const upperPath = entityId("https://sort.example.com/Z");
					const lowerPath = entityId("https://sort.example.com/a");
					await store.register(makeSubRecord(lowerPath));
					await store.register(makeSubRecord(upperPath));
					await store.register(makeSubRecord(SUB1));
					const page = await store.list();
					const ids = page.items.map((r) => r.entityId);
					const sorted = [...ids].sort();
					t.deepEqual(ids, sorted);
				});

				test("pagination: limit slices the result set", async (t) => {
					await store.register(makeSubRecord(SUB1));
					await store.register(makeSubRecord(SUB2));
					await store.register(makeSubRecord(SUB3));
					const page = await store.list(undefined, { limit: 2 });
					t.equal(page.items.length, 2);
					t.ok(page.nextCursor, "nextCursor present when more records remain");
				});

				test("pagination: nextCursor is the next entityId past the page", async (t) => {
					await store.register(makeSubRecord(SUB1));
					await store.register(makeSubRecord(SUB2));
					await store.register(makeSubRecord(SUB3));
					const sorted = [SUB1, SUB2, SUB3].sort();
					const page = await store.list(undefined, { limit: 2 });
					t.equal(page.items[0]!.entityId, sorted[0]);
					t.equal(page.items[1]!.entityId, sorted[1]);
					t.equal(page.nextCursor, sorted[2]);
				});

				test("pagination: passing cursor resumes from that entityId (inclusive)", async (t) => {
					await store.register(makeSubRecord(SUB1));
					await store.register(makeSubRecord(SUB2));
					await store.register(makeSubRecord(SUB3));
					const sorted = [SUB1, SUB2, SUB3].sort();
					const page = await store.list(undefined, { cursor: sorted[1], limit: 5 });
					t.equal(page.items.length, 2);
					t.equal(page.items[0]!.entityId, sorted[1]);
					t.equal(page.items[1]!.entityId, sorted[2]);
					t.equal(page.nextCursor, undefined);
				});

				test("pagination: nextCursor absent when results fit", async (t) => {
					await store.register(makeSubRecord(SUB1));
					const page = await store.list(undefined, { limit: 10 });
					t.equal(page.items.length, 1);
					t.equal(page.nextCursor, undefined);
				});

				test("updatedAfter filters out older records", async (t) => {
					await store.register(makeSubRecord(SUB1, { updatedAt: 1_000 }));
					await store.register(makeSubRecord(SUB2, { updatedAt: 2_000 }));
					await store.register(makeSubRecord(SUB3, { updatedAt: 3_000 }));
					const page = await store.list(undefined, { updatedAfter: 1_500 });
					t.equal(page.items.length, 2);
					t.true(page.items.every((r) => r.updatedAt >= 1_500));
				});

				test("updatedBefore filters out newer records", async (t) => {
					await store.register(makeSubRecord(SUB1, { updatedAt: 1_000 }));
					await store.register(makeSubRecord(SUB2, { updatedAt: 2_000 }));
					await store.register(makeSubRecord(SUB3, { updatedAt: 3_000 }));
					const page = await store.list(undefined, { updatedBefore: 2_500 });
					t.equal(page.items.length, 2);
					t.true(page.items.every((r) => r.updatedAt <= 2_500));
				});

				test("ordering is consistent across paginated calls (windowed concat)", async (t) => {
					await store.register(makeSubRecord(SUB1));
					await store.register(makeSubRecord(SUB2));
					await store.register(makeSubRecord(SUB3));
					const all = (await store.list()).items.map((r) => r.entityId);
					const page1 = await store.list(undefined, { limit: 1 });
					const page2 = await store.list(undefined, {
						limit: 1,
						cursor: page1.nextCursor,
					});
					const page3 = await store.list(undefined, {
						limit: 1,
						cursor: page2.nextCursor,
					});
					t.deepEqual(
						[...page1.items, ...page2.items, ...page3.items].map((r) => r.entityId),
						all,
					);
				});
			});

			module("update", () => {
				test("updates a record", async (t) => {
					await store.register(makeSubRecord(SUB1));
					await store.update(SUB1, { isIntermediate: true }, Math.floor(Date.now() / 1000));
					const result = await store.fetch(SUB1);
					t.equal(result?.isIntermediate, true);
				});

				test("rejects attempts to replace entityId on update", async (t) => {
					await store.register(makeSubRecord(SUB1));
					await t.rejects(
						store.update(
							SUB1,
							{ entityId: SUB2 } as Partial<SubordinateRecord>,
							Math.floor(Date.now() / 1000),
						),
						/Invalid Subordinate Statement update/,
					);
					const result = await store.fetch(SUB1);
					t.equal(result?.entityId, SUB1);
				});

				test("updates updatedAt timestamp", async (t) => {
					const original = makeSubRecord(SUB1, { updatedAt: 1_000 });
					await store.register(original);
					await store.update(SUB1, { isIntermediate: true }, Math.floor(Date.now() / 1000));
					const result = await store.fetch(SUB1);
					t.true((result?.updatedAt ?? 0) > original.updatedAt);
				});

				test("throws for unknown entity", async (t) => {
					try {
						await store.update(SUB1, { isIntermediate: true }, Math.floor(Date.now() / 1000));
						t.ok(false, "should have thrown");
					} catch (e) {
						t.true((e as Error).message.includes("not found"));
					}
				});
			});

			module("remove", () => {
				test("removes a record", async (t) => {
					await store.register(makeSubRecord(SUB1));
					await store.remove(SUB1);
					const result = await store.fetch(SUB1);
					t.equal(result, undefined);
				});

				test("throws for unknown entity", async (t) => {
					try {
						await store.remove(SUB1);
						t.ok(false, "should have thrown");
					} catch (e) {
						t.true((e as Error).message.includes("not found"));
					}
				});
			});

			module("update timestamps NumericDate", () => {
				test("update() writes updatedAt as NumericDate (seconds) using the supplied NumericDate", async (t) => {
					const fixedClock = { now: () => 1_700_000_000 };
					const store = memoryStorage({ engine: testEngine, clock: fixedClock }).subordinate;
					await store.register(makeSubRecord(SUB1));
					await store.update(SUB1, { isIntermediate: true }, fixedClock.now());
					const updated = await store.fetch(SUB1);
					t.equal(updated?.updatedAt, 1_700_000_000);
				});

				test("update() writes updatedAt using the caller’s current NumericDate", async (t) => {
					const store = memoryStorage({ engine: testEngine }).subordinate;
					await store.register(makeSubRecord(SUB1));
					const before = Math.floor(Date.now() / 1000);
					await store.update(SUB1, { isIntermediate: true }, Math.floor(Date.now() / 1000));
					const after = Math.floor(Date.now() / 1000);
					const updated = await store.fetch(SUB1);
					t.ok(updated, "record present");
					if (updated) {
						t.ok(
							updated.updatedAt >= before - 1 && updated.updatedAt <= after + 1,
							`updatedAt=${updated.updatedAt} not in [${before - 1}, ${after + 1}]`,
						);
					}
				});
			});
		});
	}

	// -------------------------------------------------------------------------
	// storage/memory-trust-mark-store
	// -------------------------------------------------------------------------
	{
		const TM_SUB1 = entityId("https://sub1.example.com");
		const TM_SUB2 = entityId("https://sub2.example.com");
		const TYPE_A = "https://trust.example.com/mark-a";
		const TYPE_B = "https://trust.example.com/mark-b";

		function makeTmRecord(
			type: string,
			subject: ReturnType<typeof entityId>,
			overrides?: Partial<TrustMarkRecord>,
		): TrustMarkRecord {
			const { jwt: variant, ...fields } = overrides ?? {};
			const record = { trustMarkType: type, subject, issuedAt: 0, active: true, ...fields };
			return { ...record, jwt: storedTrustMarkToken(record, undefined, variant) };
		}

		module("authority / TrustMarkStore", (hooks) => {
			let store: TrustMarkStore;
			hooks.beforeEach(() => {
				store = memoryStorage({ engine: testEngine, trustMarks: true }).trustMark!;
			});

			module("issue and lookup", () => {
				test("issues and retrieves a trust mark", async (t) => {
					const record = makeTmRecord(TYPE_A, TM_SUB1);
					await store.issue(record);
					const result = await store.valid(TYPE_A, TM_SUB1, record.issuedAt);
					t.deepEqual(result, record);
				});

				test("returns undefined for unknown trust mark", async (t) => {
					const result = await store.valid(TYPE_A, TM_SUB1, 0);
					t.equal(result, undefined);
				});

				test("preserves exact JWT history across re-issue", async (t) => {
					const first = makeTmRecord(TYPE_A, TM_SUB1, { jwt: "first.jwt", issuedAt: 1 });
					const second = makeTmRecord(TYPE_A, TM_SUB1, { jwt: "second.jwt", issuedAt: 2 });
					await store.issue(first);
					await store.revoke(TYPE_A, TM_SUB1, 2);
					await store.issue(second);
					t.deepEqual(await store.status(first.jwt), {
						...first,
						active: false,
						revokedAt: 2,
					});
					t.deepEqual(await store.status(second.jwt), second);
				});

				test("selects deterministically when issue times are equal", async (t) => {
					const a = makeTmRecord(TYPE_A, TM_SUB1, { jwt: "first", issuedAt: 1 });
					const b = makeTmRecord(TYPE_A, TM_SUB1, { jwt: "second", issuedAt: 1 });
					await store.issue(a);
					await store.issue(b);
					t.equal((await store.valid(TYPE_A, TM_SUB1, 1))?.jwt, [a.jwt, b.jwt].sort().at(-1));
				});
			});

			module("listSubjects", () => {
				test("lists records by type", async (t) => {
					await store.issue(makeTmRecord(TYPE_A, TM_SUB1));
					await store.issue(makeTmRecord(TYPE_A, TM_SUB2));
					await store.issue(makeTmRecord(TYPE_B, TM_SUB1));
					const result = await store.listSubjects(TYPE_A, 0, { limit: 100 });
					t.equal(result.items.length, 2);
				});

				test("filters by sub", async (t) => {
					await store.issue(makeTmRecord(TYPE_A, TM_SUB1));
					await store.issue(makeTmRecord(TYPE_A, TM_SUB2));
					const result = await store.listSubjects(TYPE_A, 0, {
						subject: TM_SUB1,
						limit: 100,
					});
					t.equal(result.items.length, 1);
					t.equal(result.items[0]!.subject, TM_SUB1);
				});

				test("paginates with cursor and limit", async (t) => {
					for (let i = 0; i < 5; i++) {
						await store.issue(makeTmRecord(TYPE_A, entityId(`https://sub${i}.example.com`)));
					}
					const page1 = await store.listSubjects(TYPE_A, 0, { limit: 2 });
					t.equal(page1.items.length, 2);
					t.ok(page1.nextCursor !== undefined);

					const page2 = await store.listSubjects(TYPE_A, 0, {
						limit: 2,
						cursor: page1.nextCursor!,
					});
					t.equal(page2.items.length, 2);
					t.ok(page2.nextCursor !== undefined);

					const page3 = await store.listSubjects(TYPE_A, 0, {
						limit: 2,
						cursor: page2.nextCursor!,
					});
					t.equal(page3.items.length, 1);
					t.equal(page3.nextCursor, undefined);
				});

				test("returns empty for unknown type", async (t) => {
					const result = await store.listSubjects("https://unknown.example.com/mark", 0, {
						limit: 100,
					});
					t.deepEqual(result.items, []);
				});

				test("excludes expired records at the validity boundary", async (t) => {
					await store.issue(makeTmRecord(TYPE_A, TM_SUB1, { expiresAt: 10 }));
					const result = await store.listSubjects(TYPE_A, 10, { limit: 100 });
					t.deepEqual(result.items, []);
				});
			});

			module("revoke", () => {
				test("sets active to false", async (t) => {
					const record = makeTmRecord(TYPE_A, TM_SUB1);
					await store.issue(record);
					await store.revoke(TYPE_A, TM_SUB1, record.issuedAt + 1);
					const result = await store.status(record.jwt);
					t.equal(result?.active, false);
					t.equal(result?.revokedAt, record.issuedAt + 1);
				});

				test("throws for unknown trust mark", async (t) => {
					try {
						await store.revoke(TYPE_A, TM_SUB1, 1);
						t.ok(false, "should have thrown");
					} catch (e) {
						t.true((e as Error).message.includes("not found"));
					}
				});
			});

			module("validity", () => {
				test("returns true for active trust mark", async (t) => {
					await store.issue(makeTmRecord(TYPE_A, TM_SUB1));
					t.equal(await store.hasAny(TM_SUB1, 0), true);
				});

				test("returns false for revoked trust mark", async (t) => {
					await store.issue(makeTmRecord(TYPE_A, TM_SUB1));
					await store.revoke(TYPE_A, TM_SUB1, 1);
					t.equal(await store.hasAny(TM_SUB1, 1), false);
				});

				test("returns false for nonexistent trust mark", async (t) => {
					t.equal(await store.hasAny(TM_SUB1, 0), false);
				});
			});
		});
	}

	module("authority / ReturnType<typeof memoryStorage>", () => {
		const id = entityId("https://transaction.example.com");
		const record = (): SubordinateRecord => ({
			entityId: id,
			jwks: { keys: [testPublicJwk("transaction-key-1")] },
			metadata: { openid_relying_party: { client_name: "original" } },
			createdAt: 1,
			updatedAt: 1,
		});

		test("provides replay and cache while keeping trust marks opt-in", (t) => {
			const basic = memoryStorage({ engine: testEngine });
			t.ok(basic.replay);
			t.ok(basic.cache);
			t.equal(basic.trustMark, undefined);
			t.ok(memoryStorage({ engine: testEngine, trustMarks: true }).trustMark);
		});

		test("uses one NumericDate clock for records, replay, and cache", async (t) => {
			let now = 100;
			const storage = memoryStorage({ engine: testEngine, clock: { now: () => now } });
			await storage.subordinate.register(record());
			await storage.subordinate.update(id, { metadata: record().metadata }, now);
			t.equal((await storage.subordinate.fetch(id))?.updatedAt, 100);

			await storage.cache.set("clock", "value", 10);
			t.true(
				await storage.replay.useJti({
					issuer: "issuer",
					audience: "audience",
					jti: "jti",
					expiresAt: 110,
				}),
			);
			now = 110;
			t.equal(await storage.cache.get("clock"), undefined);
			t.true(
				await storage.replay.useJti({
					issuer: "issuer",
					audience: "audience",
					jti: "jti",
					expiresAt: 120,
				}),
			);
		});

		test("commits all writes after a successful transaction", async (t) => {
			const storage = memoryStorage({ engine: testEngine });
			await storage.transaction(async (tx) => {
				await tx.subordinate.register(record());
			});
			t.ok(await storage.subordinate.fetch(id));
		});

		test("rolls back every repository when a transaction fails", async (t) => {
			const storage = memoryStorage({ engine: testEngine, trustMarks: true });
			const mark: TrustMarkRecord = {
				trustMarkType: "https://trust.example.com/transaction-mark",
				subject: id,
				jwt: "transaction.jwt",
				issuedAt: 1,
				active: true,
			};
			try {
				await storage.transaction(async (tx) => {
					await tx.subordinate.register(record());
					CorePublic.assertStorageView(tx, ["trustMark:write"], "Test mark issuance");
					await tx.trustMark.issue(mark);
					throw new Error("rollback");
				});
			} catch {
				// Expected.
			}
			t.equal(await storage.subordinate.fetch(id), undefined);
			t.equal(await storage.trustMark?.status(mark.jwt), undefined);
		});

		test("serializes concurrent transactions", async (t) => {
			const storage = memoryStorage({ engine: testEngine });
			let releaseFirst!: () => void;
			let notifyFirst!: () => void;
			const firstEntered = new Promise<void>((resolve) => {
				notifyFirst = resolve;
			});
			const release = new Promise<void>((resolve) => {
				releaseFirst = resolve;
			});

			const first = storage.transaction(async (tx) => {
				await tx.subordinate.register(record());
				notifyFirst();
				await release;
			});
			await firstEntered;

			let secondEntered = false;
			const second = storage.transaction(async (tx) => {
				secondEntered = true;
				t.ok(await tx.subordinate.fetch(id));
			});
			await Promise.resolve();
			t.false(secondEntered);

			releaseFirst();
			await Promise.all([first, second]);
			t.true(secondEntered);
		});

		test("returns detached records that cannot mutate persisted state", async (t) => {
			const storage = memoryStorage({ engine: testEngine });
			await storage.subordinate.register(record());
			const loaded = await storage.subordinate.fetch(id);
			const metadata = loaded?.metadata as { openid_relying_party: { client_name: string } };
			metadata.openid_relying_party.client_name = "mutated";
			const reloaded = await storage.subordinate.fetch(id);
			t.ok(reloaded, "persisted record is present");
			if (!reloaded) return;
			t.equal(
				(reloaded.metadata as { openid_relying_party: { client_name: string } })
					.openid_relying_party.client_name,
				"original",
			);
		});
	});

	// -------------------------------------------------------------------------
	// keys/rotation
	// -------------------------------------------------------------------------
	module("authority / provider-owned key rollover", (hooks) => {
		let crypto: FixtureCrypto;
		let nowMs: number;

		hooks.beforeEach(async () => {
			nowMs = 1_000_000;
			const { privateKey } = await generateSigningKey("ES256");
			crypto = new FixtureCrypto(createFederationSigningKey({ ...privateKey, kid: "old-key" }), {
				nowMs: () => nowMs,
			});
		});

		test("published configurations follow propagation, switch, and retirement boundaries", async (t) => {
			const authority = await TrustAnchor.create(
				fixtureHostConfig({
					entityId: ENTITY_ID,
					crypto,
					storage: memoryStorage({ engine: testEngine }),
					options: { clock: { now: () => Math.floor(nowMs / 1000) } },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${ENTITY_ID}/fetch`,
							federation_list_endpoint: `${ENTITY_ID}/list`,
						},
					},
				}),
			);
			const original = await crypto.keyring.entry("federation");
			const { privateKey } = await generateSigningKey("ES256");
			await crypto.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey({ ...privateKey, kid: "next-key" })),
			);
			const published = await verifyEntityStatement(
				await authority.getEntityConfiguration(),
				original.publishedJwks,
				{ engine: testEngine, clock: { now: () => Math.floor(nowMs / 1000) } },
			);
			t.true(published.ok);
			if (!published.ok) return;
			const learned = published.value.payload.jwks;
			t.ok(learned);
			if (!learned) return;
			t.equal(published.value.header.kid, "old-key");
			t.deepEqual(learned.keys.map((key) => key.kid).sort(), ["next-key", "old-key"]);
			await crypto.keyring.activate("federation", "next-key");
			for (const elapsed of [0, 9999, 10000]) {
				nowMs = 1000000 + elapsed;
				if (elapsed === 10000) await crypto.keyring.retire("federation", "old-key");
				const checked = await verifyEntityStatement(
					await authority.getEntityConfiguration(),
					learned,
					{ engine: testEngine, clock: { now: () => Math.floor(nowMs / 1000) } },
				);
				t.true(checked.ok);
				if (!checked.ok) continue;
				t.equal(checked.value.header.kid, "next-key");
				t.deepEqual(
					checked.value.payload.jwks?.keys.map((key) => key.kid).sort(),
					elapsed < 10000 ? ["next-key", "old-key"] : ["next-key"],
				);
			}
			t.ok((await crypto.history.getHistoricalKeys()).find((key) => key.kid === "old-key"));
		});
		test("publishes next key before signer switch", async (t) => {
			const { privateKey: newKey } = await generateSigningKey("ES256");
			await crypto.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey({ ...newKey, kid: "new-key" })),
			);

			const keySet = await crypto.keyring.entry("federation");
			t.equal(keySet.signer.publicJwk.kid, "old-key");
			t.deepEqual(keySet.publishedJwks.keys.map((k) => k.kid).sort(), ["new-key", "old-key"]);
		});

		test("switches signer and schedules previous key removal", async (t) => {
			const { privateKey: newKey } = await generateSigningKey("ES256");
			await crypto.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey({ ...newKey, kid: "new-key" })),
			);
			await crypto.keyring.activate("federation", "new-key");

			const keySet = await crypto.keyring.entry("federation");
			t.equal(keySet.signer.publicJwk.kid, "new-key");
			t.deepEqual(keySet.publishedJwks.keys.map((k) => k.kid).sort(), ["new-key", "old-key"]);

			const history = await crypto.history.getHistoricalKeys();
			t.deepEqual(history, [], "the old key remains in the current JWKS during overlap");
		});

		test("excludes retired key from active JWKS after removal time", async (t) => {
			const { privateKey: newKey } = await generateSigningKey("ES256");
			await crypto.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey({ ...newKey, kid: "new-key" })),
			);
			await crypto.keyring.activate("federation", "new-key");
			nowMs += 10_000;
			await crypto.keyring.retire("federation", "old-key");

			const keySet = await crypto.keyring.entry("federation");
			t.deepEqual(
				keySet.publishedJwks.keys.map((k) => k.kid),
				["new-key"],
			);

			const history = await crypto.history.getHistoricalKeys();
			t.ok(history.find((k) => k.kid === "old-key"));
		});
	});
};
