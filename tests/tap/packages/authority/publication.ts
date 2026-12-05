import type { SubordinateStore, TrustMarkRecord, TrustMarkStore } from "@oidfed/core";
import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import type { HandlerContext } from "../../../../packages/authority/src/endpoints/context.js";
import { createExtendedListHandler } from "../../../../packages/authority/src/endpoints/extended-list.js";
import { createListHandler } from "../../../../packages/authority/src/endpoints/list.js";
import { createTrustMarkHandler } from "../../../../packages/authority/src/endpoints/trust-mark.js";
import { createTrustMarkListHandler } from "../../../../packages/authority/src/endpoints/trust-mark-list.js";
import { createTrustMarkStatusHandler } from "../../../../packages/authority/src/endpoints/trust-mark-status.js";
import { TrustAnchor } from "../../../../packages/authority/src/index.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	type ExtendedListResponse,
	entityId,
	FederationErrorCode,
	type FederationStorage,
	fetchExtendedSubordinatesList,
	JwtTyp,
	signEntityStatement,
	TrustMarkRefSchema,
	validateTrustMark,
	verifyEntityStatement,
} from "../../../../packages/core/src/index.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import {
	fixtureHostConfig,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import * as SubordinateEventsFixture from "../../fixtures/subordinate-events.js";
import { createTestContext, ENTITY_ID, hostConfig } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("authority / inline metadata key publication", () => {
		test("checks mixed-key use in Authority ECs and subordinate statements", async (t) => {
			const f = await SubordinateEventsFixture.fixture();
			const { use: _sigUse, ...sig } = f.key.publicKey;
			const { use: _encUse, ...enc } = f.clientKey.publicKey;
			const signing = { ...sig, alg: "ES256", key_ops: ["verify"] };
			const encryption = { ...enc, alg: "ECDH-ES", key_ops: ["deriveKey"] };
			const labelled = [
				{ ...signing, use: "sig" },
				{ ...encryption, use: "enc" },
			];
			for (const scenario of [
				{ keys: [signing, encryption], valid: false },
				{ keys: [{ ...signing, use: "sig" }, encryption], valid: false },
				{
					keys: [
						{ ...signing, use: "" },
						{ ...encryption, use: "enc" },
					],
					valid: false,
				},
				{ keys: labelled, valid: true },
				{
					keys: [...labelled, { ...signing, kid: "extra", use: "urn:example:other-use" }],
					valid: true,
				},
				{ keys: [signing], valid: true },
				{ keys: [encryption], valid: true },
			]) {
				const metadata = { openid_relying_party: { jwks: { keys: scenario.keys } } };
				const config = {
					...f.config,
					storage: memoryStorage({
						engine: testEngine,
						clock: f.clock,
						subordinateEvents: true,
					}),
					metadata: { ...f.config.metadata, ...metadata },
				};
				if (!scenario.valid)
					await t.rejects(
						(async () => await TrustAnchor.create(fixtureHostConfig(config)))(),
						/'use'/,
					);
				else {
					const authority = await TrustAnchor.create(fixtureHostConfig(config));
					const published = decodeEntityStatement(await authority.getEntityConfiguration());
					t.true(published.ok);
					if (published.ok)
						t.deepEqual(
							published.value.payload.metadata?.openid_relying_party,
							metadata.openid_relying_party,
						);
				}
				const authority = await TrustAnchor.create(
					fixtureHostConfig({
						...f.config,
						storage: memoryStorage({
							engine: testEngine,
							clock: f.clock,
							subordinateEvents: true,
						}),
					}),
				);
				const publish = async () => {
					await authority.registerSubordinate({ ...f.record, metadata });
					return authority.getSubordinateStatement(SubordinateEventsFixture.subject);
				};
				if (!scenario.valid) await t.rejects(publish(), /'use'/);
				else {
					const published = decodeEntityStatement(await publish());
					t.true(published.ok);
					if (published.ok)
						t.deepEqual(
							published.value.payload.metadata?.openid_relying_party,
							metadata.openid_relying_party,
						);
				}
			}
		});
	});
	module("authority / bounded publication", () => {
		test("lifecycle events compare public extensions and ignore key ordering", async (t) => {
			const f = await SubordinateEventsFixture.fixture();
			await f.authority.registerSubordinate(f.record);
			let key = { ...f.clientKey.publicKey };
			for (const update of [
				{ exp: 3000 },
				{ nbf: 1000 },
				{ revoked: 1600 },
				{ extension: { version: 1 } },
			]) {
				key = { ...key, ...update };
				await f.authority.updateSubordinate(SubordinateEventsFixture.subject, {
					jwks: { keys: [key] },
				});
			}
			const history = await f.authority.getSubordinateEvents(SubordinateEventsFixture.subject);
			const decoded = decodeEntityStatement(history);
			if (!decoded.ok) throw new Error(decoded.error.description);
			t.deepEqual(
				(decoded.value.payload.federation_registration_events as { event: string }[]).map(
					(event) => event.event,
				),
				["registration", "jwks_update", "jwks_update", "jwks_update", "jwks_update"],
			);
			const second = { ...key, kid: "second-key" };
			await f.authority.updateSubordinate(SubordinateEventsFixture.subject, {
				jwks: { keys: [key, second] },
			});
			const readHistory = async () => {
				const parsed = decodeEntityStatement(
					await f.authority.getSubordinateEvents(SubordinateEventsFixture.subject),
				);
				if (!parsed.ok) throw new Error(parsed.error.description);
				return parsed.value.payload;
			};
			const before = await readHistory();
			await f.authority.updateSubordinate(SubordinateEventsFixture.subject, {
				jwks: { keys: [second, key] },
			});
			t.deepEqual(await readHistory(), before);
			await t.rejects(
				f.authority.updateSubordinate(SubordinateEventsFixture.subject, {
					jwks: { keys: [{ ...key, d: "private" }] },
				}),
			);
			t.deepEqual(
				(await f.storage.subordinate.fetch(SubordinateEventsFixture.subject))?.jwks.keys,
				[second, key],
			);
			t.deepEqual(await readHistory(), before, "rejected update preserves history");
			await t.rejects(
				f.storage.subordinate.update(
					SubordinateEventsFixture.subject,
					{
						jwks: { keys: [{ ...key, d: "legacy" }] },
					},
					Math.floor(Date.now() / 1000),
				),
				/jwks/,
			);
			await f.authority.updateSubordinate(SubordinateEventsFixture.subject, {
				jwks: { keys: [key] },
			});
			t.deepEqual(
				(await f.storage.subordinate.fetch(SubordinateEventsFixture.subject))?.jwks.keys,
				[key],
			);
		});
		test("byte-limited pages preserve every record and include actual cursor overhead", async (t) => {
			const { ctx, storage, publicKey } = await createTestContext({
				options: { clock: { now: () => 1500 }, engine: testEngine },
			});
			const ids = Array.from({ length: 6 }, (_, i) =>
				entityId(`https://member.example/${i}-${"long".repeat(i)}`),
			);
			for (const id of ids)
				await storage.subordinate.register({
					entityId: id,
					jwks: { keys: [publicKey] },
					metadata: { openid_relying_party: { organization_name: "é🙂".repeat(8) } },
					createdAt: -0.5,
					updatedAt: 1500.5,
				});
			const unrestricted = createExtendedListHandler(ctx);
			const first = await (
				await unrestricted(
					new Request(
						"https://authority.example/list?claims=metadata&audit_timestamps=true&limit=1",
					),
				)
			).text();
			const budget = new TextEncoder().encode(first).byteLength + 80;
			const handler = createExtendedListHandler(ctx, {
				maxResponseBytes: budget,
				storeBatchSize: 4,
			});
			const seen: string[] = [];
			let cursor: string | undefined;
			for (let page = 0; page < ids.length + 1; page++) {
				const url = new URL("https://authority.example/list?claims=metadata&audit_timestamps=true");
				if (cursor !== undefined) url.searchParams.set("from", cursor);
				const response = await handler(new Request(url));
				t.equal(response.status, 200);
				const text = await response.text();
				t.ok(new TextEncoder().encode(text).byteLength <= budget);
				const body = JSON.parse(text);
				seen.push(...body.immediate_subordinate_entities.map((entry: { id: string }) => entry.id));
				for (const entry of body.immediate_subordinate_entities) {
					t.equal(entry.registered, -0.5);
					t.ok(entry.metadata);
				}
				if (body.next === undefined) break;
				t.notEqual(body.next, cursor);
				cursor = body.next;
			}
			t.deepEqual(seen, ids);
			const exact = createExtendedListHandler(ctx, {
				maxResponseBytes: new TextEncoder().encode(first).byteLength,
			});
			t.equal(
				(
					await exact(
						new Request(
							"https://authority.example/list?claims=metadata&audit_timestamps=true&limit=1",
						),
					)
				).status,
				200,
			);
			const tooSmall = createExtendedListHandler(ctx, { maxResponseBytes: 50 });
			t.equal(
				(await tooSmall(new Request("https://authority.example/list?claims=metadata"))).status,
				500,
			);
		});
		test("default byte budget interoperates with the default client for signed statements", async (t) => {
			const { ctx, storage, publicKey } = await createTestContext();
			for (let i = 0; i < 100; i++)
				await storage.subordinate.register({
					entityId: entityId(`https://member.example/${String(i).padStart(3, "0")}`),
					jwks: { keys: [publicKey] },
					metadata: { openid_relying_party: { organization_name: "x".repeat(5000) } },
					createdAt: 1500,
					updatedAt: 1500,
				});
			const handler = createExtendedListHandler(ctx);
			const result = await fetchExtendedSubordinatesList(
				"https://authority.example/list",
				undefined,
				{
					engine: testEngine,
					httpClient: (input, init) => handler(createFederationRequest(String(input), init)),
				},
			);
			t.true(result.ok);
			if (result.ok) {
				t.ok(result.value.next);
				t.ok(result.value.immediate_subordinate_entities.length < 100);
				t.ok(result.value.immediate_subordinate_entities[0]?.subordinate_statement);
			}
		});
	});

	module("authority / listing limits and event publication", () => {
		test("invalid listing configuration fails before serving a page", async (t) => {
			const { ctx } = await createTestContext();
			for (const name of [
				"maxPageSize",
				"defaultPageSize",
				"maxStorePagesPerRequest",
				"maxResponseBytes",
				"storeBatchSize",
			])
				for (const value of [0, -1, NaN, Infinity, 1.5, Number.MAX_SAFE_INTEGER + 1])
					t.throws(
						() => createExtendedListHandler(ctx, { [name]: value }),
						/positive safe integer/,
					);
			t.throws(
				() => createExtendedListHandler(ctx, { maxPageSize: 2, defaultPageSize: 3 }),
				/defaultPageSize/,
			);
			const handler = createExtendedListHandler(ctx, { maxPageSize: 1, storeBatchSize: 2 });
			t.equal((await handler(new Request("https://authority.example/list?claims="))).status, 200);
		});
		test("custom event history is checked before signing", async (t) => {
			const f = await SubordinateEventsFixture.fixture();
			const storage: FederationStorage & { subordinate: SubordinateStore } = {
				...f.storage,
				subordinate: f.storage.subordinate,
				subordinateEvent: f.storage.subordinateEvent,
				readSnapshot: (operation) =>
					f.storage.readSnapshot((tx) =>
						operation({
							...tx,
							subordinateEvent: {
								history: async () => [{ iat: 1500, event: "" }],
							},
						}),
					),
			};
			const authority = await TrustAnchor.create(fixtureHostConfig({ ...f.config, storage }));
			await t.rejects(authority.getSubordinateEvents(SubordinateEventsFixture.subject), /empty/);
			const response = await authority.handleRequest(
				new Request(
					`${SubordinateEventsFixture.endpoint}&sub=${encodeURIComponent(SubordinateEventsFixture.subject)}`,
				),
			);
			t.equal(response.status, 500);
		});
		test("empty event names are rejected before storage or signing", async (t) => {
			const f = await SubordinateEventsFixture.fixture();
			await t.rejects(
				f.authority.recordSubordinateEvents(SubordinateEventsFixture.subject, [
					{ iat: 1500, event: "" },
				]),
				/empty/,
			);
			await t.rejects(
				f.storage.subordinateEvent!.append!(
					SubordinateEventsFixture.issuer,
					SubordinateEventsFixture.subject,
					[{ iat: 1500, event: "" }],
				),
				/empty/,
			);
			await f.authority.recordSubordinateEvents(SubordinateEventsFixture.subject, [
				{
					iat: 1500,
					event: "custom",
					event_description: "",
					information_uri: "http://docs.example/#event",
				},
			]);
			t.equal(
				(
					await f.storage.subordinateEvent!.history(
						SubordinateEventsFixture.issuer,
						SubordinateEventsFixture.subject,
					)
				).length,
				1,
			);
		});
	});

	module("authority / trust mark publication and eligibility", () => {
		const subject = entityId("https://member.example");
		const type = "https://marks.example/accreditation";
		const options = { clock: { now: () => 1000 }, clockSkewSeconds: 60 };
		const request = (query: string) => new Request(`${ENTITY_ID}/extended?${query}`);
		async function fixture() {
			const f = await createTestContext({ options: { ...options, engine: testEngine } });
			await f.subordinate.register({
				entityId: subject,
				jwks: { keys: [f.publicKey] },
				createdAt: 100,
				updatedAt: 900,
			});
			const make = async (
				issuedAt: number,
				expiresAt?: number,
				changes: Record<string, unknown> = {},
			): Promise<TrustMarkRecord> => ({
				trustMarkType: type,
				subject,
				issuedAt,
				...(expiresAt === undefined ? {} : { expiresAt }),
				active: true,
				jwt: await signEntityStatement(
					{
						iss: ENTITY_ID,
						sub: subject,
						trust_mark_type: type,
						iat: issuedAt,
						...(expiresAt === undefined ? {} : { exp: expiresAt }),
						...changes,
					},
					new SigningEntryFixture(f.signingKey),
					{ typ: JwtTyp.TrustMark },
				),
			});
			return { ...f, make };
		}
		test("publishes standard references separately from signed subordinate statements", async (t) => {
			const f = await fixture();
			const mark = await f.make(900, 2000);
			await f.trustMark!.issue!(mark);
			const response = await createExtendedListHandler(f.ctx)(
				request("claims=trust_marks,subordinate_statement"),
			);
			t.equal(response.status, 200);
			const entry = ((await response.json()) as ExtendedListResponse)
				.immediate_subordinate_entities[0]!;
			t.equal(entry.id, subject);
			t.deepEqual(entry.trust_marks, [{ trust_mark_type: type, trust_mark: mark.jwt }]);
			t.true(TrustMarkRefSchema.array().safeParse(entry.trust_marks).success);
			const statement = await verifyEntityStatement(
				entry.subordinate_statement!,
				{ keys: [f.publicKey] },
				{ ...options, engine: testEngine },
			);
			t.true(statement.ok);
			if (statement.ok) t.false("trust_marks" in statement.value.payload);
		});
		for (const invalid of [
			"type",
			"jwt-subject",
			"record-subject",
			"typ",
			"undecodable",
			"reference",
		] as const) {
			test(`rejects inconsistent requested Trust Marks: ${invalid}`, async (t) => {
				const f = await fixture();
				let mark = await f.make(
					900,
					2000,
					invalid === "jwt-subject" ? { sub: "https://other.example" } : {},
				);
				if (invalid === "type") mark = { ...mark, trustMarkType: `${type}/other` };
				if (invalid === "record-subject")
					mark = { ...mark, subject: entityId("https://other.example") };
				if (invalid === "undecodable") mark = { ...mark, jwt: "private-invalid-token-sentinel" };
				if (invalid === "reference") mark = { ...mark, trustMarkType: 42 as unknown as string };
				if (invalid === "typ")
					mark = {
						...mark,
						jwt: await signEntityStatement(
							{ iss: ENTITY_ID, sub: subject, trust_mark_type: type, iat: 900 },
							new SigningEntryFixture(f.signingKey),
						),
					};
				const logs: string[] = [];
				const ctx: HandlerContext = {
					...f.ctx,
					storage: new Proxy(f.storage, {
						get(target, property) {
							if (property === "trustMark")
								return new Proxy(f.trustMark, {
									get(store, field) {
										if (field === "forSubject") return async () => [mark];
										const value = Reflect.get(store, field);
										return typeof value === "function" ? value.bind(store) : value;
									},
								});
							const value = Reflect.get(target, property);
							return typeof value === "function" ? value.bind(target) : value;
						},
					}),
					options: {
						engine: testEngine,
						...options,
						logger: {
							debug() {},
							info() {},
							warn() {},
							error(message, context) {
								logs.push(
									message,
									JSON.stringify(context, (_key, value) =>
										value instanceof Error ? value.message : value,
									),
								);
							},
						},
					},
				};
				const handler = createExtendedListHandler(ctx);
				const response = await handler(request("claims=trust_marks"));
				t.equal(response.status, 500);
				const body = (await response.json()) as { error: string };
				t.equal(body.error, FederationErrorCode.ServerError);
				t.false(JSON.stringify(body).includes(mark.jwt));
				t.false(logs.join(" ").includes(mark.jwt));
				t.equal(
					(await handler(request("claims="))).status,
					200,
					"unrequested claims are not extracted",
				);
			});
		}
		test("applies issuance eligibility to every storage query and transaction", async (t) => {
			const f = await fixture();
			const current = await f.make(900, 1500);
			const future = await f.make(1100, 2000);
			await f.trustMark!.issue!(current);
			await f.trustMark!.issue!(future);
			async function check(store: TrustMarkStore) {
				for (const [time, expected] of [
					[899, undefined],
					[900, current],
					[1000, current],
					[1100, future],
					[2000, undefined],
				] as const) {
					t.deepEqual(await store.valid(type, subject, time), expected);
					t.deepEqual(
						(await store.listSubjects(type, time, { limit: 10 })).items,
						expected ? [expected] : [],
					);
					t.deepEqual(await store.forSubject(subject, time), expected ? [expected] : []);
					t.equal(await store.hasAny(subject, time), expected !== undefined);
				}
				t.deepEqual(await store.status(future.jwt), future, "future marks remain in history");
			}
			await check(f.trustMark);
			await f.storage.transaction(async (tx) => check(tx.trustMark as TrustMarkStore));
		});
		for (const issuedAt of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
			test(`rejects nonfinite stored issuance time ${issuedAt}`, async (t) => {
				const f = await fixture();
				const mark = { ...(await f.make(900)), issuedAt };
				await t.rejects(f.trustMark.issue(mark), /finite NumericDates/);
				t.false(CorePublic.isStoredTrustMarkEligible(mark, 1000));
				t.strictEqual(await f.trustMark!.valid(type, subject, 1000), undefined);
				t.deepEqual((await f.trustMark.listSubjects(type, 1000, { limit: 10 })).items, []);
				t.deepEqual(await f.trustMark.forSubject(subject, 1000), []);
				t.false(await f.trustMark!.hasAny(subject, 1000));
			});
		}
		test("listing and retrieval exclude future marks and issuance creates a usable replacement", async (t) => {
			const f = await fixture();
			const future = await f.make(1001, 2000);
			await f.trustMark!.issue!(future);
			const query = new URLSearchParams({ trust_mark_type: type, sub: subject });
			for (const filter of ["trust_marked=true", `trust_mark_type=${encodeURIComponent(type)}`]) {
				t.deepEqual(await (await createListHandler(f.ctx)(request(filter))).json(), []);
				t.deepEqual(
					await (await createExtendedListHandler(f.ctx)(request(`claims=&${filter}`))).json(),
					{ immediate_subordinate_entities: [] },
				);
			}
			const unfiltered = (await (
				await createExtendedListHandler(f.ctx)(request("claims=trust_marks"))
			).json()) as ExtendedListResponse;
			t.deepEqual(unfiltered.immediate_subordinate_entities[0]!.trust_marks, []);
			t.deepEqual(
				await (await createTrustMarkListHandler(f.ctx)(request(query.toString()))).json(),
				[],
			);
			t.equal((await createTrustMarkHandler(f.ctx)(request(query.toString()))).status, 404);
			const issuer = await TrustAnchor.create(fixtureHostConfig(hostConfig(f.ctx)));
			const jwt = await issuer.issueTrustMark(subject, type);
			t.notEqual(jwt, future.jwt);
			const checked = await validateTrustMark(
				jwt,
				{ [type]: [ENTITY_ID] },
				{ keys: [f.publicKey] },
				{ engine: testEngine, ...options, clockSkewSeconds: 0, expectedSubject: subject },
			);
			t.true(checked.ok);
			t.equal((await f.trustMark!.valid(type, subject, 1000))?.jwt, jwt);
			t.equal(await (await createTrustMarkHandler(f.ctx)(request(query.toString()))).text(), jwt);
			t.equal(await issuer.issueTrustMark(subject, type), jwt);
		});
		test("status uses signed issuance time and preserves active, expired and revoked results", async (t) => {
			const f = await fixture();
			for (const [iat, exp, active, expected] of [
				[900, undefined, true, "active"],
				[1000, 2000, true, "active"],
				[1001, 2000, true, "invalid"],
				[undefined, 2000, true, "invalid"],
				[null, 2000, true, "invalid"],
				["900", 2000, true, "invalid"],
				[900, 1000, true, "expired"],
				[900, 2000, false, "revoked"],
			] as const) {
				// Keep the stored timestamp plausible: status must inspect the signed JWT itself.
				const mark = { ...(await f.make(900, exp, { iat })), active };
				if (iat !== 900 && iat !== 1000) {
					if (iat !== 1001) {
						await t.rejects(f.trustMark.issue(mark), /Inconsistent Trust Mark/);
						continue;
					}
				}
				await f.trustMark.issue(iat === 1001 || iat === 1000 ? { ...mark, issuedAt: iat } : mark);
				const res = await createTrustMarkStatusHandler(f.ctx)(
					createFederationRequest(`${ENTITY_ID}/status`, {
						method: "POST",
						body: new URLSearchParams({ trust_mark: mark.jwt }),
					}),
				);
				t.equal(res.status, 200);
				const checked = await verifyEntityStatement(
					await res.text(),
					{ keys: [f.publicKey] },
					{ engine: testEngine, ...options, expectedTyp: JwtTyp.TrustMarkStatusResponse },
				);
				t.true(checked.ok);
				if (checked.ok) t.equal(checked.value.payload.status, expected);
			}
		});
	});
};
