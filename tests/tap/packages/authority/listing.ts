import type { SubordinateRecord } from "@oidfed/core";
import type QUnit from "qunit";
import {
	createExtendedListHandler,
	type ExtendedListingConfig,
} from "../../../../packages/authority/src/endpoints/extended-list.js";
import { createFetchHandler } from "../../../../packages/authority/src/endpoints/fetch.js";
import { createListHandler } from "../../../../packages/authority/src/endpoints/list.js";
import {
	decodeEntityStatement,
	type EntityId,
	EntityType,
	entityId,
	FederationErrorCode,
	isOk,
	type JWK,
	JwtTyp,
	signEntityStatement,
	verifyEntityStatement,
} from "../../../../packages/core/src/index.js";
import { memoryStorage, storedTrustMarkToken } from "../../../storage-fixtures.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { createAuthorityServer, createTestContext, ENTITY_ID, testPublicJwk } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// endpoints/list
	// -------------------------------------------------------------------------
	{
		const LIST_SUB1 = entityId("https://sub1.example.com");
		const LIST_SUB2 = entityId("https://sub2.example.com");
		const LIST_SUB3 = entityId("https://sub3.example.com");

		function makeListRecord(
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

		module("authority / createListHandler", () => {
			test("returns all entity IDs with no filter", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeListRecord(LIST_SUB1));
				await subordinates.register(makeListRecord(LIST_SUB2));
				const handler = createListHandler(ctx);
				const res = await handler(new Request("https://authority.example.com/federation_list"));
				t.equal(res.status, 200);
				t.equal(res.headers.get("Content-Type"), "application/json");
				const body = (await res.json()) as string[];
				t.equal(body.length, 2);
				t.true(body.includes(LIST_SUB1));
				t.true(body.includes(LIST_SUB2));
			});

			test("returns empty array when no subordinates", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createListHandler(ctx);
				const res = await handler(new Request("https://authority.example.com/federation_list"));
				t.deepEqual(await res.json(), []);
			});

			test("filters by entity_type", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeListRecord(LIST_SUB1, { entityTypes: [EntityType.OpenIDProvider] }),
				);
				await subordinates.register(
					makeListRecord(LIST_SUB2, { entityTypes: [EntityType.OpenIDRelyingParty] }),
				);
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_list?entity_type=openid_provider"),
				);
				t.deepEqual(await res.json(), [LIST_SUB1]);
			});

			test("filters by intermediate", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeListRecord(LIST_SUB1, { isIntermediate: true }));
				await subordinates.register(makeListRecord(LIST_SUB2, { isIntermediate: false }));
				await subordinates.register(makeListRecord(LIST_SUB3));
				const handler = createListHandler(ctx);
				for (const [query, expected] of [
					["", [LIST_SUB1, LIST_SUB2, LIST_SUB3]],
					["?intermediate=true", [LIST_SUB1]],
					["?intermediate=false", [LIST_SUB2]],
				] satisfies [string, string[]][]) {
					const res = await handler(
						new Request(`https://authority.example.com/federation_list${query}`),
					);
					t.deepEqual(await res.json(), expected, query);
				}
			});

			test("filters by trust_marked when trust mark store is available", async (t) => {
				const { ctx, subordinate: subordinates, trustMark: trustMarks } = await createTestContext();
				await subordinates.register(makeListRecord(LIST_SUB1));
				await subordinates.register(makeListRecord(LIST_SUB2));
				const record = {
					trustMarkType: "https://trust.example.com/mark",
					subject: LIST_SUB1,

					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				};
				await trustMarks.issue({ ...record, jwt: storedTrustMarkToken(record) });
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request(
						"https://authority.example.com/federation_list?trust_marked=true&trust_mark_type=https%3A%2F%2Ftrust.example.com%2Fmark",
					),
				);
				t.deepEqual(await res.json(), [LIST_SUB1]);
			});

			test("ignores unknown parameters", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeListRecord(LIST_SUB1));
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_list?unknown_param=foo"),
				);
				t.equal(res.status, 200);
				t.deepEqual(await res.json(), [LIST_SUB1]);
			});

			test("returns 400 with unsupported_parameter when trust_marked used but no trust mark store", async (t) => {
				const { ctx } = await createTestContext({
					storage: memoryStorage({ engine: testEngine }),
				});
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_list?trust_marked=true"),
				);
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, "unsupported_parameter");
				t.ok(body.error_description);
			});

			test("returns 400 with unsupported_parameter when trust_mark_type used but no trust mark store", async (t) => {
				const { ctx } = await createTestContext({
					storage: memoryStorage({ engine: testEngine }),
				});
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request(
						"https://authority.example.com/federation_list?trust_mark_type=https%3A%2F%2Fexample.com%2Ftm",
					),
				);
				t.equal(res.status, 400);
				t.equal(((await res.json()) as Record<string, string>).error, "unsupported_parameter");
			});

			// Federation 1.0 §8.2.1: repeated entity_type values filter with union (OR)
			// semantics. The published sentence "include all specified Entity Types"
			// condenses explicitly-OR drafting (openid/federation ee7a372f → 49d194e3),
			// and Entity Collection Draft 01 clarifies the same sentence to "any of".
			test("filters by multiple entity_type values with OR logic", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeListRecord(LIST_SUB1, { entityTypes: [EntityType.OpenIDProvider] }),
				);
				await subordinates.register(
					makeListRecord(LIST_SUB2, { entityTypes: [EntityType.OpenIDRelyingParty] }),
				);
				const sub3 = entityId("https://sub3.example.com");
				await subordinates.register(
					makeListRecord(sub3, { entityTypes: [EntityType.OAuthClient] }),
				);
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request(
						"https://authority.example.com/federation_list?entity_type=openid_provider&entity_type=openid_relying_party",
					),
				);
				const body = (await res.json()) as string[];
				t.equal(body.length, 2);
				t.true(body.includes(LIST_SUB1));
				t.true(body.includes(LIST_SUB2));
			});

			test("filters by a custom entity_type value instead of rejecting it", async (t) => {
				// Federation 1.0 §5.1: "Additional Entity Type Identifiers MAY be
				// defined to support use cases for other protocols"; §20 establishes
				// no registry, so the value space is open.
				const { ctx, subordinate: subordinates } = await createTestContext();
				const customType = "https://extensions.example.com/custom_wallet_type";
				await subordinates.register(makeListRecord(LIST_SUB1, { entityTypes: [customType] }));
				await subordinates.register(
					makeListRecord(LIST_SUB2, { entityTypes: [EntityType.OpenIDProvider] }),
				);
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_list?entity_type=${encodeURIComponent(customType)}`,
					),
				);
				t.equal(res.status, 200);
				t.deepEqual(await res.json(), [LIST_SUB1]);
			});

			test("returns an empty array for an unmatched custom entity_type", async (t) => {
				// §8.2.1's filtering MUST: an identifier no subordinate carries yields
				// an empty result, not a per-value error.
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeListRecord(LIST_SUB1, { entityTypes: [EntityType.OpenIDProvider] }),
				);
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request(
						"https://authority.example.com/federation_list?entity_type=never_registered_type",
					),
				);
				t.equal(res.status, 200);
				t.deepEqual(await res.json(), []);
			});

			test("rejects an empty entity_type value as invalid_request", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_list?entity_type="),
				);
				t.equal(res.status, 400);
				t.equal(((await res.json()) as Record<string, string>).error, "invalid_request");
			});

			test("filters trust_marked=true without trust_mark_type to entities with any active trust mark", async (t) => {
				const { ctx, subordinate: subordinates, trustMark: trustMarks } = await createTestContext();
				await subordinates.register(makeListRecord(LIST_SUB1));
				await subordinates.register(makeListRecord(LIST_SUB2));
				const record = {
					trustMarkType: "https://trust.example.com/mark",
					subject: LIST_SUB1,

					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				};
				await trustMarks.issue({ ...record, jwt: storedTrustMarkToken(record) });
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_list?trust_marked=true"),
				);
				t.deepEqual(await res.json(), [LIST_SUB1]);
			});

			test("filters by trust_mark_type alone without trust_marked", async (t) => {
				const { ctx, subordinate: subordinates, trustMark: trustMarks } = await createTestContext();
				await subordinates.register(makeListRecord(LIST_SUB1));
				await subordinates.register(makeListRecord(LIST_SUB2));
				const record = {
					trustMarkType: "https://trust.example.com/mark",
					subject: LIST_SUB1,

					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				};
				await trustMarks.issue({ ...record, jwt: storedTrustMarkToken(record) });
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request(
						"https://authority.example.com/federation_list?trust_mark_type=https%3A%2F%2Ftrust.example.com%2Fmark",
					),
				);
				t.deepEqual(await res.json(), [LIST_SUB1]);
			});

			test("trust_marked=false without trust_mark_type leaves the list unrestricted", async (t) => {
				const { ctx, subordinate: subordinates, trustMark: trustMarks } = await createTestContext();
				await subordinates.register(makeListRecord(LIST_SUB1));
				await subordinates.register(makeListRecord(LIST_SUB2));
				const record = {
					trustMarkType: "https://trust.example.com/mark",
					subject: LIST_SUB1,

					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				};
				await trustMarks.issue({ ...record, jwt: storedTrustMarkToken(record) });
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_list?trust_marked=false"),
				);
				t.deepEqual(await res.json(), [LIST_SUB1, LIST_SUB2]);
			});

			test("rejects malformed boolean filters", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createListHandler(ctx);
				const cases = [
					["trust_marked", "maybe"],
					["intermediate", "maybe"],
				] as const;

				for (const [name, value] of cases) {
					const res = await handler(
						new Request(`https://authority.example.com/federation_list?${name}=${value}`),
					);
					t.equal(res.status, 400, name);
					const body = (await res.json()) as Record<string, string>;
					t.equal(body.error, FederationErrorCode.InvalidRequest, name);
					t.true((body.error_description ?? "").includes(name), name);
				}
			});

			test("includes security headers", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createListHandler(ctx);
				const res = await handler(new Request("https://authority.example.com/federation_list"));
				t.equal(res.headers.get("Cache-Control"), "no-store");
				t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
			});

			test("returns 405 for POST", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createListHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_list", { method: "POST" }),
				);
				t.equal(res.status, 405);
			});
		});

		// ── Extended Subordinate Listing handler ───────────────────────────
		const XLIST_BASE_URL = "https://authority.example.com/federation_extended_list";
		const XLIST_SUB_A = entityId("https://a.example.com");
		const XLIST_SUB_B = entityId("https://b.example.com");
		const XLIST_SUB_C = entityId("https://c.example.com");
		const XLIST_SUB_D = entityId("https://d.example.com");
		const XLIST_SUB_E = entityId("https://e.example.com");
		const XLIST_SUB_F = entityId("https://f.example.com");

		function makeXListRecord(
			id: ReturnType<typeof entityId>,
			overrides?: Partial<SubordinateRecord>,
		): SubordinateRecord {
			return {
				entityId: id,
				jwks: { keys: [testPublicJwk()] },
				createdAt: Math.floor(Date.now() / 1000),
				updatedAt: Math.floor(Date.now() / 1000),
				...overrides,
			};
		}

		module("authority / createExtendedListHandler", () => {
			test("shares published keys across a page and refuses a signer withdrawn before delivery", async (t) => {
				const { ctx, signingKey, subordinate } = await createTestContext();
				const first = new SigningEntryFixture(signingKey);
				const second = new SigningEntryFixture((await generateSigningKey()).privateKey);
				const publishedJwks = { keys: [...first.publishedJwks.keys, ...second.publishedJwks.keys] };
				for (const id of [XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C])
					await subordinate.register(makeXListRecord(id));
				let publicationReads = 0;
				let withdraw = false;
				let publishBetweenRows = false;
				const subjects: string[] = [];
				const handler = createExtendedListHandler({
					...ctx,
					crypto: {
						engine: testEngine,
						keyring: {
							async entry(_purpose, context) {
								if (context?.artifact === "entity-configuration") {
									publicationReads++;
									if (publishBetweenRows && publicationReads === 1) return first;
									return withdraw && publicationReads === 2
										? second
										: { signer: first.signer, publishedJwks };
								}
								subjects.push(String(context?.subject));
								const key = context?.subject === XLIST_SUB_B ? second : first;
								return { signer: key.signer, publishedJwks };
							},
						},
					},
				});
				const request = (limit: number) =>
					new Request(`${XLIST_BASE_URL}?claims=subordinate_statement&limit=${limit}`);
				const output = await handler(request(3));
				t.strictEqual(output.status, 200);
				t.strictEqual(publicationReads, 2);
				t.deepEqual(subjects, [XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C]);
				const body = (await output.json()) as {
					immediate_subordinate_entities: Array<{ subordinate_statement: string }>;
				};
				t.deepEqual(
					body.immediate_subordinate_entities.map((row) => {
						const statement = decodeEntityStatement(row.subordinate_statement);
						return statement.ok && statement.value.header.kid;
					}),
					[first.kid, second.kid, first.kid],
				);

				publicationReads = 0;
				subjects.length = 0;
				t.strictEqual((await handler(request(2))).status, 200);
				t.strictEqual(publicationReads, 2, "small pages still check the current keys per row");
				t.deepEqual(subjects, [XLIST_SUB_A, XLIST_SUB_B]);

				publicationReads = 0;
				subjects.length = 0;
				publishBetweenRows = true;
				const overlap = await handler(request(3));
				t.strictEqual(overlap.status, 200);
				t.deepEqual(
					subjects,
					[XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C],
					"each row selects one binding",
				);
				t.strictEqual(
					publicationReads,
					3,
					"a new signer triggers one refresh before the final key check",
				);
				t.strictEqual(
					((await overlap.json()) as typeof body).immediate_subordinate_entities.length,
					3,
				);

				publicationReads = 0;
				subjects.length = 0;
				publishBetweenRows = false;
				withdraw = true;
				const changed = await handler(request(3));
				t.strictEqual(changed.status, 500);
				t.deepEqual(subjects, [XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C]);
				t.strictEqual(publicationReads, 2);
				t.strictEqual(((await changed.json()) as { error: string }).error, "server_error");
			});

			test("Fetch rejects a custom store record for a different subject", async (t) => {
				const f = await createTestContext();
				f.subordinate.fetch = async () => makeXListRecord(XLIST_SUB_B);
				const handler = createFetchHandler(f.ctx);
				const response = await handler(
					new Request(`https://authority.example.com/fetch?sub=${encodeURIComponent(XLIST_SUB_A)}`),
				);
				t.equal(response.status, 500);
				t.equal(((await response.json()) as { error: string }).error, "server_error");
			});

			test("JWKS publication rejects private material through HTTP and direct listing", async (t) => {
				const logs: string[] = [];
				const { ctx, storage, crypto, subordinate: subordinates } = await createTestContext();
				const secret = "private-key-publication-sentinel";
				const server = await createAuthorityServer({
					entityId: ENTITY_ID,
					metadata: {
						federation_entity: {
							...ctx.metadata.federation_entity,
							federation_extended_list_endpoint: XLIST_BASE_URL,
						},
					},
					storage,
					crypto,
					extendedListing: { defaultClaims: ["jwks"] },
					options: {
						logger: {
							debug() {},
							info() {},
							warn() {},
							error(message, context) {
								logs.push(
									message,
									JSON.stringify(context, (_name, value) =>
										value instanceof Error
											? { message: value.message, stack: value.stack, cause: value.cause }
											: value,
									),
								);
							},
						},
					},
				});
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				await subordinates.register(makeXListRecord(XLIST_SUB_B));
				for (const field of ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]) {
					await t.rejects(
						subordinates.update(
							XLIST_SUB_B,
							{
								jwks: { keys: [{ ...testPublicJwk(), [field]: secret }] },
							},
							Math.floor(Date.now() / 1000),
						),
						/jwks/,
					);
					const before = await subordinates.fetch(XLIST_SUB_B);
					const list = subordinates.list;
					subordinates.list = async () => ({
						items: [
							makeXListRecord(XLIST_SUB_B, {
								jwks: { keys: [{ ...testPublicJwk(), [field]: secret }] },
							}),
						],
					});
					for (const query of ["?claims=jwks", "", "?claims=jwks,subordinate_statement"]) {
						const response = await (await server).handler()(
							new Request(`${XLIST_BASE_URL}${query}`),
						);
						t.equal(response.status, 500, `${field}, ${query}`);
						t.equal(response.headers.get("content-type"), "application/json");
						const text = await response.text();
						t.false(text.includes(secret));
						t.deepEqual(
							JSON.parse(text),
							{
								error: "server_error",
								error_description: "Failed to build extended subordinate listing",
							},
							"no partial page is returned",
						);
					}
					const result = await (await server).listSubordinatesExtended({ claims: ["jwks"] });
					t.false(result.ok);
					if (!result.ok) t.equal(result.error.code, FederationErrorCode.ServerError);
					t.deepEqual(
						await subordinates.fetch(XLIST_SUB_B),
						before,
						"stored keys remain unchanged",
					);
					subordinates.list = list;
				}
				t.true(logs.length > 0);
				t.false(logs.join("\n").includes(secret), "logs contain no private values");
				const idOnly = await (await server).listSubordinatesExtended({ claims: [] });
				t.true(idOnly.ok);
				if (idOnly.ok)
					t.deepEqual(idOnly.value.immediate_subordinate_entities, [
						{ id: XLIST_SUB_A },
						{ id: XLIST_SUB_B },
					]);
			});

			test("JWKS publication rejects invalid sets from custom adapters", async (t) => {
				const { ctx, storage, subordinate: subordinates } = await createTestContext();
				const key = testPublicJwk();
				for (const jwks of [
					null,
					{},
					{ keys: [] },
					{ keys: [key, key] },
					{ keys: [{ ...key, kid: undefined }] },
					{ keys: [{ ...key, kid: "" }] },
					{ keys: [{ ...key, x: "invalid" }] },
					{ keys: [{ ...key, y: undefined }] },
					{ keys: [{ kty: "oct", kid: "symmetric", k: "private-value" }] },
					{ keys: [{ kty: "RSA", kid: "rsa", n: "AQ" }] },
					{ keys: [{ kty: "OKP", kid: "okp", crv: "Ed25519", x: "AQ" }] },
					{ toJSON: () => ({ keys: [{ ...key, d: "private-value" }] }) },
				]) {
					const record = { ...makeXListRecord(XLIST_SUB_A), jwks } as SubordinateRecord;
					const handler = createExtendedListHandler({
						...ctx,
						storage: {
							...storage,
							transaction: storage.transaction.bind(storage),
							subordinate: {
								fetch: subordinates.fetch.bind(subordinates),
								register: subordinates.register.bind(subordinates),
								update: subordinates.update.bind(subordinates),
								remove: subordinates.remove.bind(subordinates),
								list: async () => ({ items: [record] }),
							},
						},
					});
					const response = await handler(new Request(`${XLIST_BASE_URL}?claims=jwks`));
					t.equal(response.status, 500, JSON.stringify(jwks));
					t.equal(((await response.json()) as { error: string }).error, "server_error");
				}
			});

			test("JWKS publication preserves public sets, extensions and signed statement claims", async (t) => {
				const { ctx, subordinate: subordinates, publicKey } = await createTestContext();
				const handler = createExtendedListHandler(ctx);
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const publicKeys: JWK[] = [
					(await generateSigningKey("ES256")).publicKey,
					(await generateSigningKey("RS256")).publicKey,
					{
						kty: "OKP",
						kid: "okp",
						crv: "Ed25519",
						x: "fgaB8ZkBBnPX5tPXrPjiXPDDWKcn_hmvaoRh5C-NKDg",
					},
				];
				for (const key of publicKeys) {
					const jwks = {
						keys: [{ ...key, "example:key": "public-extension" }],
						"example:set": "public-extension",
					};
					await subordinates.update(XLIST_SUB_A, { jwks }, Math.floor(Date.now() / 1000));
					const before = await subordinates.fetch(XLIST_SUB_A);
					const response = await handler(
						new Request(`${XLIST_BASE_URL}?claims=jwks,subordinate_statement`),
					);
					t.equal(response.status, 200);
					const body = (await response.json()) as {
						immediate_subordinate_entities: Array<{ jwks: unknown; subordinate_statement: string }>;
					};
					const entry = body.immediate_subordinate_entities[0]!;
					t.deepEqual(entry.jwks, jwks);
					const verified = await verifyEntityStatement(
						entry.subordinate_statement,
						{
							keys: [publicKey],
						},
						{ engine: testEngine },
					);
					t.true(verified.ok);
					if (verified.ok) t.deepEqual(verified.value.payload.jwks, entry.jwks);
					t.deepEqual(await subordinates.fetch(XLIST_SUB_A), before);
				}
			});

			test("JWKS publication rejects custom serialization functions on stored keys", async (t) => {
				const { ctx, storage, subordinate: subordinates } = await createTestContext();
				let reads = 0;
				const publicSet = { keys: [testPublicJwk()] };
				const jwks = {
					...publicSet,
					toJSON() {
						reads++;
						return reads === 1 ? publicSet : { keys: [{ ...testPublicJwk(), d: "private-value" }] };
					},
				};
				const record = makeXListRecord(XLIST_SUB_A, { jwks });
				const handler = createExtendedListHandler({
					...ctx,
					storage: {
						...storage,
						transaction: storage.transaction.bind(storage),
						subordinate: {
							fetch: subordinates.fetch.bind(subordinates),
							register: subordinates.register.bind(subordinates),
							update: subordinates.update.bind(subordinates),
							remove: subordinates.remove.bind(subordinates),
							list: async () => ({ items: [record] }),
						},
					},
				});
				const response = await handler(new Request(`${XLIST_BASE_URL}?claims=jwks`));
				t.equal(response.status, 500);
				t.equal(reads, 0, "storage validation never invokes toJSON");
				t.false((await response.text()).includes("private-value"));
			});

			test("preserves fractional audit timestamps and inclusive time boundaries", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				const dates = [-0.5, 1500.25, 1500.5, 1500.75];
				const ids = [XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C, XLIST_SUB_D];
				for (const [index, id] of ids.entries())
					await subordinates.register(
						makeXListRecord(id, { createdAt: -0.5, updatedAt: dates[index]! }),
					);
				const handler = createExtendedListHandler(ctx);
				for (const [query, expected] of [
					["updated_after=1500.5", ids.slice(2)],
					["updated_before=1500.5", ids.slice(0, 3)],
					["updated_after=1.5005e3&updated_before=1500.5", [XLIST_SUB_C]],
					["updated_after=-0.5&updated_before=-0.5", [XLIST_SUB_A]],
				] as const) {
					const response = await handler(new Request(`${XLIST_BASE_URL}?claims=&${query}`));
					t.equal(response.status, 200, query);
					const body = (await response.json()) as {
						immediate_subordinate_entities: Array<{
							id: string;
							registered: number;
							updated: number;
						}>;
					};
					t.deepEqual(
						body.immediate_subordinate_entities.map(({ id }) => id),
						[...expected],
						query,
					);
					for (const entry of body.immediate_subordinate_entities) {
						t.equal(entry.registered, -0.5);
						t.equal(entry.updated, dates[ids.indexOf(entry.id as EntityId)]);
					}
				}
			});
			test("rejects malformed time filters and retains unsupported-feature errors", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createExtendedListHandler(ctx);
				const unsupported = createExtendedListHandler(ctx, { supportTimeFilters: false });
				for (const field of ["updated_after", "updated_before"]) {
					for (const raw of [
						"",
						" ",
						" 1",
						"1 ",
						"1\n",
						"1\r\n",
						"0x10",
						"1.5junk",
						"NaN",
						"Infinity",
						"-Infinity",
						"1e309",
					]) {
						const url = new URL(XLIST_BASE_URL);
						url.searchParams.set(field, raw);
						const response = await handler(new Request(url));
						t.equal(response.status, 400, `${field}=${raw}`);
						t.equal(((await response.json()) as { error: string }).error, "invalid_request");
					}
					const response = await unsupported(new Request(`${XLIST_BASE_URL}?${field}=-0.5`));
					t.equal(response.status, 400);
					t.equal(((await response.json()) as { error: string }).error, "unsupported_parameter");
				}
			});
			test("repeated trust mark types select the valid union across pages", async (t) => {
				const {
					ctx,
					subordinate: subordinates,
					trustMark: trustMarks,
				} = await createTestContext({
					options: { clock: { now: () => 2000 }, engine: testEngine },
				});
				const alpha = "https://marks.example/alpha";
				const beta = "https://marks.example/beta";
				for (const id of [
					XLIST_SUB_A,
					XLIST_SUB_B,
					XLIST_SUB_C,
					XLIST_SUB_D,
					XLIST_SUB_E,
					XLIST_SUB_F,
				]) {
					await subordinates.register(makeXListRecord(id));
				}
				for (const [subject, type, active, expiresAt] of [
					[XLIST_SUB_A, alpha, true, 3000],
					[XLIST_SUB_B, beta, true, 3000],
					[XLIST_SUB_C, alpha, true, 3000],
					[XLIST_SUB_C, beta, true, 3000],
					[XLIST_SUB_D, alpha, true, 2000],
					[XLIST_SUB_E, beta, false, 3000],
				] as const) {
					const record = {
						subject,
						trustMarkType: type,

						issuedAt: 1000,
						active,
						expiresAt,
					};
					await trustMarks.issue({ ...record, jwt: storedTrustMarkToken(record) });
				}
				const handler = createExtendedListHandler(ctx);
				const url = new URL(XLIST_BASE_URL);
				url.searchParams.set("claims", "");
				url.searchParams.set("limit", "1");
				for (const type of [alpha, beta, beta]) url.searchParams.append("trust_mark_type", type);
				const ids: string[] = [];
				for (let page = 0; page < 4; page++) {
					const res = await handler(new Request(url));
					t.equal(res.status, 200);
					const body = (await res.json()) as {
						immediate_subordinate_entities: Array<{ id: string }>;
						next?: string;
					};
					ids.push(...body.immediate_subordinate_entities.map(({ id }) => id));
					if (ids.length < 3) t.equal(typeof body.next, "string");
					if (body.next === undefined) break;
					url.searchParams.set("from", body.next);
				}
				t.deepEqual(ids, [XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C]);
			});

			test("unknown opaque and empty cursors return JSON page_not_found", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createExtendedListHandler(ctx);
				for (const from of ["unknown +/=cursor", ""]) {
					const url = new URL(XLIST_BASE_URL);
					url.searchParams.set("from", from);
					const res = await handler(new Request(url));
					t.equal(res.status, 404);
					t.equal(res.headers.get("content-type"), "application/json");
					t.equal(((await res.json()) as { error: string }).error, "page_not_found");
				}
			});
			test("returns 200 + application/json with immediate_subordinate_entities", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				await subordinates.register(makeXListRecord(XLIST_SUB_B));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(XLIST_BASE_URL));
				t.equal(res.status, 200);
				t.equal(res.headers.get("Content-Type"), "application/json");
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
				};
				t.equal(body.immediate_subordinate_entities.length, 2);
			});

			test("bare request returns id-only entries when defaultClaims is explicitly empty", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx, { defaultClaims: [] });
				const res = await handler(new Request(XLIST_BASE_URL));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<Record<string, unknown>>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.equal(entry.id, XLIST_SUB_A);
				t.notOk(
					"subordinate_statement" in entry,
					"subordinate_statement absent when defaultClaims=[]",
				);
				t.notOk("registered" in entry, "registered absent when not requested");
				t.notOk("updated" in entry, "updated absent when not requested");
			});

			test("bare request defaults to claims=[subordinate_statement] when defaultClaims unset", async (t) => {
				const { ctx, subordinate: subordinates, publicKey } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(XLIST_BASE_URL));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{
						id: string;
						subordinate_statement?: string;
					}>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.ok(entry.subordinate_statement, "subordinate_statement included by default");
				const verified = await verifyEntityStatement(
					entry.subordinate_statement as string,
					{ keys: [publicKey] },
					{ engine: testEngine, expectedTyp: JwtTyp.EntityStatement },
				);
				t.true(isOk(verified));
			});

			test("present-but-empty claims= is treated as user-supplied (no default substitution)", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?claims=`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<Record<string, unknown>>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.notOk(
					"subordinate_statement" in entry,
					"empty claims= prevents default substitution (MUST-NOT guard)",
				);
			});

			test("custom defaultClaims is respected on bare requests", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeXListRecord(XLIST_SUB_A, {
						metadata: { openid_relying_party: { client_id: "x" } },
					}),
				);
				const handler = createExtendedListHandler(ctx, { defaultClaims: ["metadata"] });
				const res = await handler(new Request(XLIST_BASE_URL));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string; metadata?: unknown }>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.deepEqual(entry.metadata, { openid_relying_party: { client_id: "x" } });
				t.notOk("subordinate_statement" in entry, "only configured defaultClaims are added");
			});

			test("includes signed subordinate_statement when claims=subordinate_statement", async (t) => {
				const { ctx, subordinate: subordinates, publicKey } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?claims=subordinate_statement`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string; subordinate_statement?: string }>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.ok(entry.subordinate_statement, "subordinate_statement present");
				const verified = await verifyEntityStatement(
					entry.subordinate_statement as string,
					{ keys: [publicKey] },
					{ engine: testEngine, expectedTyp: JwtTyp.EntityStatement },
				);
				t.true(isOk(verified), "subordinate_statement verifies against authority key");
				if (isOk(verified)) {
					t.equal(verified.value.payload.sub, XLIST_SUB_A);
					t.equal(verified.value.payload.iss, ENTITY_ID);
				}
			});

			test("MUST NOT include subordinate_statement when claims param omits it", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?claims=metadata`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<Record<string, unknown>>;
				};
				t.notOk("subordinate_statement" in body.immediate_subordinate_entities[0]!);
			});

			test("accepts comma-separated claims= as a single param", async (t) => {
				const { ctx, subordinate: subordinates, publicKey } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(
					new Request(`${XLIST_BASE_URL}?claims=subordinate_statement,metadata`),
				);
				t.equal(res.status, 200);
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{
						id: string;
						subordinate_statement?: string;
					}>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.ok(entry.subordinate_statement, "subordinate_statement included via comma syntax");
				const verified = await verifyEntityStatement(
					entry.subordinate_statement as string,
					{ keys: [publicKey] },
					{ engine: testEngine, expectedTyp: JwtTyp.EntityStatement },
				);
				t.true(isOk(verified));
			});

			test("comma-separated and repeated claims= produce identical responses", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeXListRecord(XLIST_SUB_A, {
						metadata: { openid_relying_party: { client_id: "x" } },
					}),
				);
				const handler = createExtendedListHandler(ctx);

				const commaRes = await handler(
					new Request(`${XLIST_BASE_URL}?claims=metadata,constraints`),
				);
				const repeatedRes = await handler(
					new Request(`${XLIST_BASE_URL}?claims=metadata&claims=constraints`),
				);
				const commaBody = (await commaRes.json()) as Record<string, unknown>;
				const repeatedBody = (await repeatedRes.json()) as Record<string, unknown>;
				t.deepEqual(commaBody, repeatedBody);
			});

			test("comma syntax tolerates empty tokens", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(
					new Request(`${XLIST_BASE_URL}?claims=,metadata,,subordinate_statement,`),
				);
				t.equal(res.status, 200);
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<Record<string, unknown>>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.ok("subordinate_statement" in entry, "subordinate_statement present");
			});

			test("audit_timestamps=true returns registered + updated for every entity", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeXListRecord(XLIST_SUB_A, { createdAt: 100, updatedAt: 200 }),
				);
				await subordinates.register(
					makeXListRecord(XLIST_SUB_B, { createdAt: 300, updatedAt: 400 }),
				);
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?audit_timestamps=true`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{
						id: string;
						registered: number;
						updated: number;
					}>;
				};
				t.equal(body.immediate_subordinate_entities.length, 2);
				for (const entry of body.immediate_subordinate_entities) {
					t.ok(Number.isInteger(entry.registered));
					t.ok(Number.isInteger(entry.updated));
				}
			});

			test("emits registered/updated as exact NumericDate from record (no ms→s conversion)", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeXListRecord(XLIST_SUB_A, {
						createdAt: 1_700_000_000,
						updatedAt: 1_700_000_500,
					}),
				);
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?audit_timestamps=true`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{
						id: string;
						registered: number;
						updated: number;
					}>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.equal(entry.registered, 1_700_000_000);
				t.equal(entry.updated, 1_700_000_500);
			});

			test("audit_timestamps unsupported by config returns 400 unsupported_parameter", async (t) => {
				const { ctx } = await createTestContext();
				const cfg: ExtendedListingConfig = { supportAuditTimestamps: false };
				const handler = createExtendedListHandler(ctx, cfg);
				const res = await handler(new Request(`${XLIST_BASE_URL}?audit_timestamps=true`));
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, "unsupported_parameter");
			});

			test("updated_after / updated_before unsupported by config returns 400 unsupported_parameter", async (t) => {
				const { ctx } = await createTestContext();
				const cfg: ExtendedListingConfig = { supportTimeFilters: false };
				const handler = createExtendedListHandler(ctx, cfg);
				const r1 = await handler(new Request(`${XLIST_BASE_URL}?updated_after=1000`));
				t.equal(r1.status, 400);
				t.equal(((await r1.json()) as Record<string, string>).error, "unsupported_parameter");
				const r2 = await handler(new Request(`${XLIST_BASE_URL}?updated_before=1000`));
				t.equal(r2.status, 400);
				t.equal(((await r2.json()) as Record<string, string>).error, "unsupported_parameter");
			});

			test("from=unknown returns 404 page_not_found", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(
					new Request(`${XLIST_BASE_URL}?from=${encodeURIComponent("https://nope.example.com")}`),
				);
				t.equal(res.status, 404);
				t.equal(res.headers.get("Content-Type"), "application/json");
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, "page_not_found");
			});

			test("from resumes from cursor (inclusive)", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				await subordinates.register(makeXListRecord(XLIST_SUB_B));
				await subordinates.register(makeXListRecord(XLIST_SUB_C));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(
					new Request(`${XLIST_BASE_URL}?from=${encodeURIComponent(XLIST_SUB_B)}`),
				);
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
				};
				t.deepEqual(
					body.immediate_subordinate_entities.map((e) => e.id),
					[XLIST_SUB_B, XLIST_SUB_C],
				);
			});

			test("limit caps the page size; next present when more remain", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				await subordinates.register(makeXListRecord(XLIST_SUB_B));
				await subordinates.register(makeXListRecord(XLIST_SUB_C));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?limit=2`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
					next?: string;
				};
				t.equal(body.immediate_subordinate_entities.length, 2);
				t.equal(body.immediate_subordinate_entities[0]!.id, XLIST_SUB_A);
				t.equal(body.immediate_subordinate_entities[1]!.id, XLIST_SUB_B);
				t.equal(body.next, XLIST_SUB_C);
			});

			test("next absent when results fit in the page", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				await subordinates.register(makeXListRecord(XLIST_SUB_B));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?limit=10`));
				const body = (await res.json()) as Record<string, unknown>;
				t.notOk("next" in body, "next omitted when the result is exhausted");
			});

			test("updated_after filters older records", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A, { updatedAt: 1000 }));
				await subordinates.register(makeXListRecord(XLIST_SUB_B, { updatedAt: 2000 }));
				await subordinates.register(makeXListRecord(XLIST_SUB_C, { updatedAt: 3000 }));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?updated_after=1500`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
				};
				t.deepEqual(
					body.immediate_subordinate_entities.map((e) => e.id),
					[XLIST_SUB_B, XLIST_SUB_C],
				);
			});

			test("updated_before filters newer records", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A, { updatedAt: 1000 }));
				await subordinates.register(makeXListRecord(XLIST_SUB_B, { updatedAt: 2000 }));
				await subordinates.register(makeXListRecord(XLIST_SUB_C, { updatedAt: 3000 }));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?updated_before=2500`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
				};
				t.deepEqual(
					body.immediate_subordinate_entities.map((e) => e.id),
					[XLIST_SUB_A, XLIST_SUB_B],
				);
			});

			test("inherits entity_type filter from base endpoint", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeXListRecord(XLIST_SUB_A, { entityTypes: [EntityType.OpenIDProvider] }),
				);
				await subordinates.register(
					makeXListRecord(XLIST_SUB_B, { entityTypes: [EntityType.OpenIDRelyingParty] }),
				);
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?entity_type=openid_provider`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
				};
				t.deepEqual(
					body.immediate_subordinate_entities.map((e) => e.id),
					[XLIST_SUB_A],
				);
			});

			test("accepts a custom entity_type value instead of rejecting it", async (t) => {
				// Ext-Listing §3.2 inherits the base §8.2.1 entity_type parameter;
				// Federation §5.1 keeps its value space open (no registry).
				const { ctx, subordinate: subordinates } = await createTestContext();
				const customType = "https://extensions.example.com/custom_wallet_type";
				await subordinates.register(makeXListRecord(XLIST_SUB_A, { entityTypes: [customType] }));
				await subordinates.register(
					makeXListRecord(XLIST_SUB_B, { entityTypes: [EntityType.OpenIDRelyingParty] }),
				);
				const handler = createExtendedListHandler(ctx);
				const res = await handler(
					new Request(`${XLIST_BASE_URL}?entity_type=${encodeURIComponent(customType)}`),
				);
				t.equal(res.status, 200);
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
				};
				t.deepEqual(
					body.immediate_subordinate_entities.map((e) => e.id),
					[XLIST_SUB_A],
				);
			});

			test("inherits intermediate filter from base endpoint", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A, { isIntermediate: true }));
				await subordinates.register(makeXListRecord(XLIST_SUB_B, { isIntermediate: false }));
				await subordinates.register(makeXListRecord(XLIST_SUB_C));
				const handler = createExtendedListHandler(ctx);
				for (const [query, expected] of [
					["", [XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C]],
					["?intermediate=true", [XLIST_SUB_A]],
					["?intermediate=false", [XLIST_SUB_B]],
				] satisfies [string, string[]][]) {
					const res = await handler(new Request(`${XLIST_BASE_URL}${query}`));
					const body = (await res.json()) as {
						immediate_subordinate_entities: Array<{ id: string }>;
					};
					t.deepEqual(
						body.immediate_subordinate_entities.map((entity) => entity.id),
						expected,
						query,
					);
				}
			});

			test("inherits trust_marked filter from base endpoint", async (t) => {
				const { ctx, subordinate: subordinates, trustMark: trustMarks } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				await subordinates.register(makeXListRecord(XLIST_SUB_B));
				const record = {
					trustMarkType: "https://trust.example.com/mark",
					subject: XLIST_SUB_A,

					issuedAt: Math.floor(Date.now() / 1000),
					active: true,
				};
				await trustMarks.issue({ ...record, jwt: storedTrustMarkToken(record) });
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?trust_marked=true`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
				};
				t.deepEqual(
					body.immediate_subordinate_entities.map((e) => e.id),
					[XLIST_SUB_A],
				);
			});

			test("claims=trust_marks attaches active trust marks per entity", async (t) => {
				const {
					ctx,
					subordinate: subordinates,
					trustMark: trustMarks,
					signingKey,
				} = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const issuedAt = Math.floor(Date.now() / 1000);
				const jwt = await signEntityStatement(
					{
						iss: ENTITY_ID,
						sub: XLIST_SUB_A,
						trust_mark_type: "https://trust.example.com/mark",
						iat: issuedAt,
					},
					new SigningEntryFixture(signingKey),
					{ typ: JwtTyp.TrustMark },
				);
				await trustMarks.issue({
					trustMarkType: "https://trust.example.com/mark",
					subject: XLIST_SUB_A,
					jwt,
					issuedAt,
					active: true,
				});
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?claims=trust_marks`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{
						id: string;
						trust_marks?: Array<{ trust_mark_type: string; trust_mark: string }>;
					}>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.ok(Array.isArray(entry.trust_marks), "trust_marks array present");
				t.equal(entry.trust_marks!.length, 1);
				t.equal(entry.trust_marks![0]!.trust_mark_type, "https://trust.example.com/mark");
				t.equal(entry.trust_marks![0]!.trust_mark, jwt);
			});

			test("claims=trust_marks returns empty array when subject has no active marks", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?claims=trust_marks`));
				t.equal(res.status, 200);
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{
						id: string;
						trust_marks?: Array<unknown>;
					}>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.deepEqual(entry.trust_marks, []);
			});

			test("claims=trust_marks returns an empty selection when trust mark capability is absent", async (t) => {
				const storage = memoryStorage({ engine: testEngine });
				const { ctx } = await createTestContext({ storage });
				await storage.subordinate.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?claims=trust_marks`));
				t.equal(res.status, 200);
				t.equal(res.headers.get("Content-Type"), "application/json");
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ trust_marks: unknown[] }>;
				};
				t.deepEqual(body.immediate_subordinate_entities[0]?.trust_marks, []);
			});

			test("claims=metadata attaches subordinate metadata", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeXListRecord(XLIST_SUB_A, {
						metadata: { openid_relying_party: { client_id: "x" } },
					}),
				);
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?claims=metadata`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string; metadata?: unknown }>;
				};
				t.deepEqual(body.immediate_subordinate_entities[0]!.metadata, {
					openid_relying_party: { client_id: "x" },
				});
			});

			test("unknown claim names are silently ignored", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?claims=not_a_real_claim`));
				t.equal(res.status, 200);
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<Record<string, unknown>>;
				};
				t.notOk("not_a_real_claim" in body.immediate_subordinate_entities[0]!);
			});

			test("critical operator lists are published while absent crit remains omitted", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeXListRecord(XLIST_SUB_A, {
						metadataPolicyCrit: ["custom-policy-op"],
					}),
				);
				const handler = createExtendedListHandler(ctx);
				const res = await handler(
					new Request(`${XLIST_BASE_URL}?claims=crit,metadata_policy_crit`),
				);
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{
						id: string;
						crit?: string[];
						metadata_policy_crit?: string[];
					}>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.strictEqual(entry.crit, undefined);
				t.deepEqual(entry.metadata_policy_crit, ["custom-policy-op"]);
			});

			test("claims=iss,sub,iat,exp surfaces synthetic top-level claims per entity", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const before = Math.floor(Date.now() / 1000);
				const res = await handler(new Request(`${XLIST_BASE_URL}?claims=iss,sub,iat,exp`));
				const after = Math.floor(Date.now() / 1000);
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{
						id: string;
						iss: string;
						sub: string;
						iat: number;
						exp: number;
					}>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.equal(entry.iss, ENTITY_ID);
				t.equal(entry.sub, XLIST_SUB_A);
				t.equal(entry.sub, entry.id, "sub matches id field");
				t.ok(entry.iat >= before - 1 && entry.iat <= after + 1, "iat within real-time window");
				t.true(entry.exp > entry.iat, "exp > iat");
			});

			test("claims=iat,exp,subordinate_statement aligns synthetic values with the JWT", async (t) => {
				const { ctx, subordinate: subordinates, publicKey } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(
					new Request(`${XLIST_BASE_URL}?claims=iat,exp,subordinate_statement`),
				);
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{
						id: string;
						iat: number;
						exp: number;
						subordinate_statement: string;
					}>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				const verified = await verifyEntityStatement(
					entry.subordinate_statement,
					{ keys: [publicKey] },
					{ engine: testEngine, expectedTyp: JwtTyp.EntityStatement },
				);
				t.true(isOk(verified));
				if (isOk(verified)) {
					t.equal(verified.value.payload.iat, entry.iat, "top-level iat matches JWT iat");
					t.equal(verified.value.payload.exp, entry.exp, "top-level exp matches JWT exp");
				}
			});

			test("synthetic iat/exp are identical across all entries in a single response", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				await subordinates.register(makeXListRecord(XLIST_SUB_B));
				await subordinates.register(makeXListRecord(XLIST_SUB_C));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?claims=iat,exp`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ iat: number; exp: number }>;
				};
				const iats = new Set(body.immediate_subordinate_entities.map((e) => e.iat));
				const exps = new Set(body.immediate_subordinate_entities.map((e) => e.exp));
				t.equal(iats.size, 1, "iat snapshot stable across page");
				t.equal(exps.size, 1, "exp snapshot stable across page");
			});

			test("out-of-scope top-level claims are silently dropped per entity (no 400)", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				const handler = createExtendedListHandler(ctx);
				const res = await handler(
					new Request(
						`${XLIST_BASE_URL}?claims=authority_hints,trust_mark_issuers,trust_mark_owners,aud,trust_anchor`,
					),
				);
				t.equal(res.status, 200);
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<Record<string, unknown>>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				for (const dropped of [
					"authority_hints",
					"trust_mark_issuers",
					"trust_mark_owners",
					"aud",
					"trust_anchor",
				]) {
					t.notOk(dropped in entry, `${dropped} absent`);
				}
			});

			test("updated_after alone auto-includes registered+updated per entity (RECOMMENDED)", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeXListRecord(XLIST_SUB_A, { createdAt: 1_000, updatedAt: 2_000 }),
				);
				await subordinates.register(
					makeXListRecord(XLIST_SUB_B, { createdAt: 3_000, updatedAt: 4_000 }),
				);
				const handler = createExtendedListHandler(ctx, { defaultClaims: [] });
				const res = await handler(new Request(`${XLIST_BASE_URL}?updated_after=500`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{
						id: string;
						registered: number;
						updated: number;
					}>;
				};
				for (const entry of body.immediate_subordinate_entities) {
					t.ok(Number.isInteger(entry.registered));
					t.ok(Number.isInteger(entry.updated));
				}
			});

			test("updated_before alone auto-includes registered+updated per entity (RECOMMENDED)", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeXListRecord(XLIST_SUB_A, { createdAt: 1_000, updatedAt: 2_000 }),
				);
				const handler = createExtendedListHandler(ctx, { defaultClaims: [] });
				const res = await handler(new Request(`${XLIST_BASE_URL}?updated_before=10000`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{
						id: string;
						registered?: number;
						updated?: number;
					}>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.equal(entry.registered, 1_000);
				t.equal(entry.updated, 2_000);
			});

			test("explicit audit_timestamps=false suppresses even when updated_after is present", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeXListRecord(XLIST_SUB_A, { createdAt: 1_000, updatedAt: 2_000 }),
				);
				const handler = createExtendedListHandler(ctx, { defaultClaims: [] });
				const res = await handler(
					new Request(`${XLIST_BASE_URL}?updated_after=500&audit_timestamps=false`),
				);
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<Record<string, unknown>>;
				};
				const entry = body.immediate_subordinate_entities[0]!;
				t.notOk("registered" in entry, "registered suppressed by explicit false");
				t.notOk("updated" in entry, "updated suppressed by explicit false");
			});

			test("updated_after with supportTimeFilters=false returns 400 unsupported_parameter (application/json)", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createExtendedListHandler(ctx, { supportTimeFilters: false });
				const res = await handler(new Request(`${XLIST_BASE_URL}?updated_after=1000`));
				t.equal(res.status, 400);
				t.equal(res.headers.get("Content-Type"), "application/json");
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, "unsupported_parameter");
			});

			test("updated_before with supportTimeFilters=false returns 400 unsupported_parameter (application/json)", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createExtendedListHandler(ctx, { supportTimeFilters: false });
				const res = await handler(new Request(`${XLIST_BASE_URL}?updated_before=1000`));
				t.equal(res.status, 400);
				t.equal(res.headers.get("Content-Type"), "application/json");
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, "unsupported_parameter");
			});

			test("audit_timestamps=true with supportAuditTimestamps=false returns 400 (application/json)", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createExtendedListHandler(ctx, { supportAuditTimestamps: false });
				const res = await handler(new Request(`${XLIST_BASE_URL}?audit_timestamps=true`));
				t.equal(res.status, 400);
				t.equal(res.headers.get("Content-Type"), "application/json");
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, "unsupported_parameter");
			});

			test("consistent ordering across paginated calls (concatenation equals full sorted list)", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeXListRecord(XLIST_SUB_D));
				await subordinates.register(makeXListRecord(XLIST_SUB_A));
				await subordinates.register(makeXListRecord(XLIST_SUB_C));
				await subordinates.register(makeXListRecord(XLIST_SUB_B));
				const handler = createExtendedListHandler(ctx);
				const pageOne = (await (
					await handler(new Request(`${XLIST_BASE_URL}?limit=2`))
				).json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
					next?: string;
				};
				t.equal(pageOne.immediate_subordinate_entities.length, 2);
				t.ok(pageOne.next, "next present");
				const pageTwo = (await (
					await handler(
						new Request(
							`${XLIST_BASE_URL}?limit=2&from=${encodeURIComponent(pageOne.next as string)}`,
						),
					)
				).json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
					next?: string;
				};
				t.notOk(pageTwo.next, "no more pages");
				t.deepEqual(
					[
						...pageOne.immediate_subordinate_entities.map((e) => e.id),
						...pageTwo.immediate_subordinate_entities.map((e) => e.id),
					],
					[XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C, XLIST_SUB_D],
				);
			});

			test("page-fill: trust-mark filter does not under-fill the page when more items exist", async (t) => {
				const { ctx, subordinate: subordinates, trustMark: trustMarks } = await createTestContext();
				for (const sub of [
					XLIST_SUB_A,
					XLIST_SUB_B,
					XLIST_SUB_C,
					XLIST_SUB_D,
					XLIST_SUB_E,
					XLIST_SUB_F,
				]) {
					await subordinates.register(makeXListRecord(sub));
				}
				for (const sub of [XLIST_SUB_A, XLIST_SUB_D, XLIST_SUB_E]) {
					const record = {
						trustMarkType: "https://trust.example.com/mark",
						subject: sub,

						issuedAt: 0,
						active: true,
					};
					await trustMarks.issue({ ...record, jwt: storedTrustMarkToken(record) });
				}
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?limit=3&trust_marked=true`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
					next?: string;
				};
				t.deepEqual(
					body.immediate_subordinate_entities.map((e) => e.id),
					[XLIST_SUB_A, XLIST_SUB_D, XLIST_SUB_E],
				);
				t.equal(body.next, undefined);
			});

			test("page-fill: next is the first un-emitted entityId past the page", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				for (const sub of [XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C, XLIST_SUB_D, XLIST_SUB_E]) {
					await subordinates.register(makeXListRecord(sub));
				}
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?limit=3`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
					next?: string;
				};
				t.deepEqual(
					body.immediate_subordinate_entities.map((e) => e.id),
					[XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C],
				);
				t.equal(body.next, XLIST_SUB_D);
			});

			test("page-fill: trust-mark filter consumes everything in last drained page, next undefined", async (t) => {
				const { ctx, subordinate: subordinates, trustMark: trustMarks } = await createTestContext();
				for (const sub of [XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C, XLIST_SUB_D, XLIST_SUB_E]) {
					await subordinates.register(makeXListRecord(sub));
				}
				for (const sub of [XLIST_SUB_A, XLIST_SUB_E]) {
					const record = {
						trustMarkType: "https://trust.example.com/mark",
						subject: sub,

						issuedAt: 0,
						active: true,
					};
					await trustMarks.issue({ ...record, jwt: storedTrustMarkToken(record) });
				}
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?limit=2&trust_marked=true`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
					next?: string;
				};
				t.deepEqual(
					body.immediate_subordinate_entities.map((e) => e.id),
					[XLIST_SUB_A, XLIST_SUB_E],
				);
				t.equal(body.next, undefined);
			});

			test("storage-level trust filtering reports exhaustion without scan cursors", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				for (const sub of [
					XLIST_SUB_A,
					XLIST_SUB_B,
					XLIST_SUB_C,
					XLIST_SUB_D,
					XLIST_SUB_E,
					XLIST_SUB_F,
				]) {
					await subordinates.register(makeXListRecord(sub));
				}
				// No records carry trust marks, so the adapter returns an exhausted result directly.
				const handler = createExtendedListHandler(ctx, {
					maxStorePagesPerRequest: 2,
					storeBatchSize: 2,
				});
				const res = await handler(new Request(`${XLIST_BASE_URL}?limit=10&trust_marked=true`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
					next?: string;
				};
				t.equal(body.immediate_subordinate_entities.length, 0);
				t.equal(body.next, undefined);
			});

			test("page-fill: cap-exit cursor resumes correctly (no skips, no duplicates)", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				for (const sub of [XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C, XLIST_SUB_D, XLIST_SUB_E]) {
					await subordinates.register(makeXListRecord(sub));
				}
				const handler = createExtendedListHandler(ctx, {
					maxStorePagesPerRequest: 1,
					storeBatchSize: 2,
				});
				const first = (await (await handler(new Request(`${XLIST_BASE_URL}?limit=10`))).json()) as {
					immediate_subordinate_entities: Array<{ id: string }>;
					next?: string;
				};
				t.equal(first.immediate_subordinate_entities.length, 2);
				t.ok(first.next, "cap-exit cursor present");
				// Resume from the page-scan limit cursor without skipping or duplicating records.
				const handler2 = createExtendedListHandler(ctx);
				const rest = (await (
					await handler2(
						new Request(
							`${XLIST_BASE_URL}?from=${encodeURIComponent(first.next as string)}&limit=10`,
						),
					)
				).json()) as { immediate_subordinate_entities: Array<{ id: string }> };
				const concatenated = [
					...first.immediate_subordinate_entities.map((e) => e.id),
					...rest.immediate_subordinate_entities.map((e) => e.id),
				];
				const sorted = [XLIST_SUB_A, XLIST_SUB_B, XLIST_SUB_C, XLIST_SUB_D, XLIST_SUB_E].sort();
				t.deepEqual(concatenated, sorted);
			});

			test("defaultPageSize caps the response when client omits limit", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				for (let i = 0; i < 6; i++) {
					await subordinates.register(
						makeXListRecord(entityId(`https://sub-${String(i).padStart(2, "0")}.example.com`)),
					);
				}
				const handler = createExtendedListHandler(ctx, { defaultPageSize: 3 });
				const res = await handler(new Request(XLIST_BASE_URL));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<unknown>;
					next?: string;
				};
				t.equal(body.immediate_subordinate_entities.length, 3);
				t.ok(body.next, "next present when more records remain");
			});

			test("client limit exceeding maxPageSize is clamped", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				for (let i = 0; i < 6; i++) {
					await subordinates.register(
						makeXListRecord(entityId(`https://sub-${String(i).padStart(2, "0")}.example.com`)),
					);
				}
				const handler = createExtendedListHandler(ctx, { maxPageSize: 2 });
				const res = await handler(new Request(`${XLIST_BASE_URL}?limit=10000`));
				const body = (await res.json()) as {
					immediate_subordinate_entities: Array<unknown>;
					next?: string;
				};
				t.equal(body.immediate_subordinate_entities.length, 2, "clamped to maxPageSize");
				t.ok(body.next);
			});

			test("rejects POST with 405", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(XLIST_BASE_URL, { method: "POST" }));
				t.equal(res.status, 405);
			});

			test("rejects negative limit with 400 invalid_request", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?limit=-1`));
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, "invalid_request");
			});

			test("rejects non-numeric updated_after with 400 invalid_request", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(`${XLIST_BASE_URL}?updated_after=yesterday`));
				t.equal(res.status, 400);
				const body = (await res.json()) as Record<string, string>;
				t.equal(body.error, "invalid_request");
			});

			test("includes standard security headers", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createExtendedListHandler(ctx);
				const res = await handler(new Request(XLIST_BASE_URL));
				t.equal(res.headers.get("Cache-Control"), "no-store");
				t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
			});

			test("returns 404 when extended listing is explicitly disabled", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createExtendedListHandler(ctx, { enabled: false });
				const res = await handler(new Request(XLIST_BASE_URL));
				t.equal(res.status, 404);
			});
		});
	}
};
