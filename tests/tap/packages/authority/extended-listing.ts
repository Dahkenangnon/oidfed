import type { SubordinateRecord, SubordinateStore } from "@oidfed/core";
import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import {
	createExtendedListHandler,
	type ExtendedListingConfig,
} from "../../../../packages/authority/src/endpoints/extended-list.js";
import { createListHandler } from "../../../../packages/authority/src/endpoints/list.js";
import type * as AuthorityPublic from "../../../../packages/authority/src/index.js";
import { Intermediate, TrustAnchor } from "../../../../packages/authority/src/index.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	type ExtendedListResponse,
	entityId,
	FederationErrorCode,
	fetchExtendedSubordinatesList,
} from "../../../../packages/core/src/index.js";
import { memoryStorage, storedTrustMarkToken } from "../../../storage-fixtures.js";
import { LEAF_ID, TA_ID } from "../../fixtures/index.js";
import { fixtureHostConfig, testEngine } from "../../fixtures/software-crypto.js";
import { createTestContext, ENTITY_ID, testPublicJwk } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("authority / extended listing extensions", () => {
		const c = CorePublic;
		async function fixture(extendedListing?: ExtendedListingConfig) {
			const f = await createTestContext();
			const config = {
				entityId: f.ctx.entityId,
				crypto: f.crypto,
				storage: f.storage,
				metadata: {
					federation_entity: {
						...f.ctx.metadata.federation_entity,
						federation_extended_list_endpoint: `${ENTITY_ID}/extended`,
					},
				},
				extendedListing,
			};
			return { ...f, config, authority: await TrustAnchor.create(fixtureHostConfig(config)) };
		}
		test("cursor storage failures return errors through HTTP and both authority APIs", async (t) => {
			const f = await fixture();
			await f.authority.registerSubordinate({ entityId: LEAF_ID, jwks: { keys: [f.publicKey] } });
			const intermediate = await Intermediate.create(
				fixtureHostConfig({ ...f.config, authorityHints: [TA_ID] }),
			);
			t.true((await f.authority.listSubordinatesExtended({ from: LEAF_ID, claims: [] })).ok);
			const missing = await f.authority.handleRequest(
				new Request(`${ENTITY_ID}/extended?from=unknown`),
			);
			t.equal(missing.status, 404);
			t.equal(((await missing.json()) as { error: string }).error, "page_not_found");
			f.subordinate.fetch = async () => {
				throw new Error("private database details");
			};
			for (const authority of [f.authority, intermediate]) {
				const result = await authority.listSubordinatesExtended({ from: LEAF_ID, claims: [] });
				t.false(result.ok);
				if (!result.ok) {
					t.equal(result.error.code, "server_error");
					t.false(result.error.description.includes("database"));
				}
				const response = await authority.handleRequest(
					new Request(`${ENTITY_ID}/extended?from=${encodeURIComponent(LEAF_ID)}`),
				);
				t.equal(response.status, 500);
				t.equal(((await response.json()) as { error: string }).error, "server_error");
			}
		});
		test("local and HTTP calls accept extension entity types and repeated custom filters", async (t) => {
			const campus: AuthorityPublic.ExtendedListingRequestFilter = {
				parse: (values) => c.ok([...values]),
				matches: (record, value) =>
					Array.isArray(value) && value.includes(record.additionalClaims?.campus),
			};
			const f = await fixture({ requestFilters: { campus } });
			for (const [n, location] of ["north", "south"].entries())
				await f.authority.registerSubordinate({
					entityId: entityId(`https://member${n}.example`),
					jwks: { keys: [f.publicKey] },
					entityTypes: ["custom_protocol"],
					additionalClaims: { campus: location },
				});
			const params = { entityType: "custom_protocol", claims: ["campus"] };
			const options = { additionalParameters: { campus: ["north", "west"] } };
			const local = await f.authority.listSubordinatesExtended(params, options);
			t.true(local.ok);
			if (local.ok)
				t.deepEqual(local.value.immediate_subordinate_entities, [
					{ id: "https://member0.example", campus: "north" },
				]);
			const remote = await fetchExtendedSubordinatesList(`${ENTITY_ID}/extended`, params, {
				engine: testEngine,
				...options,
				httpClient: async (url, init) =>
					f.authority.handleRequest(createFederationRequest(url, init)),
			});
			t.deepEqual(remote, local);
			const intermediate = await Intermediate.create(
				fixtureHostConfig({ ...f.config, authorityHints: [TA_ID] }),
			);
			t.deepEqual(await intermediate.listSubordinatesExtended(params, options), local);
			const conflict = await f.authority.listSubordinatesExtended(params, {
				additionalParameters: { entity_type: "other" },
			});
			t.false(conflict.ok);
			const credentials = await f.authority.listSubordinatesExtended(params, {
				additionalParameters: { client_secret: "secret" },
			});
			t.false(credentials.ok);
		});
		test("selected stored claims preserve JSON names and cannot replace listing fields", async (t) => {
			const before = Object.getOwnPropertyDescriptors(Object.prototype);
			const f = await fixture({ defaultClaims: ["x_access"] });
			const extensions = JSON.parse(
				'{"x_access":{"roles":["student"]},"__proto__":{"polluted":true},"constructor":"safe","toString":"data","id":"wrong","registered":-1,"updated":-1}',
			);
			await f.authority.registerSubordinate({
				entityId: LEAF_ID,
				jwks: { keys: [f.publicKey] },
				additionalClaims: extensions,
			});
			extensions.x_access.roles.push("mutated");
			const result = await f.authority.listSubordinatesExtended({
				claims: [...Object.keys(extensions), "subordinate_statement", "missing"],
				auditTimestamps: true,
			});
			t.true(result.ok);
			if (result.ok) {
				const row = result.value.immediate_subordinate_entities[0]!;
				t.equal(row.id, LEAF_ID);
				t.notEqual(row.registered, -1);
				t.notEqual(row.updated, -1);
				t.deepEqual(row.x_access, { roles: ["student"] });
				t.true(Object.hasOwn(row, "__proto__"));
				t.deepEqual(Object.getOwnPropertyDescriptor(row, "__proto__")?.value, { polluted: true });
				t.equal(row.constructor as unknown, "safe");
				t.equal(row.toString as unknown, "data");
				t.false(Object.hasOwn(row, "missing"));
				const jwt = decodeEntityStatement(row.subordinate_statement as string);
				t.true(jwt.ok);
				if (jwt.ok) t.equal(jwt.value.payload.id, "wrong", "SS extension remains intact");
			}
			const defaults = await f.authority.listSubordinatesExtended();
			if (defaults.ok)
				t.deepEqual(defaults.value.immediate_subordinate_entities, [
					{ id: LEAF_ID, x_access: { roles: ["student"] } },
				]);
			const minimal = await f.authority.listSubordinatesExtended({ claims: [] });
			if (minimal.ok) t.deepEqual(minimal.value.immediate_subordinate_entities, [{ id: LEAF_ID }]);
			t.deepEqual(
				Object.entries(Object.getOwnPropertyDescriptors(Object.prototype)),
				Object.entries(before),
			);
		});
		test("stored extension claims count against the byte limit across pages", async (t) => {
			const f = await fixture({ maxResponseBytes: 700 });
			for (let i = 0; i < 3; i++)
				await f.authority.registerSubordinate({
					entityId: entityId(`https://member${i}.example`),
					jwks: { keys: [f.publicKey] },
					additionalClaims: { detail: "é".repeat(200) },
				});
			const ids: string[] = [];
			let from: string | undefined;
			for (let i = 0; i < 4; i++) {
				const response = await f.authority.handleRequest(
					new Request(
						`${ENTITY_ID}/extended?claims=detail${from ? `&from=${encodeURIComponent(from)}` : ""}`,
					),
				);
				t.equal(response.status, 200);
				const text = await response.text();
				t.true(new TextEncoder().encode(text).length <= 700);
				const page = JSON.parse(text) as ExtendedListResponse;
				ids.push(...page.immediate_subordinate_entities.map((r) => r.id));
				from = page.next;
				if (!from) break;
			}
			t.deepEqual(
				ids,
				[0, 1, 2].map((i) => `https://member${i}.example`),
			);
		});
		test("custom filters preserve sparse inclusive pagination and the scan budget", async (t) => {
			for (const cap of [1, 2, 16]) {
				let parsed = 0;
				const f = await fixture({
					defaultPageSize: 1,
					storeBatchSize: 2,
					maxStorePagesPerRequest: cap,
					requestFilters: {
						campus: {
							parse: (values) => {
								parsed++;
								return c.ok([...values]);
							},
							matches: (r, v) => Array.isArray(v) && v.includes(r.additionalClaims?.campus),
						},
						enrolled: {
							parse: () => c.ok(true),
							matches: (r) => r.additionalClaims?.enrolled === true,
						},
					},
				});
				for (let i = 0; i < 8; i++)
					await f.authority.registerSubordinate({
						entityId: entityId(`https://member${i}.example`),
						jwks: { keys: [f.publicKey] },
						additionalClaims: { campus: i % 2 ? "north" : "south", enrolled: i > 2 },
					});
				let calls = 0;
				const original = f.subordinate.list.bind(f.subordinate);
				f.subordinate.list = async (...args) => {
					calls++;
					return original(...args);
				};
				const ids: string[] = [];
				let from: string | undefined;
				let pages = 0;
				for (; pages < 10; ) {
					const before = calls;
					const result = await f.authority.listSubordinatesExtended(
						{ from, claims: [] },
						{ additionalParameters: { campus: "north", enrolled: "yes" } },
					);
					pages++;
					t.true(result.ok);
					if (!result.ok) break;
					t.true(calls - before <= cap);
					t.true(result.value.immediate_subordinate_entities.length <= 1);
					ids.push(...result.value.immediate_subordinate_entities.map((r) => r.id));
					t.notEqual(result.value.next, from === undefined ? "not-a-cursor" : from);
					from = result.value.next;
					if (!from) break;
				}
				t.deepEqual(
					ids,
					[3, 5, 7].map((i) => `https://member${i}.example`),
				);
				t.equal(parsed, pages, "parse once per request, including empty scan pages");
			}
		});
		test("filters validate empty requests, contain callback failures and protect snapshots", async (t) => {
			const f = await fixture();
			let reads = 0;
			const list = f.subordinate.list.bind(f.subordinate);
			f.subordinate.list = async (...args) => {
				reads++;
				return list(...args);
			};
			const request = () => new Request(`${ENTITY_ID}/extended?campus=north&claims=`);
			const invalid = createExtendedListHandler(f.ctx, {
				requestFilters: {
					campus: {
						parse: () =>
							c.err(c.federationError(FederationErrorCode.InvalidRequest, "Unknown campus")),
						matches: () => true,
					},
				},
			});
			t.equal((await invalid(request())).status, 400);
			t.equal(reads, 0);
			await f.authority.registerSubordinate({
				entityId: LEAF_ID,
				jwks: { keys: [f.publicKey] },
				additionalClaims: { campus: "north" },
			});
			for (const parse of [
				() => {
					throw Error("secret");
				},
				async () => {
					throw Error("secret");
				},
				() => ({ ok: true }),
			]) {
				const handler = createExtendedListHandler(f.ctx, {
					requestFilters: {
						campus: {
							parse: parse as AuthorityPublic.ExtendedListingRequestFilter["parse"],
							matches: () => true,
						},
					},
				});
				const response = await handler(request());
				t.equal(response.status, 500);
				t.false((await response.text()).includes("secret"));
			}
			const external = { choices: ["north"] };
			const config: ExtendedListingConfig = {
				requestFilters: {
					campus: {
						parse: () => c.ok(external),
						matches: (record, value) => {
							external.choices.push("south");
							t.true(Object.isFrozen(record.jwks.keys));
							t.true(Object.isFrozen((value as typeof external).choices));
							t.deepEqual(value, { choices: ["north"] });
							return true;
						},
					},
				},
			};
			const captured = createExtendedListHandler(f.ctx, config);
			config.requestFilters = {
				campus: {
					parse: () => {
						throw Error("changed");
					},
					matches: () => false,
				},
			};
			t.equal((await captured(request())).status, 200);
			for (const matches of [
				() => {
					throw Error("secret");
				},
				async () => {
					throw Error("secret");
				},
				() => "yes",
			]) {
				const handler = createExtendedListHandler(f.ctx, {
					requestFilters: {
						campus: {
							parse: () => c.ok(null),
							matches: matches as AuthorityPublic.ExtendedListingRequestFilter["matches"],
						},
					},
				});
				t.equal((await handler(request())).status, 500);
			}
		});
		test("filter registries reject selector and credential collisions, but allow own JSON names", async (t) => {
			const f = await fixture();
			const definition: AuthorityPublic.ExtendedListingRequestFilter = {
				parse: () => c.ok(true),
				matches: () => true,
			};
			const ctx = {
				...f.ctx,
				endpointAuthentication: {
					methods: {
						custom: { parameters: ["proof"], authenticate: () => c.ok({ entityId: LEAF_ID }) },
					},
				},
			};
			for (const name of [
				"limit",
				"claims",
				"from",
				"entity_type",
				"client_id",
				"client_secret",
				"proof",
			])
				t.throws(
					() => createExtendedListHandler(ctx, { requestFilters: { [name]: definition } }),
					/cannot replace/,
				);
			for (const name of ["__proto__", "constructor", "toString"]) {
				let calls = 0;
				const handler = createExtendedListHandler(ctx, {
					requestFilters: Object.fromEntries([
						[
							name,
							{
								...definition,
								parse: () => {
									calls++;
									return c.ok(true);
								},
							},
						],
					]),
				});
				t.equal(
					(await handler(new Request(`${ENTITY_ID}/extended?${name}=yes&claims=`))).status,
					200,
				);
				t.equal(calls, 1);
			}
			t.equal(
				(
					await createExtendedListHandler(ctx)(
						new Request(`${ENTITY_ID}/extended?toString=ignored&claims=`),
					)
				).status,
				200,
			);
		});
		test("one request deadline and abort release callers waiting for filter callbacks", async (t) => {
			const f = await fixture();
			for (const phase of ["parse", "matches"] as const) {
				await f.storage.subordinate.remove(LEAF_ID).catch(() => {});
				await f.authority.registerSubordinate({ entityId: LEAF_ID, jwks: { keys: [f.publicKey] } });
				for (const timeout of [false, true]) {
					let entered!: () => void;
					const started = new Promise<void>((r) => {
						entered = r;
					});
					const never = () => {
						entered();
						return new Promise<never>(() => {});
					};
					const handler = createExtendedListHandler(
						{ ...f.ctx, options: { engine: testEngine, httpTimeoutMs: timeout ? 20 : 1000 } },
						{
							requestFilters: {
								campus: {
									parse: phase === "parse" ? never : () => c.ok(true),
									matches: phase === "matches" ? never : () => true,
								},
							},
						},
					);
					const controller = new AbortController();
					const result = handler(
						new Request(`${ENTITY_ID}/extended?campus=north&claims=`, {
							signal: controller.signal,
						}),
					);
					await started;
					if (!timeout) controller.abort();
					t.equal((await result).status, 500);
				}
			}
		});

		test("local cancellation releases a pending cursor lookup without a custom filter", async (t) => {
			const f = await fixture();
			let entered!: () => void;
			const started = new Promise<void>((resolve) => {
				entered = resolve;
			});
			let finish!: (record: SubordinateRecord | undefined) => void;
			f.subordinate.fetch = () => {
				entered();
				return new Promise((resolve) => {
					finish = resolve;
				});
			};
			const controller = new AbortController();
			const result = f.authority.listSubordinatesExtended(
				{ from: LEAF_ID, claims: [] },
				{ signal: controller.signal },
			);
			await started;
			controller.abort();
			const cancelled = await result;
			t.false(cancelled.ok);
			if (!cancelled.ok) t.equal(cancelled.error.code, "server_error");
			finish(undefined);
			const preAborted = await f.authority.listSubordinatesExtended(
				{ claims: [] },
				{ signal: controller.signal },
			);
			t.false(preAborted.ok);
		});
		test("custom filters use the shared authenticated POST and fixed-query rules", async (t) => {
			const f = await fixture();
			let authCalls = 0;
			let parseCalls = 0;
			const authority = await TrustAnchor.create(
				fixtureHostConfig({
					...f.config,
					endpointAuthentication: {
						methods: {
							custom: {
								parameters: ["proof"],
								authenticate: (input) => {
									authCalls++;
									return input.parameters.proof?.[0] === "valid"
										? c.ok({ entityId: LEAF_ID })
										: c.err({
												code: FederationErrorCode.InvalidClient,
												description: "Invalid proof",
											});
								},
							},
						},
					},
					metadata: {
						federation_entity: {
							...f.config.metadata.federation_entity,
							federation_extended_list_endpoint: `${ENTITY_ID}/extended?campus=north`,
							federation_extended_list_endpoint_auth_methods: ["none", "custom"],
						},
					},
					extendedListing: {
						requestFilters: {
							campus: {
								parse: (v) => {
									parseCalls++;
									return c.ok([...v]);
								},
								matches: () => true,
							},
						},
					},
				}),
			);
			const get = await authority.handleRequest(
				new Request(`${ENTITY_ID}/extended?campus=north&claims=`),
			);
			t.equal(get.status, 200);
			for (const query of ["", "?campus=south"]) {
				const missingRoute = await authority.handleRequest(
					createFederationRequest(`${ENTITY_ID}/extended${query}`, {
						method: "POST",
						body: new URLSearchParams({ campus: "south", proof: "valid" }),
					}),
				);
				t.equal(missingRoute.status, 404);
				t.equal(((await missingRoute.json()) as { error: string }).error, "not_found");
			}
			t.equal(authCalls, 0);
			const queryOnly = await authority.handleRequest(
				createFederationRequest(`${ENTITY_ID}/extended?campus=north`, {
					method: "POST",
					body: new URLSearchParams({ proof: "valid", claims: "" }),
				}),
			);
			t.equal(queryOnly.status, 400);
			t.equal(((await queryOnly.json()) as { error: string }).error, "invalid_request");
			t.equal(authCalls, 0);
			t.equal(parseCalls, 1);
			const post = await authority.handleRequest(
				createFederationRequest(`${ENTITY_ID}/extended?campus=north`, {
					method: "POST",
					body: new URLSearchParams({ campus: "north", proof: "valid", claims: "" }),
				}),
			);
			t.equal(post.status, 200);
			t.equal(authCalls, 1);
			t.equal(parseCalls, 2);
			const conflict = await authority.handleRequest(
				createFederationRequest(`${ENTITY_ID}/extended?campus=north`, {
					method: "POST",
					body: new URLSearchParams({ campus: "south", proof: "valid" }),
				}),
			);
			t.equal(conflict.status, 400);
			t.equal(parseCalls, 2);
			t.equal(authCalls, 1);
			const client = await fetchExtendedSubordinatesList(
				`${ENTITY_ID}/extended?campus=north`,
				{ claims: [] },
				{
					engine: testEngine,
					additionalParameters: { campus: "north" },
					authentication: {
						method: "custom",
						audience: ENTITY_ID,
						prepare: () => ({ parameters: { proof: "valid" } }),
					},
					httpClient: (input, init) =>
						authority.handleRequest(createFederationRequest(input, init)),
				},
			);
			t.true(client.ok);
			t.equal(authCalls, 2);
			t.equal(parseCalls, 3);
		});

		test("only published Trust Mark routes check for selector and credential collisions", async (t) => {
			const f = await fixture();
			const config = {
				...f.config,
				endpointAuthentication: {
					methods: {
						custom: { parameters: ["proof"], authenticate: () => c.ok({ entityId: LEAF_ID }) },
					},
				},
				trustMarkRequestExtensions: { proof: () => c.ok(undefined) },
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${ENTITY_ID}/fetch`,
						federation_list_endpoint: `${ENTITY_ID}/list`,
						federation_fetch_endpoint_auth_methods: ["custom"],
					},
				},
			};
			const authority = await TrustAnchor.create(fixtureHostConfig(config));
			const absent = await authority.handleRequest(new Request(`${ENTITY_ID}/status`));
			t.equal(absent.status, 404);
			await t.rejects(
				(async () =>
					await TrustAnchor.create(
						fixtureHostConfig({
							...config,
							metadata: {
								federation_entity: {
									...config.metadata.federation_entity,
									federation_trust_mark_status_endpoint: `${ENTITY_ID}/status`,
								},
							},
						}),
					))(),
				/Endpoint operation parameters cannot be credentials/,
			);
		});
	});

	module("authority / extended listing sparse pages", () => {
		async function fixture(makeList: (records: SubordinateRecord[]) => SubordinateStore["list"]) {
			const f = await createTestContext();
			const records: SubordinateRecord[] = Array.from({ length: 6 }, (_, i) => ({
				entityId: entityId(`https://member${i}.example`),
				jwks: { keys: [f.publicKey] },
				createdAt: 100,
				updatedAt: i === 5 ? 2000 : 500,
			}));
			for (const record of records) await f.subordinate.register(record);
			const list = makeList(records);
			let calls = 0;
			const subordinates = new Proxy(f.subordinate, {
				get(target, property) {
					if (property === "list")
						return (...args: Parameters<SubordinateStore["list"]>) => {
							calls++;
							return list(...args);
						};
					const value = Reflect.get(target, property);
					return typeof value === "function" ? value.bind(target) : value;
				},
			});
			const storage = new Proxy(f.storage, {
				get(target, property) {
					if (property === "subordinate") return subordinates;
					const value = Reflect.get(target, property);
					return typeof value === "function" ? value.bind(target) : value;
				},
			});
			return { ctx: { ...f.ctx, storage }, records, calls: () => calls };
		}
		for (const cap of [1, 2, 16]) {
			test(`traverses empty first, middle and final pages with a ${cap}-page scan cap`, async (t) => {
				for (const matches of [[], [5], [0, 5], [0]]) {
					const f = await fixture((records) => async (_filter, options) => {
						const remaining = records.filter(
							(record) => options?.cursor === undefined || record.entityId >= options.cursor,
						);
						const size = options?.limit ?? 2;
						const scanned = remaining.slice(0, size);
						const items = scanned.filter((record) => matches.includes(records.indexOf(record)));
						const next = remaining[size];
						return { items, ...(next ? { nextCursor: next.entityId } : {}) };
					});
					const handler = createExtendedListHandler(f.ctx, {
						defaultPageSize: 10,
						storeBatchSize: 2,
						maxStorePagesPerRequest: cap,
					});
					const found: string[] = [];
					let cursor: string | undefined;
					let completed = false;
					for (let requestNumber = 0; requestNumber < 5; requestNumber++) {
						const before = f.calls();
						const params = new URLSearchParams({ claims: "" });
						if (cursor !== undefined) params.set("from", cursor);
						const response = await handler(new Request(`${ENTITY_ID}/extended?${params}`));
						t.equal(response.status, 200);
						const body = (await response.json()) as ExtendedListResponse;
						found.push(
							...body.immediate_subordinate_entities.map((entry: { id: string }) => entry.id),
						);
						t.true(f.calls() - before <= cap, "scan respects the per-request work cap");
						if (body.next === undefined) {
							completed = true;
							break;
						}
						t.true(cursor === undefined || body.next > cursor);
						cursor = body.next;
					}
					t.true(completed);
					t.equal(f.calls(), 3, "all internal pages were scanned, including empty pages");
					t.deepEqual(
						found,
						matches.map((index) => f.records[index]!.entityId),
					);
				}
			});
		}
		test("time filtering resumes inclusively after an empty page at the work cap", async (t) => {
			const f = await fixture((records) => async (_filter, options) => {
				const remaining = records.filter(
					(record) => options?.cursor === undefined || record.entityId >= options.cursor,
				);
				const size = options?.limit ?? 2;
				return {
					items: remaining
						.slice(0, size)
						.filter((record) => record.updatedAt >= (options?.updatedAfter ?? 0)),
					...(remaining[size] ? { nextCursor: remaining[size].entityId } : {}),
				};
			});
			const handler = createExtendedListHandler(f.ctx, {
				storeBatchSize: 2,
				maxStorePagesPerRequest: 1,
			});
			const first = (await (
				await handler(new Request(`${ENTITY_ID}/extended?claims=&updated_after=1000`))
			).json()) as ExtendedListResponse;
			t.deepEqual(first, { immediate_subordinate_entities: [], next: f.records[2]!.entityId });
			const second = (await (
				await handler(
					new Request(
						`${ENTITY_ID}/extended?claims=&updated_after=1000&from=${encodeURIComponent(first.next!)}`,
					),
				)
			).json()) as ExtendedListResponse;
			t.deepEqual(second, { immediate_subordinate_entities: [], next: f.records[4]!.entityId });
			const third = await (
				await handler(
					new Request(
						`${ENTITY_ID}/extended?claims=&updated_after=1000&from=${encodeURIComponent(second.next!)}`,
					),
				)
			).json();
			t.deepEqual(third, {
				immediate_subordinate_entities: [
					{ id: f.records[5]!.entityId, registered: 100, updated: 2000 },
				],
			});
		});
		for (const scenario of ["repeated", "backward", "last-returned"] as const) {
			test(`rejects a ${scenario} storage continuation`, async (t) => {
				const f = await fixture((records) => async (_filter, options) => {
					if (scenario === "last-returned")
						return { items: [records[0]!], nextCursor: records[0]!.entityId };
					if (!options?.cursor) return { items: [], nextCursor: records[2]!.entityId };
					return {
						items: [],
						nextCursor: scenario === "repeated" ? options.cursor : records[0]!.entityId,
					};
				});
				const response = await createExtendedListHandler(f.ctx)(
					new Request(`${ENTITY_ID}/extended?claims=`),
				);
				t.equal(response.status, 500);
				t.equal(
					((await response.json()) as { error: string }).error,
					FederationErrorCode.ServerError,
				);
				t.equal(f.calls(), scenario === "last-returned" ? 1 : 2);
			});
		}
	});

	module("authority / listing filter semantics", () => {
		test("false adds no mark restriction across storage, HTTP and both authority classes", async (t) => {
			const {
				ctx,
				storage,
				crypto,
				subordinate: subordinates,
				trustMark: trustMarks,
			} = await createTestContext({
				options: { clock: { now: () => 2000 }, engine: testEngine },
			});
			const ids = ["a", "b", "c", "d", "e"].map((name) => entityId(`https://${name}.example.com`));
			const alpha = "https://marks.example/alpha";
			const beta = "https://marks.example/beta";
			for (const id of ids)
				await subordinates.register({
					entityId: id,
					jwks: { keys: [testPublicJwk()] },
					createdAt: 1000,
					updatedAt: 1000,
				});
			for (const [subject, type, active, expiresAt] of [
				[ids[0]!, alpha, true, 3000],
				[ids[0]!, beta, true, 3000],
				[ids[1]!, beta, true, 3000],
				[ids[3]!, alpha, true, 2000],
				[ids[4]!, beta, false, 3000],
			] as const) {
				const record = {
					subject,
					trustMarkType: type,
					active,
					expiresAt,
					issuedAt: 1000,
				};
				await trustMarks.issue({ ...record, jwt: storedTrustMarkToken(record) });
			}
			const base = createListHandler(ctx);
			const extended = createExtendedListHandler(ctx);
			const config = {
				entityId: ENTITY_ID,
				crypto,
				storage,
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${ENTITY_ID}/fetch`,
						federation_list_endpoint: `${ENTITY_ID}/list`,
						federation_extended_list_endpoint: `${ENTITY_ID}/extended`,
					},
				},
				options: { clock: { now: () => 2000 } },
			};
			const servers = [
				await TrustAnchor.create(fixtureHostConfig(config)),
				await Intermediate.create(
					fixtureHostConfig({
						...config,
						authorityHints: [entityId("https://superior.example.com")],
					}),
				),
			];
			for (const flag of [undefined, true, false]) {
				for (const types of [undefined, [alpha], [alpha, beta, beta]]) {
					const expected = types
						? types.length === 1
							? ids.slice(0, 1)
							: ids.slice(0, 2)
						: flag === true
							? ids.slice(0, 2)
							: ids;
					const filter = {
						validAt: 2000,
						...(flag === undefined ? {} : { trustMarked: flag }),
						...(types ? { trustMarkType: types } : {}),
					};
					t.deepEqual(
						(await subordinates.list(filter)).items.map((record) => record.entityId),
						expected,
						"storage",
					);
					const url = new URL(`${ENTITY_ID}/extended?claims=&limit=1`);
					if (flag !== undefined) url.searchParams.set("trust_marked", String(flag));
					for (const type of types ?? []) url.searchParams.append("trust_mark_type", type);
					const listed: string[] = [];
					for (let page = 0; page <= ids.length; page++) {
						const response = await extended(new Request(url));
						t.equal(response.status, 200);
						const body = (await response.json()) as {
							immediate_subordinate_entities: Array<{ id: string }>;
							next?: string;
						};
						listed.push(...body.immediate_subordinate_entities.map(({ id }) => id));
						if (body.next === undefined) break;
						url.searchParams.set("from", body.next);
					}
					t.deepEqual(listed, expected, "extended HTTP pages");
					if (!types || types.length === 1) {
						t.deepEqual(await (await base(new Request(url))).json(), expected, "base HTTP");
					}
					for (const server of servers) {
						t.deepEqual(await server.listSubordinates(filter), expected, "public base API");
						const result = await server.listSubordinatesExtended({
							claims: [],
							...(flag === undefined ? {} : { trustMarked: flag }),
							...(types ? { trustMarkType: types } : {}),
						});
						t.true(result.ok);
						if (result.ok)
							t.deepEqual(
								result.value.immediate_subordinate_entities.map(({ id }) => id),
								expected,
								"public extended API",
							);
					}
				}
			}
		});
		test("false alone needs neither a mark store nor a validity time in direct storage", async (t) => {
			const storage = memoryStorage({ engine: testEngine });
			await storage.subordinate.register({
				entityId: ENTITY_ID,
				jwks: { keys: [testPublicJwk()] },
				createdAt: 1,
				updatedAt: 1,
			});
			t.deepEqual(
				(await storage.subordinate.list({ trustMarked: false })).items.map(
					(record) => record.entityId,
				),
				[ENTITY_ID],
			);
		});
	});
};
