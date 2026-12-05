import type { SubordinateStore } from "@oidfed/core";
import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import { createExtendedListHandler } from "../../../../packages/authority/src/endpoints/extended-list.js";
import { extractClaims } from "../../../../packages/authority/src/endpoints/extended-list-claims.js";
import { createListHandler } from "../../../../packages/authority/src/endpoints/list.js";
import { buildSubordinateEvents } from "../../../../packages/authority/src/endpoints/subordinate-events.js";
import { TrustAnchor } from "../../../../packages/authority/src/index.js";
import { createSubordinateLifecycle } from "../../../../packages/authority/src/subordinate-lifecycle.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	type EntityId,
	entityId,
	type FederationStorage,
} from "../../../../packages/core/src/index.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import { createMockFederation, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	generateSigningKey,
	testEngine,
} from "../../fixtures/software-crypto.js";
import * as SubordinateEventsFixture from "../../fixtures/subordinate-events.js";
import { createTestContext, hostConfig, testPublicJwk } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("authority / lifecycle logging", () => {
		test("write failures preserve rollback and success notices follow commit", async (t) => {
			for (const operation of ["registration", "update", "revocation", "recording"] as const)
				for (const throwingLogger of [false, true]) {
					const f = await SubordinateEventsFixture.fixture();
					const messages: [string, unknown[]][] = [];
					const record =
						(level: string) =>
						(...args: unknown[]) => {
							messages.push([level, args]);
							if (throwingLogger) throw new Error("Logger failed");
						};
					const authority = await TrustAnchor.create(
						fixtureHostConfig({
							...f.config,
							options: {
								...f.config.options,
								logger: {
									debug: record("debug"),
									info: record("info"),
									warn: record("warn"),
									error: record("error"),
								},
							},
						}),
					);
					if (operation !== "registration") await authority.registerSubordinate(f.record);
					messages.length = 0;
					const before = await f.storage.subordinate.fetch(SubordinateEventsFixture.subject);
					const eventsBefore = await f.storage.subordinateEvent!.history(
						SubordinateEventsFixture.issuer,
						SubordinateEventsFixture.subject,
					);
					const original = new Error("private-storage-error");
					let failing = true;
					const transaction = f.storage.transaction.bind(f.storage);
					f.storage.transaction = (run) =>
						transaction(async (tx) => {
							const value = await run(tx);
							if (failing) throw original;
							return value;
						});
					const annotations = { informationUri: "http://docs.example/private-event" };
					const perform = () =>
						operation === "registration"
							? authority.registerSubordinate(f.record, annotations)
							: operation === "update"
								? authority.updateSubordinate(
										SubordinateEventsFixture.subject,
										{
											metadata: { openid_relying_party: { organization_name: "Changed" } },
											metadataPolicy: {
												openid_relying_party: { application_type: { value: "web" } },
											},
										},
										annotations,
									)
								: operation === "revocation"
									? authority.revokeSubordinate(SubordinateEventsFixture.subject, annotations)
									: authority.recordSubordinateEvents(SubordinateEventsFixture.subject, [
											{
												event: "custom-event",
												iat: 1500,
												information_uri: annotations.informationUri,
											},
											{
												event: "another-event",
												iat: 1500,
												information_uri: annotations.informationUri,
											},
										]);
					const label =
						operation === "recording"
							? "Subordinate Event recording"
							: `Immediate Subordinate ${operation}`;
					await t.rejects(perform(), (error: unknown) => error === original);
					t.deepEqual(messages, [["error", [`${label} failed`]]]);
					t.deepEqual(await f.storage.subordinate.fetch(SubordinateEventsFixture.subject), before);
					t.deepEqual(
						await f.storage.subordinateEvent!.history(
							SubordinateEventsFixture.issuer,
							SubordinateEventsFixture.subject,
						),
						eventsBefore,
					);
					messages.length = 0;
					failing = false;
					await perform();
					t.deepEqual(messages, [
						["info", [`${label} completed`]],
						["info", ["HTTPS is RECOMMENDED for Subordinate Event information_uri"]],
					]);
					t.false(JSON.stringify(messages).includes("private-"));
					if (operation === "update") {
						messages.length = 0;
						await authority.updateSubordinate(SubordinateEventsFixture.subject, {}, annotations);
						t.deepEqual(
							messages,
							[["info", ["Immediate Subordinate update completed"]]],
							"a no-op records no event recommendation",
						);
					}
				}
		});
		test("HTTPS and omitted event documentation produce no recommendation notice", async (t) => {
			const f = await SubordinateEventsFixture.fixture();
			const messages: string[] = [];
			const authority = await TrustAnchor.create(
				fixtureHostConfig({
					...f.config,
					options: {
						logger: {
							debug() {},
							warn() {},
							error() {},
							info: (message) => {
								messages.push(message);
							},
						},
					},
				}),
			);
			await authority.registerSubordinate(f.record);
			await authority.recordSubordinateEvents(SubordinateEventsFixture.subject, [
				{ event: "custom", iat: 1500, information_uri: "https://docs.example/event" },
			]);
			t.false(messages.some((message) => message.includes("RECOMMENDED")));
		});
	});
	module("authority / collection recommendation", () => {
		test("only successful publication emits the companion Resolve endpoint notice, once", async (t) => {
			for (const resolve of [false, true])
				for (const throughRole of [false, true]) {
					const f = await SubordinateEventsFixture.fixture();
					const messages: string[] = [];
					const collectionMetadata = {
						federation_collection_endpoint: `${SubordinateEventsFixture.issuer}/collect`,
						...(resolve
							? { federation_resolve_endpoint: `${SubordinateEventsFixture.issuer}/resolve` }
							: {}),
					};
					let failing = false;
					const getKeys = f.crypto.keyring.entry.bind(f.crypto.keyring, "federation");
					f.crypto.keyring.entry = async () => {
						if (failing) throw new Error("signing failed");
						return getKeys();
					};
					const authority = await TrustAnchor.create(
						fixtureHostConfig({
							...f.config,
							storage: memoryStorage({ collections: true, subordinateEvents: true }),
							collection: { trustAnchors: new Map() },
							metadata: {
								...f.config.metadata,
								federation_entity: {
									...f.config.metadata!.federation_entity,
									...(!throughRole ? collectionMetadata : {}),
								},
							},
							...(throughRole
								? { roles: [{ type: "federation_entity", metadata: collectionMetadata }] }
								: {}),
							options: {
								logger: {
									debug() {},
									warn() {},
									error() {},
									info: (message) => {
										messages.push(message);
										throw new Error("Logger failed");
									},
								},
							},
						}),
					);
					t.deepEqual(messages, []);
					failing = true;
					await t.rejects(authority.getEntityConfiguration());
					t.deepEqual(messages, []);
					failing = false;
					await authority.getEntityConfiguration();
					await authority.getEntityConfiguration();
					t.equal(
						messages.filter((message) => message.includes("SHOULD also publish")).length,
						resolve ? 0 : 1,
					);
				}
		});
	});

	module("authority / injected logging", () => {
		test("a missing recommended status endpoint produces one notice without rejecting issuance", async (t) => {
			const f = await createMockFederation();
			for (const advertised of [false, true]) {
				const notices: unknown[][] = [];
				const warnings: unknown[][] = [];
				const authority = await TrustAnchor.create(
					fixtureHostConfig({
						entityId: TA_ID,
						crypto: FixtureCrypto.fromJWK(f.taSigningKey),
						storage: memoryStorage({ engine: testEngine, trustMarks: true }),
						metadata: {
							federation_entity: {
								federation_fetch_endpoint: `${TA_ID}/fetch`,
								federation_list_endpoint: `${TA_ID}/list`,
								...(advertised ? { federation_trust_mark_status_endpoint: `${TA_ID}/status` } : {}),
							},
						},
						options: {
							logger: {
								debug() {},
								error() {},
								info: (...args) => {
									notices.push(args);
								},
								warn: (...args) => {
									warnings.push(args);
								},
							},
						},
					}),
				);
				for (let i = 0; i < 2; i++)
					t.true(
						decodeEntityStatement(
							await authority.issueTrustMark(OP_ID, "https://marks.example/type"),
						).ok,
					);
				t.equal(
					notices.filter((args) => String(args[0]).includes("SHOULD publish")).length,
					advertised ? 0 : 1,
				);
				t.true(notices.every((args) => args.length === 1));
				t.equal(
					warnings.length,
					0,
					"omitted optional features and the SHOULD departure are not warnings",
				);
			}
			const fail = () => {
				throw new Error("Logger failed");
			};
			const authority = await TrustAnchor.create(
				fixtureHostConfig({
					entityId: TA_ID,
					crypto: FixtureCrypto.fromJWK(f.taSigningKey),
					storage: memoryStorage({ engine: testEngine, trustMarks: true }),
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${TA_ID}/fetch`,
							federation_list_endpoint: `${TA_ID}/list`,
						},
					},
					options: { logger: { debug: fail, info: fail, warn: fail, error: fail } },
				}),
			);
			t.true(
				decodeEntityStatement(await authority.issueTrustMark(OP_ID, "https://marks.example/type"))
					.ok,
			);
			await t.rejects(
				(async () =>
					await TrustAnchor.create(
						fixtureHostConfig({
							entityId: TA_ID,
							crypto: FixtureCrypto.fromJWK(f.taSigningKey),
							storage: memoryStorage({ engine: testEngine }),
							metadata: { federation_entity: {} },
							options: { logger: { debug: fail, info: fail, warn: fail, error: fail } },
						}),
					))(),
				/fetch_endpoint/,
			);
		});
	});

	test("subordinate identifiers are guarded at storage and listing boundaries", async (t) => {
		const { ctx, storage, publicKey } = await createTestContext();
		const bad = {
			entityId: "https://bad.example/#fragment" as EntityId,
			jwks: { keys: [publicKey] },
			createdAt: 1000,
			updatedAt: 1000,
		};
		await t.rejects(storage.subordinate.register(bad));
		storage.subordinate.list = async () => ({ items: [bad] });
		const extended = await createExtendedListHandler(ctx)(
			new Request("https://authority.example/list?claims="),
		);
		t.equal(extended.status, 500);
		const basic = await createListHandler(ctx)(new Request("https://authority.example/list"));
		t.equal(basic.status, 500);
		storage.subordinate.list = async () => ({ items: [], nextCursor: bad.entityId });
		t.equal(
			(await createExtendedListHandler(ctx)(new Request("https://authority.example/list?claims=")))
				.status,
			500,
		);
	});

	test("fixed-query routing preserves a double slash in an endpoint path", async (t) => {
		const { ctx } = await createTestContext();
		const authority = await TrustAnchor.create(
			fixtureHostConfig({
				entityId: ctx.entityId,
				crypto: ctx.crypto,
				storage: ctx.storage,
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${ctx.entityId}/fetch`,
						federation_list_endpoint: `${ctx.entityId}//api?kind=list`,
					},
				},
			}),
		);
		const response = await authority.handleRequest(new Request(`${ctx.entityId}//api?kind=list`));
		t.equal(response.status, 200);
		t.deepEqual(await response.json(), []);
		const absent = await authority.handleRequest(new Request(`${ctx.entityId}//api`));
		t.equal(absent.status, 404);
		await absent.body?.cancel();
	});

	test("event readers use readSnapshot with a transaction fallback", async (t) => {
		const backing = memoryStorage({ engine: testEngine, subordinateEvents: true });
		const subject = entityId("https://member.example");
		await backing.subordinate.register({
			entityId: subject,
			jwks: { keys: [testPublicJwk()] },
			createdAt: 1,
			updatedAt: 1,
		});
		const { ctx } = await createTestContext({ storage: backing });
		for (const withSnapshot of [true, false]) {
			let snapshots = 0;
			let transactions = 0;
			const storage: FederationStorage & { subordinate: SubordinateStore } = {
				...backing,
				capabilities: backing.capabilities.filter((cap) => cap !== "snapshot" || withSnapshot),
				subordinate: backing.subordinate,
				subordinateEvent: backing.subordinateEvent!,
				transaction: async (operation) => {
					transactions++;
					return backing.transaction(operation);
				},
				...(withSnapshot
					? {
							readSnapshot: async <T>(
								operation: (snapshot: CorePublic.ReadSnapshotView) => Promise<T>,
							) => {
								snapshots++;
								return backing.readSnapshot(operation);
							},
						}
					: {}),
			};
			const jwt = await buildSubordinateEvents({ ...ctx, storage }, subject);
			t.ok(jwt);
			if (jwt) {
				const decoded = decodeEntityStatement(jwt);
				t.true(decoded.ok);
				if (decoded.ok) t.deepEqual(decoded.value.payload.federation_registration_events, []);
			}
			t.equal(snapshots, withSnapshot ? 1 : 0);
			t.equal(transactions, withSnapshot ? 0 : 1);
		}
	});
	test("annotations cover every update event and failed appends roll back state", async (t) => {
		const backing = memoryStorage({ engine: testEngine, subordinateEvents: true });
		const { ctx } = await createTestContext({ storage: backing });
		const lifecycle = createSubordinateLifecycle(ctx);
		const subject = entityId("https://member.example");
		await lifecycle.registerSubordinate({ entityId: subject, jwks: { keys: [testPublicJwk()] } });
		const updates = {
			jwks: { keys: [(await generateSigningKey()).publicKey] },
			metadata: { federation_entity: { organization_name: "Updated" } },
			metadataPolicy: { openid_relying_party: { scope: { default: "openid" } } },
		};
		await lifecycle.updateSubordinate(subject, updates, {
			eventDescription: "Reviewed update",
			informationUri: "https://example.com/review",
		});
		const events = await backing.subordinateEvent!.history(ctx.entityId, subject);
		t.deepEqual(
			events.slice(1).map((event) => event.event),
			["metadata_update", "metadata_policy_update", "jwks_update"],
		);
		for (const event of events.slice(1)) {
			t.equal(event.event_description, "Reviewed update");
			t.equal(event.information_uri, "https://example.com/review");
		}
		const before = await backing.subordinate.fetch(subject);
		const failing: FederationStorage & { subordinate: SubordinateStore } = {
			...backing,
			subordinate: backing.subordinate,
			subordinateEvent: backing.subordinateEvent!,
			transaction: (operation) =>
				backing.transaction((tx) =>
					operation({
						...tx,
						subordinateEvent: {
							history: tx.subordinateEvent!.history.bind(tx.subordinateEvent),
							append: async () => {
								throw new Error("append failed");
							},
						},
					}),
				),
		};
		await t.rejects(
			createSubordinateLifecycle({ ...ctx, storage: failing }).revokeSubordinate(subject, {
				eventDescription: "Rollback",
			}),
			/append failed/,
		);
		t.deepEqual(await backing.subordinate.fetch(subject), before);
		t.deepEqual(await backing.subordinateEvent!.history(ctx.entityId, subject), events);
		const withoutEvents = memoryStorage({ engine: testEngine });
		await t.rejects(
			createSubordinateLifecycle({ ...ctx, storage: withoutEvents }).registerSubordinate(
				{ entityId: subject, jwks: updates.jwks },
				{},
			),
			/require subordinate event storage/,
		);
		t.strictEqual(await withoutEvents.subordinate.fetch(subject), undefined);
	});

	test("orphan endpoint authentication companions fail host construction", async (t) => {
		const { ctx } = await createTestContext();
		for (const endpoint of [
			"subordinate_events",
			"resolve",
			"historical_keys",
			"trust_mark",
			"trust_mark_list",
			"trust_mark_status",
		]) {
			await t.rejects(
				(async () =>
					await TrustAnchor.create(
						fixtureHostConfig({
							entityId: ctx.entityId,
							crypto: ctx.crypto,
							storage: ctx.storage,
							metadata: {
								federation_entity: {
									...ctx.metadata.federation_entity,
									[`federation_${endpoint}_endpoint_auth_methods`]: ["none"],
								},
							},
						}),
					))(),
				/requires/,
			);
		}
	});
	test("authority routes distinguish fixed query selectors and reject overlaps", async (t) => {
		const { ctx } = await createTestContext();
		const storage = memoryStorage({ engine: testEngine, subordinateEvents: true });
		const config = {
			entityId: ctx.entityId,
			crypto: ctx.crypto,
			storage,
			metadata: {
				federation_entity: {
					...ctx.metadata.federation_entity,
					federation_subordinate_events_endpoint: `${ctx.entityId}/api?kind=events`,
					federation_extended_list_endpoint: `${ctx.entityId}/api?kind=list`,
				},
			},
		};
		const authority = await TrustAnchor.create(fixtureHostConfig(config));
		const subject = entityId("https://member.example");
		await authority.registerSubordinate({ entityId: subject, jwks: { keys: [testPublicJwk()] } });
		for (const [query, status] of [
			["kind=events&sub=https://member.example", 200],
			["kind=list&claims=", 200],
			["sub=https://member.example", 404],
			["kind=wrong", 404],
			["kind=events&kind=list", 404],
		] as const) {
			const response = await authority.handleRequest(new Request(`${ctx.entityId}/api?${query}`));
			t.equal(response.status, status);
			await response.body?.cancel();
		}
		await t.rejects(
			(async () =>
				await TrustAnchor.create(
					fixtureHostConfig({
						...config,
						metadata: {
							federation_entity: {
								...config.metadata.federation_entity,
								federation_extended_list_endpoint: `${ctx.entityId}/api?tenant=a`,
							},
						},
					}),
				))(),
			/overlapping/,
		);
	});

	test("authority routes and authentication agree on repeated filters and route overlap", async (t) => {
		const c = CorePublic,
			{ ctx } = await createTestContext();
		const config = {
			entityId: ctx.entityId,
			crypto: ctx.crypto,
			storage: memoryStorage({ engine: testEngine }),
			endpointAuthentication: {
				methods: {
					example_auth: {
						parameters: ["proof"],
						authenticate: () => c.ok({ entityId: "https://client.example" }),
					},
				},
			},
			metadata: {
				federation_entity: {
					...ctx.metadata.federation_entity,
					federation_list_endpoint: `${ctx.entityId}/filtered?entity_type=openid_provider&entity_type=openid_relying_party`,
					federation_list_endpoint_auth_methods: ["none", "example_auth"],
				},
			},
		};
		const authority = await TrustAnchor.create(fixtureHostConfig(config));
		for (const query of [
			"entity_type=openid_relying_party&entity_type=openid_provider",
			"entity_type=openid_provider&entity_type=openid_relying_party&entity_type=openid_provider",
		]) {
			for (const method of ["GET", "POST"]) {
				const response = await authority.handleRequest(
					createFederationRequest(
						`${ctx.entityId}/filtered?${query}`,
						method === "GET"
							? {}
							: {
									method,
									body: new URLSearchParams(
										"entity_type=openid_relying_party&entity_type=openid_provider&proof=ok",
									),
								},
					),
				);
				t.equal(response.status, 200);
				await response.body?.cancel();
			}
		}
		for (const [listQuery, otherQuery, overlaps] of [
			["entity_type=a&entity_type=b", "entity_type=b&entity_type=a&entity_type=a", true],
			["entity_type=a&entity_type=b", "entity_type=c", false],
			["extension=a&extension=b", "extension=b&extension=a", false],
		] as const) {
			// Fetch uses exact matching; Listing uses membership. Check both route insertion orders.
			for (const reverse of [false, true]) {
				const metadata = {
					federation_entity: {
						...config.metadata.federation_entity,
						federation_fetch_endpoint: `${ctx.entityId}/shared?${reverse ? listQuery : otherQuery}`,
						federation_list_endpoint: `${ctx.entityId}/shared?${reverse ? otherQuery : listQuery}`,
					},
				};
				if (overlaps)
					await t.rejects(
						(async () => await TrustAnchor.create(fixtureHostConfig({ ...config, metadata })))(),
						/overlapping/,
					);
				else {
					const routed = await TrustAnchor.create(fixtureHostConfig({ ...config, metadata }));
					const response = await routed.handleRequest(
						new Request(`${ctx.entityId}/shared?${reverse ? otherQuery : listQuery}`),
					);
					t.notEqual(response.status, 404);
					await response.body?.cancel();
				}
			}
		}
	});
	test("lifecycle annotations share the transaction and cannot forge event fields", async (t) => {
		const storage = memoryStorage({ engine: testEngine, subordinateEvents: true });
		const { ctx } = await createTestContext({
			storage,
			options: { clock: { now: () => 100 }, engine: testEngine },
		});
		const lifecycle = createSubordinateLifecycle(ctx);
		const subject = entityId("https://member.example");
		await lifecycle.registerSubordinate(
			{ entityId: subject, jwks: { keys: [testPublicJwk()] } },
			{ eventDescription: "Approved", informationUri: "https://example.com/approval" },
		);
		await lifecycle.updateSubordinate(subject, {}, { eventDescription: "No changes" });
		await t.rejects(lifecycle.revokeSubordinate(subject, { informationUri: "bad" }));
		t.ok(await storage.subordinate.fetch(subject));
		await lifecycle.revokeSubordinate(subject, { eventDescription: "Contract ended" });
		const events = await storage.subordinateEvent!.history(ctx.entityId, subject);
		t.deepEqual(
			events.map((e) => [e.event, e.event_description]),
			[
				["registration", "Approved"],
				["revocation", "Contract ended"],
			],
		);
		t.equal(events[0]!.information_uri, "https://example.com/approval");
		t.equal(events[1]!.iat, 100);
	});
	test("memory read snapshots detach data and serialize against lifecycle writes", async (t) => {
		const storage = memoryStorage({ engine: testEngine, subordinateEvents: true });
		const subject = entityId("https://member.example");
		await storage.subordinate.register({
			entityId: subject,
			jwks: { keys: [testPublicJwk()] },
			createdAt: 1,
			updatedAt: 1,
		});
		let release!: () => void;
		const gate = new Promise<void>((resolve) => {
			release = resolve;
		});
		let entered!: () => void;
		const ready = new Promise<void>((resolve) => {
			entered = resolve;
		});
		const reading = storage.readSnapshot(async (snapshot) => {
			t.false("remove" in snapshot.subordinate);
			const record = await snapshot.subordinate.fetch(subject);
			(record!.jwks.keys as unknown[]).length = 0;
			entered();
			await gate;
			t.ok(await snapshot.subordinate.fetch(subject));
		});
		await ready;
		const removal = storage.subordinate.remove(subject);
		release();
		await reading;
		await removal;
		t.strictEqual(await storage.subordinate.fetch(subject), undefined);
		await t.rejects(
			storage.readSnapshot(async () => {
				throw new Error("read failed");
			}),
			/read failed/,
		);
		t.equal(await storage.readSnapshot(async () => 42), 42, "queue released after failure");
	});
	test("an open Trust Mark issuer list allows administrative issuance", async (t) => {
		const { ctx } = await createTestContext({ trustMarkIssuers: { "https://mark.example": [] } });
		const jwt = await (await TrustAnchor.create(fixtureHostConfig(hostConfig(ctx)))).issueTrustMark(
			"https://member.example",
			"https://mark.example",
		);
		t.true(decodeEntityStatement(jwt).ok);
		await t.rejects(
			(
				await TrustAnchor.create(
					fixtureHostConfig({
						...hostConfig(ctx),
						trustMarkIssuers: { "https://mark.example": ["https://other.example"] },
					}),
				)
			).issueTrustMark("https://member.example", "https://mark.example"),
			/not authorized/,
		);
	});
	test("unsigned selected claims follow subordinate publication rules", async (t) => {
		const { ctx, publicKey } = await createTestContext();
		const record = {
			entityId: entityId("https://member.example"),
			jwks: { keys: [publicKey] },
			createdAt: 1,
			updatedAt: 1,
			metadata: {
				federation_entity: {
					organization_name: "Member",
					federation_resolve_endpoint: "https://member.example/resolve",
				},
			},
		};
		t.deepEqual(await extractClaims(record, ctx, ["metadata"], 1), {
			metadata: { federation_entity: { organization_name: "Member" } },
		});
		await t.rejects(
			extractClaims(
				{ ...record, metadata: { openid_provider: { issuer: "https://wrong.example" } } },
				ctx,
				["metadata"],
				1,
			),
		);
		await t.rejects(
			extractClaims(
				{ ...record, metadataPolicy: { openid_provider: { claim: 7 } } },
				ctx,
				["metadata_policy"],
				1,
			),
		);
		await t.rejects(
			extractClaims({ ...record, constraints: { max_path_length: -1 } }, ctx, ["constraints"], 1),
		);
		t.deepEqual(await extractClaims({ ...record, jwks: { keys: [] } }, ctx, ["metadata"], 1), {
			metadata: { federation_entity: { organization_name: "Member" } },
		});
	});
};
