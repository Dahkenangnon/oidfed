import type { SubordinateStore } from "@oidfed/core";
import { createFederationRequest, fetchSubordinateEvents } from "@oidfed/core";
import type QUnit from "qunit";
import { Intermediate, TrustAnchor } from "../../../../packages/authority/src/index.js";
import {
	decodeEntityStatement,
	entityId,
	type FederationStorage,
	MediaType,
} from "../../../../packages/core/src/index.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	generateSigningKey,
	instrumentSigningEntry,
	rawFixtureJwt,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import * as SubordinateEventsFixture from "../../fixtures/subordinate-events.js";

export default (QUnit: QUnit) => {
	{
		const { issuer, subject, endpoint, fixture } = SubordinateEventsFixture;
		QUnit.module("Subordinate Events Draft 01", () => {
			for (const intermediate of [false, true]) {
				QUnit.test(
					`${intermediate ? "Intermediate" : "TrustAnchor"} snapshots manually recorded nested events before queuing`,
					async (assert) => {
						for (const direct of [false, true]) {
							const f = await fixture(intermediate);
							let release!: () => void;
							const gate = new Promise<void>((resolve) => {
								release = resolve;
							});
							const blocker = f.storage.transaction(async () => gate);
							const input = {
								iat: 1,
								event: "operator.review",
								details: { decisions: ["original"] },
							};
							const expected = structuredClone(input);
							const pending = direct
								? f.storage.subordinateEvent!.append!(issuer, subject, [input])
								: f.authority.recordSubordinateEvents(subject, [input]);
							input.details.decisions[0] = "changed";
							release();
							await blocker;
							await pending;
							const jwt = decodeEntityStatement(await f.authority.getSubordinateEvents(subject));
							assert.true(jwt.ok);
							if (jwt.ok)
								assert.deepEqual(jwt.value.payload.federation_registration_events, [expected]);
						}
					},
				);
				QUnit.test(
					`${intermediate ? "Intermediate" : "TrustAnchor"} supports optional response expiration independently of occurrence times`,
					async (assert) => {
						const f = await fixture(intermediate);
						const create = (ttl: number) =>
							intermediate
								? Intermediate.create({
										...f.config,
										authorityHints: [entityId("https://superior.example")],
										subordinateEventsTtlSeconds: ttl,
									})
								: TrustAnchor.create({ ...f.config, subordinateEventsTtlSeconds: ttl });
						for (const ttl of [0, -1, NaN, Infinity, -Infinity]) {
							await assert.rejects(create(ttl), /positive and finite/);
						}
						const authority = await create(60.5);
						await authority.recordSubordinateEvents(subject, [
							{ iat: -0.5, event: "operator.review" },
						]);
						for (const now of [1500, 1600.25]) {
							f.setNow(now);
							const response = await authority.handleRequest(
								new Request(`${endpoint}&sub=${encodeURIComponent(subject)}`),
							);
							assert.strictEqual(response.status, 200);
							const jwt = await response.text();
							const decoded = decodeEntityStatement(jwt);
							assert.true(decoded.ok);
							if (decoded.ok) {
								assert.strictEqual(decoded.value.payload.iat, now);
								assert.strictEqual(decoded.value.payload.exp, now + 60.5);
								assert.deepEqual(decoded.value.payload.federation_registration_events, [
									{ iat: -0.5, event: "operator.review" },
								]);
							}
							const fetched = await fetchSubordinateEvents(endpoint, subject, {
								engine: testEngine,
								...f.options,
								clockSkewSeconds: 0,
								clock: { now: () => now + 61 },
								httpClient: async () =>
									new Response(jwt, {
										headers: { "content-type": MediaType.EntityEventsStatement },
									}),
							});
							assert.false(fetched.ok, "a response past its configured expiration is rejected");
						}
					},
				);
			}
			QUnit.test(
				"already cancelled history calls do not read storage or retrieve keys",
				async (assert) => {
					const f = await fixture();
					const controller = new AbortController();
					let reads = 0;
					let keys = 0;
					const read = f.storage.readSnapshot.bind(f.storage);
					f.storage.readSnapshot = async (operation) => {
						reads++;
						return read(operation);
					};
					const getKeys = f.crypto.keyring.entry.bind(f.crypto.keyring, "federation");
					f.crypto.keyring.entry = async () => {
						keys++;
						return getKeys();
					};
					const authority = await TrustAnchor.create(
						fixtureHostConfig({
							...f.config,
							options: { ...f.config.options, signal: controller.signal },
						}),
					);
					reads = 0;
					keys = 0;
					controller.abort();
					await assert.rejects(authority.getSubordinateEvents(subject), /abort/i);
					for (const [host, signal] of [
						[authority, undefined],
						[f.authority, controller.signal],
					] as const) {
						const response = await host.handleRequest(
							new Request(`${endpoint}&sub=${encodeURIComponent(subject)}`, { signal }),
						);
						assert.strictEqual(response.status, 500);
					}
					assert.strictEqual(reads, 0);
					assert.strictEqual(keys, 0);
				},
			);
			for (const stage of ["storage", "keys", "signing"] as const) {
				QUnit.test(
					`cancellation releases an events request waiting for ${stage} without returning success`,
					async (assert) => {
						const f = await fixture();
						await f.authority.registerSubordinate(f.record);
						let release!: () => void;
						let entered!: () => void;
						const started = new Promise<void>((resolve) => {
							entered = resolve;
						});
						const gate = new Promise<void>((resolve) => {
							release = resolve;
						});
						const originalKeys = f.crypto.keyring.entry.bind(f.crypto.keyring, "federation");
						let signatures = 0;
						f.crypto.keyring.entry = async () => {
							if (stage === "keys") {
								entered();
								await gate;
							}
							const keys = await originalKeys();
							return {
								...keys,
								signer: instrumentSigningEntry(keys.signer, async (data, header) => {
									signatures++;
									if (stage === "signing") {
										entered();
										await gate;
									}
									return rawFixtureJwt(keys.signer, data, header);
								}).signer,
							};
						};
						if (stage === "storage") {
							const read = f.storage.readSnapshot.bind(f.storage);
							f.storage.readSnapshot = async (operation) => {
								entered();
								await gate;
								return read(operation);
							};
						}
						const controller = new AbortController();
						const pending = f.authority.handleRequest(
							new Request(`${endpoint}&sub=${encodeURIComponent(subject)}`, {
								signal: controller.signal,
							}),
						);
						await started;
						controller.abort();
						let timer: ReturnType<typeof setTimeout> | undefined;
						try {
							const response = await Promise.race([
								pending,
								new Promise<never>((_, reject) => {
									timer = setTimeout(
										() => reject(new Error("Cancellation did not release the request")),
										1000,
									);
								}),
							]);
							assert.strictEqual(response.status, 500);
							assert.strictEqual(response.headers.get("content-type"), MediaType.Json);
							assert.strictEqual(
								((await response.json()) as { error: string }).error,
								"server_error",
							);
						} finally {
							clearTimeout(timer);
							release();
						}
						await new Promise((resolve) => setTimeout(resolve, 0));
						assert.strictEqual(
							signatures,
							stage === "signing" ? 1 : 0,
							"cancellation never starts another signature",
						);
						assert.strictEqual(
							(await f.storage.subordinateEvent!.history(issuer, subject)).length,
							1,
							"cancellation preserves committed history",
						);
						assert.strictEqual(
							(
								await f.authority.handleRequest(
									new Request(`${endpoint}&sub=${encodeURIComponent(subject)}`),
								)
							).status,
							200,
							"a subsequent request still succeeds",
						);
					},
				);
			}

			for (const intermediate of [false, true]) {
				QUnit.test(
					`${intermediate ? "Intermediate" : "TrustAnchor"} snapshots queued updates and their events`,
					async (assert) => {
						const f = await fixture(intermediate);
						await f.authority.registerSubordinate(f.record);
						const next = await generateSigningKey("ES256");
						let release!: () => void;
						const gate = new Promise<void>((resolve) => {
							release = resolve;
						});
						const blocker = f.storage.transaction(async () => gate);
						const updates = {
							jwks: { keys: [next.publicKey] },
							metadata: { openid_relying_party: { organization_name: "Requested" } },
						};
						const expected = structuredClone(updates);
						const pending = f.authority.updateSubordinate(subject, updates);
						updates.jwks.keys.length = 0;
						updates.metadata.openid_relying_party.organization_name = "Changed";
						release();
						await blocker;
						await pending;
						const stored = await f.storage.subordinate.fetch(subject);
						assert.deepEqual(stored?.jwks, expected.jwks);
						assert.deepEqual(stored?.metadata, expected.metadata);
						assert.deepEqual(
							(await f.storage.subordinateEvent?.history(issuer, subject))?.map((e) => e.event),
							["registration", "metadata_update", "jwks_update"],
						);
					},
				);
			}

			for (const intermediate of [false, true]) {
				for (const withMetadata of [false, true]) {
					QUnit.test(
						`${intermediate ? "Intermediate" : "TrustAnchor"} snapshots pending registration ${withMetadata ? "with" : "without"} metadata`,
						async (assert) => {
							const f = await fixture(intermediate);
							let release!: () => void;
							const gate = new Promise<void>((resolve) => {
								release = resolve;
							});
							const blocker = f.storage.transaction(async () => gate);
							const { metadata, ...base } = structuredClone(f.record);
							const record = { ...base, ...(withMetadata ? { metadata } : {}) };
							const expected = structuredClone(record);
							const other = entityId("https://other.example");
							const pending = f.authority.registerSubordinate(record);
							record.entityId = other;
							record.jwks.keys.length = 0;
							if (record.metadata)
								record.metadata.openid_relying_party.organization_name = "Changed";
							release();
							await blocker;
							await pending;
							const stored = await f.storage.subordinate.fetch(subject);
							assert.deepEqual(stored?.jwks, expected.jwks);
							assert.deepEqual(stored?.metadata, expected.metadata);
							assert.strictEqual(await f.storage.subordinate.fetch(other), undefined);
							assert.deepEqual(await f.storage.subordinateEvent?.history(issuer, other), []);
							assert.deepEqual(
								(await f.storage.subordinateEvent?.history(issuer, subject))?.map((e) => e.event),
								["registration"],
							);
						},
					);
				}
			}

			QUnit.test(
				"missing transaction capability fails before mutation and failed appends roll back state",
				async (assert) => {
					const f = await fixture();
					const broken: FederationStorage & { subordinate: SubordinateStore } = {
						...f.storage,
						subordinate: f.storage.subordinate,
						subordinateEvent: f.storage.subordinateEvent,
						transaction: (operation) =>
							f.storage.transaction((tx) => operation({ subordinate: tx.subordinate })),
					};
					await assert.rejects(
						(
							await TrustAnchor.create(fixtureHostConfig({ ...f.config, storage: broken }))
						).registerSubordinate(f.record),
						/Storage transaction requires storage capability subordinateEvent/,
					);
					assert.strictEqual(await f.storage.subordinate.fetch(subject), undefined);
					const failing: FederationStorage & { subordinate: SubordinateStore } = {
						...broken,
						transaction: (operation) =>
							f.storage.transaction((tx) =>
								operation({
									...tx,
									subordinateEvent: {
										history: async () => [],
										append: async () => {
											throw new Error("disk full");
										},
									},
								}),
							),
					};
					await assert.rejects(
						(
							await TrustAnchor.create(fixtureHostConfig({ ...f.config, storage: failing }))
						).registerSubordinate(f.record),
						/disk full/,
					);
					assert.strictEqual(await f.storage.subordinate.fetch(subject), undefined);
					assert.deepEqual(await f.storage.subordinateEvent?.history(issuer, subject), []);
				},
			);

			QUnit.test(
				"transaction retries commit only the successful attempt's events",
				async (assert) => {
					const f = await fixture();
					const retry = new Error("retry");
					let attempts = 0;
					const storage: FederationStorage & { subordinate: SubordinateStore } = {
						...f.storage,
						subordinate: f.storage.subordinate,
						subordinateEvent: f.storage.subordinateEvent,
						async transaction(operation) {
							try {
								await f.storage.transaction(async (tx) => {
									attempts++;
									await operation(tx);
									throw retry;
								});
							} catch (error) {
								if (error !== retry) throw error;
							}
							return f.storage.transaction((tx) => {
								attempts++;
								return operation(tx);
							});
						},
					};
					await (
						await TrustAnchor.create(fixtureHostConfig({ ...f.config, storage }))
					).registerSubordinate(f.record);
					assert.strictEqual(attempts, 2);
					assert.strictEqual(
						(await f.storage.subordinateEvent?.history(issuer, subject))?.length,
						1,
					);
				},
			);

			QUnit.test(
				"event capture can be enabled without publishing an HTTP route",
				async (assert) => {
					const f = await fixture();
					const authority = await TrustAnchor.create(
						fixtureHostConfig({
							...f.config,
							metadata: {
								federation_entity: {
									federation_fetch_endpoint: `${issuer}/fetch`,
									federation_list_endpoint: `${issuer}/list`,
								},
							},
						}),
					);
					await authority.registerSubordinate(f.record);
					assert.strictEqual(
						(await f.storage.subordinateEvent?.history(issuer, subject))?.length,
						1,
					);
					const response = await authority.handleRequest(
						new Request(`${endpoint}&sub=${encodeURIComponent(subject)}`),
					);
					assert.strictEqual(response.status, 404);
					const ec = decodeEntityStatement(await authority.getEntityConfiguration());
					assert.true(ec.ok);
					if (ec.ok)
						assert.strictEqual(
							ec.value.payload.metadata?.federation_entity?.federation_subordinate_events_endpoint,
							undefined,
						);
				},
			);

			QUnit.test("method errors are Federation errors only on the events route", async (assert) => {
				for (const methods of [undefined, ["private_key_jwt"], ["none", "private_key_jwt"]]) {
					const f = await fixture();
					const authority = await TrustAnchor.create(
						fixtureHostConfig({
							...f.config,
							metadata: {
								federation_entity: {
									...f.config.metadata.federation_entity,
									...(methods
										? { federation_subordinate_events_endpoint_auth_methods: methods }
										: {}),
								},
							},
						}),
					);
					const allow = methods?.includes("none") ? "GET, POST" : methods ? "POST" : "GET";
					const disallowed = methods?.includes("none")
						? ["PUT"]
						: methods
							? ["GET", "PUT"]
							: ["POST", "PUT"];
					for (const method of disallowed) {
						const response = await authority.handleRequest(new Request(endpoint, { method }));
						assert.strictEqual(response.status, 405);
						assert.strictEqual(response.headers.get("allow"), allow);
						assert.strictEqual(response.headers.get("content-type"), MediaType.Json);
						assert.strictEqual(response.headers.get("cache-control"), "no-store");
						const body = (await response.json()) as { error: string; error_description: string };
						assert.strictEqual(body.error, "invalid_request");
						assert.strictEqual(typeof body.error_description, "string");
					}
					const legacy = await authority.handleRequest(
						new Request(`${issuer}/list`, { method: "PUT" }),
					);
					assert.strictEqual(legacy.status, 405);
					assert.deepEqual(await legacy.json(), {
						error: "method_not_allowed",
						error_description: "Allowed request methods: GET",
					});
				}
			});
		});
	}

	{
		const anchor = entityId("https://ta.example");
		QUnit.module("Collection regressions", () => {
			QUnit.test(
				"authority routing preserves abort signals for form body readers",
				async (assert) => {
					const key = await generateSigningKey("ES256");
					const crypto = new FixtureCrypto({
						signer: new SigningEntryFixture(key.privateKey),
						publicJwk: key.publicKey,
					});
					const authority = await TrustAnchor.create(
						fixtureHostConfig({
							entityId: anchor,
							crypto,
							storage: memoryStorage({ collections: true, engine: testEngine }),
							metadata: {
								federation_entity: {
									federation_fetch_endpoint: `${anchor}/fetch`,
									federation_list_endpoint: `${anchor}/list`,
									federation_collection_endpoint: `${anchor}/collect`,
								},
							},
							collection: {
								trustAnchors: new Map(),
								options: { engine: testEngine, httpTimeoutMs: 1000 },
							},
						}),
					);
					let signal: AbortSignal | undefined;
					const handle = authority.collection!.handleRequest.bind(authority.collection);
					authority.collection!.handleRequest = async (request) => {
						signal = request.signal;
						return handle(request);
					};
					const ac = new AbortController();
					ac.abort();
					let cancelled = false;
					const request = createFederationRequest(`${anchor}/collect`, {
						method: "POST",
						headers: { "content-type": "application/x-www-form-urlencoded" },
						body: new ReadableStream({
							cancel() {
								cancelled = true;
							},
						}),
						signal: ac.signal,
						...({ duplex: "half" } as RequestInit),
					});
					const exposesStream = !!request.body;
					const pending = authority.handleRequest(request);
					assert.true(
						signal?.aborted ?? false,
						"the handler must receive the incoming aborted state",
					);
					assert.equal((await pending).status, 400);
					assert.equal(
						cancelled,
						exposesStream,
						"A readable transport stream receives cancellation",
					);
				},
			);
		});
	}
};
