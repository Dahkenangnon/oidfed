import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import { FederationErrorCode, JwtTyp, MediaType } from "../../../../packages/core/src/constants.js";
import { err, ok } from "../../../../packages/core/src/errors.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	type EntityCollectionCandidate,
	type EntityCollectionCollectorContext,
	EntityCollectionEntitySchema,
	EntityCollectionService,
} from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import {
	decodeEntityConfiguration,
	decodeEntityStatement,
} from "../../../../packages/core/src/jose/verify.js";
import { MemoryEntityCollectionStore } from "../../../../packages/core/src/storage/collection-memory.js";
import { fetchEntityConfiguration } from "../../../../packages/core/src/trust-chain/fetch.js";
import { validateTrustChain } from "../../../../packages/core/src/trust-chain/validate.js";
import type { HttpClient } from "../../../../packages/core/src/types.js";
import { entityId } from "../../../../packages/core/src/types.js";
import { collectionOptions } from "../../../storage-fixtures.js";
import { createCollectionFederation } from "../../fixtures/collection-federation.js";
import * as EntityCollectionFixture from "../../fixtures/entity-collection.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	QUnit.module("Collection configured accreditation", () => {
		async function fixture() {
			const graph = await createCollectionFederation({
				edges: [
					{ issuer: "ta", subject: "leaf" },
					{ issuer: "accreditor", subject: "issuer" },
				],
				marked: true,
			});
			for (const name of ["ta", "accreditor"]) {
				const decoded = decodeEntityStatement(graph.configurations.get(name)!);
				if (!decoded.ok) throw new Error("Invalid fixture");
				const { authority_hints: _hints, ...claims } = decoded.value.payload;
				const payload = {
					...claims,
					trust_mark_issuers: name === "ta" ? {} : { one: [graph.id("issuer")] },
					...(name === "accreditor" ? { exp: 2100 } : {}),
				};
				const jwt = await signEntityStatement(
					payload,
					new SigningEntryFixture(graph.keys.get(name)!.privateKey),
				);
				graph.configurations.set(name, jwt);
				graph.routes.set(
					`${graph.id(name)}/.well-known/openid-federation`,
					() => new Response(jwt, { headers: { "content-type": MediaType.EntityStatement } }),
				);
			}
			const accreditationAnchors = new Map([
				[graph.id("accreditor"), { jwks: { keys: [graph.keys.get("accreditor")!.publicKey] } }],
			]);
			const options = { clock: { now: () => 1500 }, httpClient: graph.httpClient };
			const established = await CorePublic.establishTrustMarkIssuerTrust({
				issuer: graph.id("issuer"),
				trustMarkType: "one",
				trustAnchors: accreditationAnchors,
				options: { ...options, engine: testEngine },
			});
			if (!established.ok) throw new Error(established.error.description);
			const oob: CorePublic.OutOfBandTrustMarkIssuer = {
				kind: "out-of-band",
				issuer: graph.id("issuer"),
				allowedTrustMarkTypes: ["one"],
				keys: { keys: [graph.keys.get("issuer")!.publicKey] },
			};
			graph.requests.length = 0;
			return { graph, options, accreditationAnchors, evidence: established.value, oob };
		}

		QUnit.test("same-anchor defaults and explicit issuer trust remain distinct", async (assert) => {
			const f = await fixture();
			const cases: [string, CorePublic.TrustMarkVerificationOptions | undefined, number][] = [
				["default", undefined, 0],
				["history alone", { historicalKeys: { mode: "supplied-only", maxAgeSeconds: 60 } }, 0],
				["provided OOB", { mode: "provided", issuerEvidence: [f.oob] }, 1],
				["provided federation", { mode: "provided", issuerEvidence: [f.evidence] }, 1],
				["resolve independent", { mode: "resolve", trustAnchors: f.accreditationAnchors }, 1],
				["provided missing", { mode: "provided", trustAnchors: f.accreditationAnchors }, 0],
				["resolved untrusted", { mode: "resolve", trustAnchors: f.graph.trustAnchors }, 0],
				[
					"wrong issuer",
					{ mode: "provided", issuerEvidence: [{ ...f.oob, issuer: "https://wrong.example" }] },
					0,
				],
				[
					"wrong type",
					{ mode: "provided", issuerEvidence: [{ ...f.oob, allowedTrustMarkTypes: ["other"] }] },
					0,
				],
				[
					"forged federation",
					{ mode: "provided", issuerEvidence: [structuredClone(f.evidence)] },
					0,
				],
			];
			for (const [name, verification, count] of cases) {
				f.graph.requests.length = 0;
				const service = new EntityCollectionService({
					trustAnchors: f.graph.trustAnchors,
					options: collectionOptions({
						...f.options,
						...(verification
							? { engine: testEngine, trustMarkVerification: verification }
							: { engine: testEngine }),
					}),
				});
				const refreshed = await service.refresh(f.graph.id("ta"));
				assert.true(refreshed.ok, `${name}: ${JSON.stringify(refreshed)}`);
				const result = await service.query({
					trustAnchor: f.graph.id("ta"),
					trustMarkType: ["one"],
				});
				assert.true(result.ok);
				if (result.ok) assert.equal(result.value.entities.length, count, name);
				if (verification?.mode === "provided")
					assert.false(
						f.graph.requests.some(
							(url) =>
								url.startsWith(f.graph.id("issuer")) || url.startsWith(f.graph.id("accreditor")),
						),
						"provided mode never discovers missing issuer evidence",
					);
				if (name === "provided federation" || name === "resolve independent")
					assert.equal(
						(await service.store.current(f.graph.id("ta")))?.entries.find(
							(e) => e.entity.entity_id === String(f.graph.id("leaf")),
						)?.verifiedMarks[0]?.expiresAt,
						2100,
						"accreditation deadline bounds mark eligibility",
					);
			}
		});

		QUnit.test(
			"an unavailable alternative does not discard an independently valid accreditation chain",
			async (assert) => {
				const f = await fixture();
				const decoded = decodeEntityConfiguration(f.graph.configurations.get("issuer")!);
				if (!decoded.ok) throw new Error("Invalid fixture");
				const issuerJwt = await signEntityStatement(
					{
						...decoded.value.payload,
						authority_hints: [f.graph.id("accreditor"), "https://unavailable.example"],
					},
					new SigningEntryFixture(f.graph.keys.get("issuer")!.privateKey),
				);
				f.graph.routes.set(
					`${f.graph.id("issuer")}/.well-known/openid-federation`,
					() => new Response(issuerJwt, { headers: { "content-type": MediaType.EntityStatement } }),
				);
				const options = {
					...f.options,
					httpClient: (async (url, init) => {
						if (
							new URL(url instanceof Request ? url.url : url.toString()).origin ===
							"https://unavailable.example"
						)
							throw new Error("Unavailable alternative");
						return f.graph.httpClient(url, init);
					}) satisfies HttpClient,
				};
				const proof = await CorePublic.establishTrustMarkIssuerTrust({
					issuer: f.graph.id("issuer"),
					trustMarkType: "one",
					trustAnchors: f.accreditationAnchors,
					options: { ...options, engine: testEngine },
				});
				assert.true(proof.ok, JSON.stringify(proof));
				const service = new EntityCollectionService({
					trustAnchors: f.graph.trustAnchors,
					options: collectionOptions({
						engine: testEngine,
						...options,
						trustMarkVerification: { mode: "resolve", trustAnchors: f.accreditationAnchors },
					}),
				});
				assert.true((await service.refresh(f.graph.id("ta"))).ok);
				const result = await service.query({
					trustAnchor: f.graph.id("ta"),
					trustMarkType: ["one"],
				});
				assert.true(result.ok && result.value.entities.length === 1);
			},
		);

		QUnit.test(
			"configured evidence still requires holder publication, valid signatures and delegation",
			async (assert) => {
				for (const variant of [
					"valid",
					"unpublished",
					"bad-signature",
					"delegation-required",
					"expired-evidence",
				]) {
					const f = await fixture();
					const decoded = decodeEntityConfiguration(f.graph.configurations.get("leaf")!);
					if (!decoded.ok) throw new Error("Invalid fixture");
					const refs = decoded.value.payload.trust_marks;
					if (variant === "unpublished") {
						const jwt = await signEntityStatement(
							{ ...decoded.value.payload, trust_marks: [] },
							new SigningEntryFixture(f.graph.keys.get("leaf")!.privateKey),
						);
						f.graph.routes.set(
							`${f.graph.id("leaf")}/.well-known/openid-federation`,
							() => new Response(jwt, { headers: { "content-type": MediaType.EntityStatement } }),
						);
					}
					const context =
						variant === "expired-evidence"
							? f.evidence
							: {
									...f.oob,
									...(variant === "bad-signature"
										? { keys: { keys: [f.graph.keys.get("ta")!.publicKey] } }
										: {}),
									...(variant === "delegation-required"
										? {
												trustMarkOwners: {
													one: {
														sub: "https://owner.example",
														jwks: { keys: [f.graph.keys.get("ta")!.publicKey] },
													},
												},
											}
										: {}),
								};
					const service = new EntityCollectionService({
						trustAnchors: f.graph.trustAnchors,
						options: collectionOptions({
							engine: testEngine,
							...f.options,
							clock: { now: () => (variant === "expired-evidence" ? 2100 : 1500) },
							trustMarkVerification: { mode: "provided", issuerEvidence: [context] },
						}),
						collector: async () =>
							ok([
								{
									entity: EntityCollectionEntitySchema.parse({
										entity_id: f.graph.id("leaf"),
										trust_marks: refs,
									}),
									expiresAt: 5000,
								},
							]),
					});
					assert.true((await service.refresh(f.graph.id("ta"))).ok, variant);
					const result = await service.query({
						trustAnchor: f.graph.id("ta"),
						trustMarkType: ["one"],
					});
					assert.true(result.ok);
					if (result.ok)
						assert.equal(result.value.entities.length, variant === "valid" ? 1 : 0, variant);
				}
			},
		);

		QUnit.test(
			"incomplete configured issuer resolution preserves the preceding snapshot within the shared budget",
			async (assert) => {
				const f = await fixture();
				let fail = false;
				let calls = 0;
				const service = new EntityCollectionService({
					trustAnchors: f.graph.trustAnchors,
					options: collectionOptions({
						engine: testEngine,
						...f.options,
						maxTotalFetches: 20,
						httpClient: async (url, init) => {
							calls++;
							if (fail && String(url).startsWith(f.graph.id("issuer")))
								throw new Error("Unavailable");
							return f.graph.httpClient(url, init);
						},
						trustMarkVerification: { mode: "resolve", trustAnchors: f.accreditationAnchors },
					}),
				});
				assert.true((await service.refresh(f.graph.id("ta"))).ok);
				const prior = await service.store.current(f.graph.id("ta"));
				fail = true;
				calls = 0;
				assert.false((await service.refresh(f.graph.id("ta"))).ok);
				assert.ok(calls <= 20);
				assert.deepEqual(await service.store.current(f.graph.id("ta")), prior);
			},
		);

		QUnit.test(
			"configured collection evidence reuses supplied historical keys and their freshness deadline",
			async (assert) => {
				const f = await fixture();
				const current = await generateSigningKey("ES256");
				const response = await signEntityStatement(
					{
						iss: f.graph.id("issuer"),
						iat: 1490,
						keys: [{ ...f.graph.keys.get("issuer")!.publicKey, iat: 900, exp: 1200 }],
					},
					new SigningEntryFixture(current.privateKey),
					{ typ: JwtTyp.JwkSet },
				);
				const service = new EntityCollectionService({
					trustAnchors: f.graph.trustAnchors,
					options: collectionOptions({
						engine: testEngine,
						...f.options,
						trustMarkVerification: {
							mode: "provided",
							issuerEvidence: [{ ...f.oob, keys: { keys: [current.publicKey] } }],
							historicalKeys: { mode: "supplied-only", maxAgeSeconds: 30, responses: [response] },
						},
					}),
				});
				assert.true((await service.refresh(f.graph.id("ta"))).ok);
				const entry = (await service.store.current(f.graph.id("ta")))?.entries.find(
					(e) => e.entity.entity_id === String(f.graph.id("leaf")),
				);
				assert.equal(entry?.verifiedMarks.length, 1);
				assert.equal(entry?.verifiedMarks[0]?.expiresAt, 1520);
			},
		);
	});

	QUnit.module("Collection extension consistency", () => {
		const anchor = entityId("https://ta.example");
		const anchors = new Map([[anchor, { jwks: { keys: [] } }]]);
		const clock = { now: () => 1500 };
		const candidate = (name: string): EntityCollectionCandidate => ({
			entity: EntityCollectionEntitySchema.parse({
				entity_id: `https://${name}.example`,
				entity_infos: { openid_provider: { display_name: name } },
			}),
			expiresAt: 3000,
		});

		QUnit.test(
			"custom collector types are reconciled before filtering and projection",
			async (assert) => {
				const first = candidate("first");
				first.entity.entity_types = ["federation_entity", "federation_entity", "custom"];
				const second = candidate("second");
				const third = candidate("third");
				delete third.entity.entity_infos;
				const fourth = candidate("fourth");
				fourth.entity.entity_infos = JSON.parse(
					'{"__proto__":{"display_name":"Extension"},"constructor":{}}',
				);
				const inputs = [first, second, third, fourth];
				const original = JSON.stringify(inputs);
				const service = new EntityCollectionService({
					trustAnchors: anchors,
					options: collectionOptions({ engine: testEngine, clock }),
					collector: async () => ok(inputs),
					filter: (entry) => {
						if (entry.entity.entity_id === first.entity.entity_id)
							assert.deepEqual(entry.entity.entity_types, [
								"federation_entity",
								"custom",
								"openid_provider",
							]);
						return true;
					},
				});
				assert.true((await service.refresh(anchor)).ok);
				assert.equal(JSON.stringify(inputs), original, "does not mutate application inventory");
				const result = await service.query({
					trustAnchor: anchor,
					entityType: ["openid_provider"],
					entityClaims: ["entity_id"],
				});
				assert.true(result.ok);
				if (result.ok)
					assert.deepEqual(result.value.entities, [
						{ entity_id: first.entity.entity_id },
						{ entity_id: second.entity.entity_id },
					]);
				const snapshot = await service.store.current(anchor);
				assert.strictEqual(
					snapshot?.entries.find((e) => e.entity.entity_id === third.entity.entity_id)?.entity
						.entity_types,
					undefined,
				);
				const extension = await service.query({ trustAnchor: anchor, entityType: ["__proto__"] });
				assert.true(extension.ok && extension.value.entities.length === 1);
				assert.strictEqual(Object.getPrototypeOf({}), Object.prototype);
			},
		);

		QUnit.test(
			"query matchers use frozen snapshots and preserve pagination and eligibility",
			async (assert) => {
				let calls = 0;
				const items = [
					candidate("alpha"),
					candidate("beta"),
					candidate("gamma"),
					{ ...candidate("expired"), expiresAt: 1000 },
				];
				const service = new EntityCollectionService({
					trustAnchors: anchors,
					options: collectionOptions({ engine: testEngine, clock }),
					maxPageSize: 1,
					collector: async () => ok(items),
					queryMatcher: (query, entity) => {
						calls++;
						assert.true(Object.isFrozen(entity.entity_infos?.openid_provider));
						assert.false(Reflect.set(entity, "entity_id", "https://mutated.example"));
						return query === "" || entity.entity_id.includes(query);
					},
				});
				assert.true((await service.refresh(anchor)).ok);
				assert.true((await service.query({ trustAnchor: anchor })).ok);
				assert.equal(calls, 0, "omitted query does not call matcher");
				const ids: string[] = [];
				let from: string | undefined;
				do {
					const page = await service.query({
						trustAnchor: anchor,
						query: "",
						entityClaims: ["entity_id"],
						...(from ? { from } : {}),
					});
					assert.true(page.ok);
					if (!page.ok) break;
					ids.push(...page.value.entities.map((e) => e.entity_id));
					from = page.value.next;
				} while (from);
				assert.deepEqual(ids, [
					"https://alpha.example",
					"https://beta.example",
					"https://gamma.example",
				]);
				const before = calls;
				const excluded = await service.query({
					trustAnchor: anchor,
					query: "",
					trustMarkType: ["missing"],
				});
				assert.true(excluded.ok && excluded.value.entities.length === 0);
				assert.equal(calls, before, "matcher cannot restore an ineligible mark");
				const defaults = new EntityCollectionService({
					trustAnchors: anchors,
					options: collectionOptions({ engine: testEngine, clock }, service.store),
				});
				const page = await defaults.query({ trustAnchor: anchor, query: "ALPHA" });
				assert.true(
					page.ok && page.value.entities.length === 1,
					"default remains case insensitive",
				);
			},
		);

		QUnit.test(
			"query callback errors cannot allocate cursors or escape as rejections",
			async (assert) => {
				for (const matcher of [
					() => {
						throw new Error("bad matcher");
					},
					() => Promise.resolve(true),
					() => Promise.reject(new Error("late rejection")),
					() => ({
						// biome-ignore lint/suspicious/noThenProperty: exercise accidental thenable callbacks.
						then: (_: unknown, reject: (e: Error) => void) => reject(new Error("thenable")),
					}),
					() => "yes",
				]) {
					const store = new MemoryEntityCollectionStore({ clock });
					let cursors = 0;
					store.saveCursor = async () => {
						cursors++;
					};
					const service = new EntityCollectionService({
						trustAnchors: anchors,
						options: collectionOptions({ engine: testEngine, clock }, store),

						collector: async () => ok([candidate("alpha"), candidate("beta")]),
						maxPageSize: 1,
						queryMatcher: matcher as unknown as CorePublic.EntityCollectionQueryMatcher,
					});
					assert.true((await service.refresh(anchor)).ok);
					const page = await service.query({ trustAnchor: anchor, query: "alpha" });
					assert.false(page.ok);
					assert.equal(cursors, 0);
					assert.equal(
						(await store.current(anchor))?.entries[0]?.entity.entity_id,
						"https://alpha.example",
					);
				}
			},
		);

		QUnit.test(
			"cancelling a queued refresh settles its caller without releasing the serialization barrier",
			async (assert) => {
				let release: () => void = () => {};
				let started: () => void = () => {};
				const active = new Promise<void>((resolve) => {
					started = resolve;
				});
				const held = new Promise<void>((resolve) => {
					release = resolve;
				});
				let calls = 0;
				const service = new EntityCollectionService({
					trustAnchors: anchors,
					options: collectionOptions({ engine: testEngine, clock }),
					collector: async () => {
						calls++;
						if (calls === 1) {
							started();
							await held;
						}
						return ok([candidate(calls === 1 ? "first" : "third")]);
					},
				});
				const first = service.refresh(anchor);
				await active;
				const cancellation = new AbortController();
				const second = service.refresh(anchor, { signal: cancellation.signal });
				cancellation.abort();
				let timer: ReturnType<typeof setTimeout> | undefined;
				const settled = await Promise.race([
					second,
					new Promise<undefined>((resolve) => {
						timer = setTimeout(() => resolve(undefined), 500);
					}),
				]);
				clearTimeout(timer);
				assert.ok(settled && !settled.ok, "cancelled caller returns while predecessor is held");
				const third = service.refresh(anchor);
				await Promise.resolve();
				await Promise.resolve();
				assert.equal(calls, 1, "later refresh has not overtaken held predecessor");
				release();
				assert.true((await first).ok);
				assert.false((await second).ok);
				assert.true((await third).ok);
				assert.equal(calls, 2, "cancelled collector never runs");
				assert.equal(
					(await service.store.current(anchor))?.entries[0]?.entity.entity_id,
					"https://third.example",
				);
			},
		);

		QUnit.test(
			"service cancellation releases active and queued callers and contains late callback failure",
			async (assert) => {
				const cancellation = new AbortController();
				let started: () => void = () => {};
				let reject: (e: Error) => void = () => {};
				const active = new Promise<void>((resolve) => {
					started = resolve;
				});
				let calls = 0;
				const service = new EntityCollectionService({
					trustAnchors: anchors,
					options: collectionOptions({ engine: testEngine, clock, signal: cancellation.signal }),
					collector: async () => {
						calls++;
						started();
						return new Promise((_, fail) => {
							reject = fail;
						});
					},
				});
				const first = service.refresh(anchor);
				await active;
				const second = service.refresh(anchor);
				cancellation.abort();
				assert.false((await first).ok);
				assert.false((await second).ok);
				assert.false((await service.refresh(anchor)).ok);
				reject(new Error("late collector rejection"));
				await Promise.resolve();
				assert.equal(calls, 1);
				assert.strictEqual(await service.store.current(anchor), undefined);
			},
		);

		QUnit.test(
			"custom authentication credentials in URLs never fall back to anonymous Collection access",
			async (assert) => {
				const f = await EntityCollectionFixture.seed();
				for (const methods of [["none", "api_key"], ["api_key"]]) {
					let verified = 0;
					const service = new EntityCollectionService({
						trustAnchors: f.trustAnchors,

						options: collectionOptions({ engine: testEngine, clock }, f.store),
						responder: { entityId: EntityCollectionFixture.anchor, isTrustAnchor: true },
						authentication: {
							methods,
							receiverEntityId: EntityCollectionFixture.anchor,
							extensions: {
								methods: {
									api_key: {
										parameters: ["api_key"],
										authenticate: async (input) => {
											verified++;
											return input.parameters.api_key?.[0] === "valid"
												? ok({ entityId: entityId("https://client.example") })
												: err({
														code: FederationErrorCode.InvalidClient,
														description: "Bad credential",
													});
										},
									},
								},
							},
						},
					});
					for (const method of ["GET", "POST"]) {
						const response = await service.handleRequest(
							createFederationRequest("https://collection.example?api_key=invalid", {
								method,
								...(method === "POST"
									? { headers: { "content-type": "application/x-www-form-urlencoded" }, body: "" }
									: {}),
							}),
						);
						assert.equal(response.status, method === "POST" ? 400 : 401);
					}
					assert.equal(verified, 0, "URL credential rejected before verifier");
					for (const key of ["invalid", "valid"]) {
						const response = await service.handleRequest(
							createFederationRequest("https://collection.example", {
								method: "POST",
								headers: { "content-type": "application/x-www-form-urlencoded" },
								body: `api_key=${key}`,
							}),
						);
						assert.equal(response.status, key === "valid" ? 200 : 401);
					}
					for (const method of ["GET", "POST"]) {
						const response = await service.handleRequest(
							createFederationRequest("https://collection.example?unrecognized=value", {
								method,
								...(method === "POST"
									? { headers: { "content-type": "application/x-www-form-urlencoded" }, body: "" }
									: {}),
							}),
						);
						assert.equal(response.status, methods.includes("none") ? 200 : 401);
					}
				}
			},
		);
	});

	{
		const anchor = entityId("https://ta.example");
		const candidate = (
			id = "https://leaf.example",
			expiresAt = 3000,
		): EntityCollectionCandidate => ({
			entity: EntityCollectionEntitySchema.parse({ entity_id: id, entity_types: ["custom"] }),
			expiresAt,
		});
		const keys = { keys: [] };
		const anchors = new Map([[anchor, { jwks: keys }]]);
		QUnit.module("Collection policies", () => {
			QUnit.test(
				"custom inventories use anchor context without traversal or query-time callbacks",
				async (assert) => {
					const other = entityId("https://other.example");
					let collected = 0;
					let filtered = 0;
					const contexts: EntityCollectionCollectorContext[] = [];
					const original = candidate();
					const service = new EntityCollectionService({
						trustAnchors: new Map([...anchors, [other, { jwks: keys }]]),
						options: collectionOptions({
							engine: testEngine,
							clock: { now: () => 1500 },
							httpClient: async () => {
								throw new Error("Unexpected network call");
							},
						}),
						collector: async (context) => {
							collected++;
							contexts.push(context);
							return ok([
								candidate("https://z.example"),
								context.trustAnchor === anchor ? original : candidate("https://other-leaf.example"),
							]);
						},
						filter: async (entry, context) => {
							filtered++;
							assert.true(Object.isFrozen(entry.entity));
							assert.false(Reflect.set(entry.entity, "entity_id", "https://changed.example"));
							assert.true(Object.isFrozen(context.trustAnchorJwks.keys));
							assert.strictEqual(entry.chainExpiresAt, undefined);
							return true;
						},
					});
					assert.true((await service.refresh(anchor)).ok);
					original.entity.entity_types?.push("changed-after-collection");
					assert.true((await service.refresh(other)).ok);
					for (let i = 0; i < 2; i++) {
						const page = await service.query({ trustAnchor: anchor });
						assert.true(page.ok);
						if (page.ok) {
							assert.deepEqual(
								page.value.entities.map((entity) => entity.entity_id),
								["https://leaf.example", "https://z.example"],
							);
							assert.deepEqual(page.value.entities[0]?.entity_types, ["custom"]);
						}
					}
					assert.equal(collected, 2);
					assert.equal(filtered, 4);
					assert.deepEqual(
						contexts.map((context) => context.trustAnchor),
						[anchor, other],
					);
					assert.equal(contexts[0]?.options.maxTotalFetches, 1000);
					const snapshot = await service.store.current(anchor);
					assert.equal(snapshot?.lastUpdated, 1500);
					assert.equal(snapshot?.entries[0]?.expiresAt, 3000);
					assert.strictEqual(snapshot?.entries[0]?.chainExpiresAt, undefined);
					assert.false((await service.refresh(entityId("https://unsupported.example"))).ok);
					assert.equal(collected, 2);
				},
			);

			QUnit.test(
				"filters can exclude entries and shorten but never extend eligibility",
				async (assert) => {
					let time = 1500;
					let deadline = 4000;
					const service = new EntityCollectionService({
						trustAnchors: anchors,
						options: collectionOptions({ engine: testEngine, clock: { now: () => time } }),
						collector: async () => ok([candidate(), candidate("https://excluded.example")]),
						filter: (entry) =>
							entry.entity.entity_id === "https://excluded.example"
								? false
								: { expiresAt: deadline },
					});
					assert.true((await service.refresh(anchor)).ok);
					assert.equal((await service.store.current(anchor))?.entries[0]?.expiresAt, 3000);
					deadline = 2000;
					assert.true((await service.refresh(anchor)).ok);
					assert.equal((await service.store.current(anchor))?.entries.length, 1);
					assert.equal((await service.store.current(anchor))?.entries[0]?.expiresAt, 2000);
					time = 2000;
					assert.deepEqual(await service.query({ trustAnchor: anchor }), {
						ok: true,
						value: { entities: [], last_updated: 1500 },
					});
				},
			);

			QUnit.test("excluding an intermediate does not prune its descendants", async (assert) => {
				const graph = await createCollectionFederation({
					edges: [
						{ issuer: "ta", subject: "mid" },
						{ issuer: "mid", subject: "leaf" },
					],
				});
				const service = new EntityCollectionService({
					trustAnchors: graph.trustAnchors,
					options: collectionOptions({
						engine: testEngine,
						clock: { now: () => 1500 },
						httpClient: graph.httpClient,
					}),
					filter: (entry) => String(entry.entity.entity_id) === graph.id("leaf"),
				});
				assert.true((await service.refresh(anchor)).ok);
				const result = await service.query({ trustAnchor: anchor });
				assert.true(result.ok);
				if (result.ok)
					assert.deepEqual(
						result.value.entities.map((entity) => String(entity.entity_id)),
						[String(graph.id("leaf"))],
					);
				assert.equal((await service.store.current(anchor))?.entries[0]?.chainExpiresAt, 5000);
			});

			QUnit.test(
				"invalid candidate sets preserve the current snapshot and existing cursors",
				async (assert) => {
					const graph = await createCollectionFederation({
						edges: [
							{ issuer: "ta", subject: "issuer" },
							{ issuer: "ta", subject: "leaf" },
						],
						marked: true,
					});
					const leaf = decodeEntityConfiguration(graph.configurations.get("leaf")!);
					if (!leaf.ok) throw new Error("Invalid fixture");
					const mismatch = {
						...candidate(),
						entity: {
							...candidate().entity,
							trust_marks: leaf.value.payload.trust_marks?.map((ref) => ({
								...ref,
								trust_mark_type: "different",
							})),
						},
					};
					let values: unknown = [candidate(), candidate("https://second.example")];
					const service = new EntityCollectionService({
						trustAnchors: anchors,
						maxEntities: 3,
						maxPageSize: 1,
						options: collectionOptions({ engine: testEngine, clock: { now: () => 1500 } }),
						collector: async () => ok(values as EntityCollectionCandidate[]),
					});
					assert.true((await service.refresh(anchor)).ok);
					const previous = await service.store.current(anchor);
					const first = await service.query({ trustAnchor: anchor });
					assert.true(first.ok && !!first.value.next);
					for (const invalid of [
						null,
						[mismatch],
						[{ ...candidate(), expiresAt: Infinity }],
						[{ ...candidate(), entity: { entity_id: "invalid" } }],
						[candidate(), candidate()],
						[1, 2, 3, 4].map((i) => candidate(`https://leaf${i}.example`)),
						[{ ...candidate(), verifiedMarks: [{ type: "forged", expiresAt: 3000 }] }],
						[
							{
								...candidate(),
								entity: {
									...candidate().entity,
									trust_marks: [{ trust_mark_type: "one", trust_mark: "not-a-jwt" }],
								},
							},
						],
					]) {
						values = invalid;
						assert.false((await service.refresh(anchor)).ok);
						assert.deepEqual(await service.store.current(anchor), previous);
						if (first.ok)
							assert.true(
								(await service.query({ trustAnchor: anchor, from: first.value.next })).ok,
							);
					}
				},
			);

			QUnit.test(
				"callback errors and invalid decisions never replace a published snapshot",
				async (assert) => {
					for (const phase of ["collector", "source-error", "filter", "decision"] as const) {
						let fail = false;
						const service = new EntityCollectionService({
							trustAnchors: anchors,
							options: collectionOptions({ engine: testEngine, clock: { now: () => 1500 } }),
							collector: async () => {
								if (fail && phase === "collector") throw new Error("Source failed");
								if (fail && phase === "source-error")
									return err({
										code: "temporarily_unavailable",
										description: "Source unavailable",
									});
								return ok([candidate()]);
							},
							filter: () => {
								if (fail && phase === "filter") throw new Error("Policy failed");
								return fail && phase === "decision" ? { expiresAt: NaN } : true;
							},
						});
						assert.true((await service.refresh(anchor)).ok);
						const previous = await service.store.current(anchor);
						fail = true;
						assert.false((await service.refresh(anchor)).ok, phase);
						assert.deepEqual(await service.store.current(anchor), previous);
					}
				},
			);

			QUnit.test(
				"cancellation settles uncooperative callbacks and releases subsequent refreshes",
				async (assert) => {
					for (const phase of ["collector", "filter", "transport"]) {
						let calls = 0;
						let transportSignal: AbortSignal | null | undefined;
						let entered!: () => void;
						let release!: () => void;
						const started = new Promise<void>((resolve) => {
							entered = resolve;
						});
						const gate = new Promise<void>((resolve) => {
							release = resolve;
						});
						const wait = async () => {
							if (++calls === 1) {
								entered();
								await gate;
							}
						};
						const service = new EntityCollectionService({
							trustAnchors: anchors,
							options: collectionOptions({
								engine: testEngine,
								clock: { now: () => 1500 },
								httpClient: async (_url, init) => {
									transportSignal = init?.signal;
									await wait();
									return new Response("{}");
								},
							}),
							collector: async (context) => {
								if (phase === "collector") await wait();
								if (phase === "transport")
									await context.options.httpClient!("https://slow.example");
								return ok([candidate()]);
							},
							filter: async () => {
								if (phase === "filter") await wait();
								return true;
							},
						});
						const controller = new AbortController();
						const pending = service.refresh(anchor, { signal: controller.signal });
						await started;
						controller.abort();
						if (phase === "transport") assert.true(transportSignal?.aborted ?? false);
						let timer: ReturnType<typeof setTimeout> | undefined;
						const settled = await Promise.race([
							pending,
							new Promise<undefined>((resolve) => {
								timer = setTimeout(() => resolve(undefined), 1000);
							}),
						]);
						clearTimeout(timer);
						if (!settled) {
							release();
							await pending;
							assert.ok(settled, `${phase}: abort must settle refresh`);
							continue;
						}
						assert.false(settled.ok, phase);
						assert.strictEqual(await service.store.current(anchor), undefined);
						assert.true((await service.refresh(anchor)).ok);
						const published = await service.store.current(anchor);
						release();
						await Promise.resolve();
						assert.deepEqual(await service.store.current(anchor), published);
					}
				},
			);

			QUnit.test("pre-aborted refreshes do not invoke application code", async (assert) => {
				let calls = 0;
				const service = new EntityCollectionService({
					trustAnchors: anchors,
					collector: async () => {
						calls++;
						return ok([]);
					},
					options: collectionOptions({ engine: testEngine }),
				});
				const controller = new AbortController();
				controller.abort();
				assert.false((await service.refresh(anchor, { signal: controller.signal })).ok);
				assert.equal(calls, 0);
			});

			QUnit.test(
				"custom sources qualify only marks published and verified by core",
				async (assert) => {
					for (const mode of ["valid", "unpublished", "untrusted-issuer", "bad-publication"]) {
						const graph = await createCollectionFederation({
							edges: [
								{ issuer: "ta", subject: "issuer" },
								{ issuer: "ta", subject: "leaf" },
							],
							marked: true,
							...(mode === "untrusted-issuer" ? { badKeyEdge: "ta|issuer" } : {}),
						});
						const raw = graph.configurations.get("leaf")!;
						const decoded = decodeEntityConfiguration(raw);
						if (!decoded.ok) throw new Error("Invalid fixture");
						if (mode === "unpublished" || mode === "bad-publication") {
							const jwt = await signEntityStatement(
								{
									...decoded.value.payload,
									...(mode === "unpublished" ? { trust_marks: [] } : {}),
								},
								new SigningEntryFixture(
									graph.keys.get(mode === "bad-publication" ? "ta" : "leaf")!.privateKey,
								),
							);
							graph.routes.set(
								`${graph.id("leaf")}/.well-known/openid-federation`,
								() =>
									new Response(jwt, {
										headers: { "content-type": "application/entity-statement+jwt" },
									}),
							);
						}
						const service = new EntityCollectionService({
							trustAnchors: graph.trustAnchors,
							options: collectionOptions({
								engine: testEngine,
								clock: { now: () => 1500 },
								httpClient: graph.httpClient,
							}),
							collector: async () =>
								ok([
									{
										entity: EntityCollectionEntitySchema.parse({
											entity_id: graph.id("leaf"),
											trust_marks: decoded.value.payload.trust_marks,
										}),
										expiresAt: 6000,
									},
								]),
							filter: (entry) => {
								assert.equal(entry.verifiedMarks.length, mode === "valid" ? 1 : 0);
								return true;
							},
						});
						assert.true((await service.refresh(anchor)).ok, mode);
						const unfiltered = await service.query({ trustAnchor: anchor });
						assert.true(unfiltered.ok && unfiltered.value.entities.length === 1, mode);
						const filtered = await service.query({ trustAnchor: anchor, trustMarkType: ["one"] });
						assert.true(filtered.ok);
						if (filtered.ok) assert.equal(filtered.value.entities.length, mode === "valid" ? 1 : 0);
						const entry = (await service.store.current(anchor))?.entries[0];
						assert.equal(entry?.expiresAt, 6000);
						assert.strictEqual(entry?.chainExpiresAt, undefined);
						if (mode === "valid") assert.equal(entry?.verifiedMarks[0]?.expiresAt, 4000);
						assert.false(
							graph.requests.some((url) => url.endsWith("/list")),
							"custom collection never traverses listings",
						);
					}
				},
			);

			QUnit.test(
				"network limits and incomplete custom mark verification preserve prior snapshots",
				async (assert) => {
					for (const mode of ["transport", "issuer-budget", "collector-budget"]) {
						const graph = await createCollectionFederation({
							edges: [
								{ issuer: "ta", subject: "issuer" },
								{ issuer: "ta", subject: "leaf" },
							],
							marked: true,
						});
						const leaf = decodeEntityConfiguration(graph.configurations.get("leaf")!);
						if (!leaf.ok) throw new Error("Invalid fixture");
						let changed = false;
						const service = new EntityCollectionService({
							trustAnchors: graph.trustAnchors,
							options: collectionOptions({
								engine: testEngine,
								clock: { now: () => 1500 },
								maxTotalFetches: mode === "transport" ? 1000 : mode === "issuer-budget" ? 2 : 1,
								httpClient: async (url, init) => {
									if (mode === "transport" && String(url).startsWith(graph.id("issuer")))
										throw new Error("Issuer unavailable");
									assert.equal(init?.redirect, "manual");
									return graph.httpClient(url, init);
								},
							}),
							collector: async (context) => {
								if (changed && mode === "collector-budget") {
									await fetchEntityConfiguration(anchor, context.options);
									await fetchEntityConfiguration(graph.id("leaf"), context.options);
								}
								return ok([
									{
										...candidate(),
										...(changed && mode !== "collector-budget"
											? {
													entity: EntityCollectionEntitySchema.parse({
														entity_id: graph.id("leaf"),
														trust_marks: leaf.value.payload.trust_marks,
													}),
												}
											: {}),
									},
								]);
							},
						});
						assert.true((await service.refresh(anchor)).ok);
						const previous = await service.store.current(anchor);
						changed = true;
						assert.false((await service.refresh(anchor)).ok, mode);
						assert.deepEqual(await service.store.current(anchor), previous, mode);
					}
				},
			);

			QUnit.test("chain validation reports invalid published marks separately", async (assert) => {
				const graph = await createCollectionFederation({
					edges: [
						{ issuer: "ta", subject: "issuer" },
						{ issuer: "ta", subject: "leaf" },
					],
					marked: true,
				});
				const result = await validateTrustChain(
					[
						graph.configurations.get("leaf")!,
						graph.statements.get(`${anchor}|${graph.id("leaf")}`)!,
						graph.configurations.get("ta")!,
					],
					graph.trustAnchors,
					{
						engine: testEngine,
						clock: { now: () => 4250 },
						verboseErrors: true,
						trustMarkIssuerKeys: new Map([
							[graph.id("issuer"), { keys: [graph.keys.get("issuer")!.publicKey] }],
						]),
					},
				);
				assert.true(result.valid);
				if (result.valid) {
					assert.deepEqual(result.chain.trustMarks, []);
					assert.true(
						result.chain.trustMarkEvaluations.every((mark) => mark.status !== "verified"),
					);
				}
				assert.deepEqual(result.errors, []);
			});

			QUnit.test(
				"entry lifetime and optional chain evidence independently bound eligibility",
				async (assert) => {
					const store = new MemoryEntityCollectionStore({ clock: { now: () => 1500 } });
					await store.publish({
						id: "mixed",
						trustAnchor: anchor,
						lastUpdated: 1400,
						entries: [
							{ ...candidate(), chainExpiresAt: 1400, verifiedMarks: [] },
							{ ...candidate("https://informational.example"), verifiedMarks: [] },
						],
					});
					const service = new EntityCollectionService({
						trustAnchors: anchors,

						options: collectionOptions({ engine: testEngine, clock: { now: () => 1500 } }, store),
					});
					const page = await service.query({ trustAnchor: anchor });
					assert.true(page.ok);
					if (page.ok)
						assert.deepEqual(
							page.value.entities.map((entity) => entity.entity_id),
							["https://informational.example"],
						);
				},
			);
		});
	}

	{
		async function fixture(
			config: {
				timeout?: boolean;
				maxTotalFetches?: number;
				custom?: boolean;
				knownIssuer?: boolean;
				issuerGraphs?: boolean;
			} = {},
		) {
			const graph = await createCollectionFederation({
				edges: [
					{ issuer: "ta", subject: "leaf" },
					{ issuer: "ta", subject: "healthy" },
					...(config.knownIssuer ? [{ issuer: "ta", subject: "issuer" }] : []),
				],
			});
			const unreachable = "https://unreachable-issuer.example";
			const issuer = config.knownIssuer ? graph.id("issuer") : unreachable;
			const payload = (name: string) => {
				const decoded = decodeEntityConfiguration(graph.configurations.get(name)!);
				if (!decoded.ok) throw new Error("Invalid signed fixture");
				return decoded.value.payload;
			};
			async function publish(name: string, changes: Record<string, unknown>) {
				const jwt = await signEntityStatement(
					{ ...payload(name), ...changes },
					new SigningEntryFixture(graph.keys.get(name)!.privateKey),
				);
				graph.configurations.set(name, jwt);
				graph.routes.set(
					`${graph.id(name)}/.well-known/openid-federation`,
					() =>
						new Response(jwt, { headers: { "content-type": "application/entity-statement+jwt" } }),
				);
			}
			await publish("ta", { trust_mark_issuers: { open: [], required: [issuer] } });
			let attempts = 0;
			let entered!: () => void;
			const pendingIssuer = new Promise<void>((resolve) => {
				entered = resolve;
			});
			const diagnostics: string[] = [];
			const issuerRequests = new Map<string, number>();
			const service = new EntityCollectionService({
				trustAnchors: graph.trustAnchors,
				options: collectionOptions({
					engine: testEngine,
					clock: { now: () => 1500 },
					httpTimeoutMs: config.timeout ? 20 : 1000,
					...(config.maxTotalFetches ? { maxTotalFetches: config.maxTotalFetches } : {}),
					logger: {
						debug(message) {
							diagnostics.push(message);
						},
						info() {},
						warn() {},
						error() {},
					},
					httpClient: async (url, init) => {
						const parsed = new URL(String(url));
						const branch = config.issuerGraphs
							? /^issuer-(\d+)-(\d+)-(\d+)\.example$/.exec(parsed.hostname)
							: null;
						if (branch) {
							const [, graphId, depth, index] = branch;
							issuerRequests.set(graphId!, (issuerRequests.get(graphId!) ?? 0) + 1);
							const identity = parsed.origin;
							const jwt = await signEntityStatement(
								{
									iat: 1000,
									exp: 5000,
									iss: identity,
									sub: parsed.pathname === "/fetch" ? parsed.searchParams.get("sub") : identity,
									jwks: { keys: [graph.keys.get("leaf")!.publicKey] },
									...(parsed.pathname === "/fetch"
										? {}
										: {
												authority_hints: Array.from(
													{ length: 5 },
													(_, i) =>
														`https://issuer-${graphId}-${Number(depth) + 1}-${Number(index) * 5 + i}.example`,
												),
												metadata: {
													federation_entity: {
														federation_fetch_endpoint: `${identity}/fetch`,
														federation_list_endpoint: `${identity}/fetch`,
													},
												},
											}),
								},
								new SigningEntryFixture(graph.keys.get("leaf")!.privateKey),
							);
							return new Response(jwt, {
								headers: { "content-type": "application/entity-statement+jwt" },
							});
						}
						if (parsed.origin === new URL(unreachable).origin) {
							attempts++;
							entered();
							if (config.timeout)
								return new Promise<Response>((_resolve, reject) => {
									const abort = () =>
										reject(new DOMException("Issuer request aborted", "AbortError"));
									if (init?.signal?.aborted) abort();
									else init?.signal?.addEventListener("abort", abort, { once: true });
								});
							throw new TypeError("Issuer unavailable");
						}
						return graph.httpClient(url, init);
					},
				}),
				...(config.custom
					? {
							collector: async () =>
								ok(
									["leaf", "healthy"].map((name) => ({
										entity: EntityCollectionEntitySchema.parse({
											entity_id: graph.id(name),
											trust_marks: payload(name).trust_marks,
										}),
										expiresAt: 3000,
									})),
								),
						}
					: {}),
			});
			async function marks(types: readonly string[], validSignature = true, issuers = [issuer]) {
				const refs = await Promise.all(
					types.flatMap((type) =>
						issuers.map(async (markIssuer) => ({
							trust_mark_type: type,
							trust_mark: await signEntityStatement(
								{
									iss: markIssuer,
									sub: graph.id("leaf"),
									iat: 1000,
									exp: 4000,
									trust_mark_type: type,
								},
								new SigningEntryFixture(
									graph.keys.get(config.knownIssuer && validSignature ? "issuer" : "leaf")!
										.privateKey,
								),
								{ typ: "trust-mark+jwt" },
							),
						})),
					),
				);
				await publish("leaf", { trust_marks: refs });
			}
			return {
				graph,
				service,
				marks,
				publish,
				pendingIssuer,
				diagnostics,
				issuerRequests,
				attempts: () => attempts,
			};
		}
		QUnit.module("Collection open issuers", () => {
			QUnit.test(
				"unreachable open issuers do not block fresh snapshots or qualify marks",
				async (assert) => {
					for (const config of [{}, { timeout: true }, { custom: true }]) {
						const f = await fixture(config);
						const anchor = f.graph.id("ta");
						assert.true((await f.service.refresh(anchor)).ok);
						const previous = await f.service.store.current(anchor);
						await f.marks(["open", "open"]);
						await f.publish("healthy", {
							metadata: { federation_entity: { display_name: "Updated" } },
						});
						for (let i = 1; i <= 2; i++) {
							assert.true((await f.service.refresh(anchor)).ok, JSON.stringify(config));
							const current = await f.service.store.current(anchor);
							assert.notEqual(current?.id, previous?.id, "a new snapshot is published");
							assert.equal(current?.entries.length, 2);
							const leaf = current?.entries.find(
								(entry) => String(entry.entity.entity_id) === f.graph.id("leaf"),
							);
							assert.deepEqual(leaf?.verifiedMarks, []);
							assert.equal(
								f.attempts(),
								i,
								"one lookup per issuer per refresh, despite repeated marks",
							);
							const filtered = await f.service.query({
								trustAnchor: anchor,
								trustMarkType: ["open"],
							});
							assert.true(filtered.ok && filtered.value.entities.length === 0);
							if (!config.custom)
								assert.equal(
									current?.entries.find(
										(entry) => String(entry.entity.entity_id) === f.graph.id("healthy"),
									)?.entity.entity_infos?.federation_entity?.display_name,
									"Updated",
								);
						}
						assert.true(
							f.diagnostics.some((message) => message.includes("unresolved open issuer")),
						);
					}
				},
			);

			QUnit.test(
				"cached open failures cannot hide a later explicit issuer failure",
				async (assert) => {
					for (const types of [["required"], ["open", "required"], ["required", "open"]]) {
						const f = await fixture();
						const anchor = f.graph.id("ta");
						assert.true((await f.service.refresh(anchor)).ok);
						const previous = await f.service.store.current(anchor);
						await f.marks(types);
						assert.false((await f.service.refresh(anchor)).ok, types.join(","));
						assert.equal(
							f.attempts(),
							1,
							"the unresolved outcome is reused without repeating network calls",
						);
						assert.deepEqual(await f.service.store.current(anchor), previous);
					}
				},
			);

			QUnit.test(
				"cancellation during an open issuer lookup still fails refresh",
				async (assert) => {
					const f = await fixture({ timeout: true });
					const anchor = f.graph.id("ta");
					assert.true((await f.service.refresh(anchor)).ok);
					const previous = await f.service.store.current(anchor);
					await f.marks(["open"]);
					const controller = new AbortController();
					const pending = f.service.refresh(anchor, { signal: controller.signal });
					await f.pendingIssuer;
					controller.abort();
					assert.false((await pending).ok);
					assert.deepEqual(await f.service.store.current(anchor), previous);
					assert.true(
						(await f.service.refresh(anchor)).ok,
						"a later refresh can complete without the unresolved mark",
					);
				},
			);

			QUnit.test("issuer failure simulation matches the exact origin", async (assert) => {
				const f = await fixture();
				for (const issuer of [
					"https://unreachable-issuer.example.attacker.test",
					"https://unreachable-issuer.example:8443",
				]) {
					await f.marks(["open"], true, [issuer]);
					assert.true((await f.service.refresh(f.graph.id("ta"))).ok);
					assert.true(f.graph.requests.includes(`${issuer}/.well-known/openid-federation`));
					assert.equal(f.attempts(), 0, "a different origin reaches the normal mock router");
				}
			});

			QUnit.test("open issuer lookups stop at the remaining refresh allowance", async (assert) => {
				for (const budget of [6, 9, 25]) {
					const f = await fixture({ maxTotalFetches: budget, issuerGraphs: true });
					const anchor = f.graph.id("ta");
					assert.true((await f.service.refresh(anchor)).ok);
					const previous = await f.service.store.current(anchor);
					await f.marks(["open"], true, ["https://issuer-0-0-0.example"]);
					f.graph.requests.length = 0;
					assert.true((await f.service.refresh(anchor)).ok, `budget ${budget}`);
					const current = await f.service.store.current(anchor);
					assert.notEqual(current?.id, previous?.id);
					assert.equal(current?.entries.length, 2);
					assert.true(current!.entries.every((entry) => entry.verifiedMarks.length === 0));
					assert.true(f.graph.requests.length + (f.issuerRequests.get("0") ?? 0) <= budget);
				}
			});

			QUnit.test("open issuer graphs have per-issuer and aggregate limits", async (assert) => {
				for (const custom of [false, true]) {
					const f = await fixture({ issuerGraphs: true, custom });
					const anchor = f.graph.id("ta");
					const issuers = [0, 1, 2, 3].map((id) => `https://issuer-${id}-0-0.example`);
					await f.marks(["open"], true, issuers);
					for (let refresh = 1; refresh <= 2; refresh++) {
						assert.true((await f.service.refresh(anchor)).ok);
						assert.equal(f.issuerRequests.get("0"), 50 * refresh);
						assert.equal(f.issuerRequests.get("1"), 50 * refresh);
						assert.equal(f.issuerRequests.get("2") ?? 0, 0);
						assert.equal(f.issuerRequests.get("3") ?? 0, 0);
						const current = await f.service.store.current(anchor);
						assert.equal(current?.entries.length, 2);
						assert.true(current!.entries.every((entry) => entry.verifiedMarks.length === 0));
					}
				}
			});

			QUnit.test("explicit issuer work completes before optional issuer graphs", async (assert) => {
				const f = await fixture({
					custom: true,
					knownIssuer: true,
					issuerGraphs: true,
					maxTotalFetches: 6,
				});
				await f.marks(["open"], true, ["https://issuer-0-0-0.example"]);
				const mark = await signEntityStatement(
					{
						iss: f.graph.id("issuer"),
						sub: f.graph.id("healthy"),
						iat: 1000,
						exp: 4000,
						trust_mark_type: "required",
					},
					new SigningEntryFixture(f.graph.keys.get("issuer")!.privateKey),
					{ typ: "trust-mark+jwt" },
				);
				await f.publish("healthy", {
					trust_marks: [{ trust_mark_type: "required", trust_mark: mark }],
				});
				assert.true((await f.service.refresh(f.graph.id("ta"))).ok);
				const current = await f.service.store.current(f.graph.id("ta"));
				assert.deepEqual(
					current?.entries.find((entry) => String(entry.entity.entity_id) === f.graph.id("leaf"))
						?.verifiedMarks,
					[],
				);
				assert.equal(
					current?.entries.find((entry) => String(entry.entity.entity_id) === f.graph.id("healthy"))
						?.verifiedMarks[0]?.type,
					"required",
				);
				assert.true(f.graph.requests.length + (f.issuerRequests.get("0") ?? 0) <= 6);
			});

			QUnit.test(
				"mandatory traversal still fails when its fetch budget is exceeded",
				async (assert) => {
					const f = await fixture({ maxTotalFetches: 5 });
					assert.false((await f.service.refresh(f.graph.id("ta"))).ok);
					assert.strictEqual(await f.service.store.current(f.graph.id("ta")), undefined);
					assert.equal(f.graph.requests.length, 5);
				},
			);

			QUnit.test(
				"open mark types still require a trusted issuer and a valid signature",
				async (assert) => {
					for (const custom of [false, true]) {
						const f = await fixture({ knownIssuer: true, custom });
						const anchor = f.graph.id("ta");
						for (const valid of [true, false]) {
							await f.marks(["open"], valid);
							assert.true((await f.service.refresh(anchor)).ok);
							const filtered = await f.service.query({
								trustAnchor: anchor,
								trustMarkType: ["open"],
							});
							assert.true(filtered.ok);
							if (filtered.ok) assert.equal(filtered.value.entities.length, valid ? 1 : 0);
						}
					}
				},
			);
		});
	}
};
