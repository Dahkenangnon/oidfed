import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import { createConcurrencyLimiter } from "../../../../packages/core/src/async-operation.js";
import { InternalErrorCode, JwtTyp, MediaType } from "../../../../packages/core/src/constants.js";
import { buildCollectionSnapshot } from "../../../../packages/core/src/entity-collection/refresh.js";
import { ok } from "../../../../packages/core/src/errors.js";
import { performFetch } from "../../../../packages/core/src/http/fetch.js";
import {
	COLLECTION_INFO_CLAIMS,
	EntityCollectionEntitySchema,
	type EntityCollectionRequestParams,
	EntityCollectionRequestSchema,
	EntityCollectionResponseSchema,
	EntityCollectionService,
	type EntityCollectionSnapshot,
	fetchEntityCollection,
} from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { FederationEntityMetadataSchema } from "../../../../packages/core/src/schemas/metadata.js";
import { esCacheKey, MemoryCache } from "../../../../packages/core/src/storage/cache.js";
import { MemoryEntityCollectionStore } from "../../../../packages/core/src/storage/collection-memory.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import { fetchSubordinateStatement } from "../../../../packages/core/src/trust-chain/fetch.js";
import { resolveTrustChains } from "../../../../packages/core/src/trust-chain/resolve.js";
import type { HttpClient } from "../../../../packages/core/src/types.js";
import { entityId } from "../../../../packages/core/src/types.js";
import { cacheStorage, collectionOptions } from "../../../storage-fixtures.js";
import {
	type CollectionGraphEdge,
	createCollectionFederation,
} from "../../fixtures/collection-federation.js";
import * as EntityCollectionFixture from "../../fixtures/entity-collection.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	{
		const { anchor, other, leafId, endpoint, now, seed, query, federation } =
			EntityCollectionFixture;
		QUnit.module("Entity Collection Draft 01", () => {
			QUnit.test(
				"invalid stored output fails before cursor allocation and clients report protocol errors",
				async (assert) => {
					for (const invalid of ["claim", "timestamp"]) {
						const f = await seed();
						const snapshot = structuredClone(f.snapshot);
						snapshot.id = `invalid-${invalid}`;
						if (invalid === "claim")
							(
								snapshot.entries[0]!.entity.entity_infos!.openid_provider as Record<string, unknown>
							).display_name = 17;
						else snapshot.lastUpdated = NaN;
						await assert.rejects(f.store.publish(snapshot), /Invalid collectionSnapshot/);
						f.store.current = async () => snapshot;
						let cursors = 0;
						const allocate = f.store.saveCursor.bind(f.store);
						f.store.saveCursor = async (...args) => {
							cursors++;
							return allocate(...args);
						};
						const result = await f.service.query({ limit: 1 });
						assert.false(result.ok);
						if (!result.ok) assert.equal(result.error.code, "server_error");
						assert.equal(cursors, 0);
						assert.false((await f.service.query({ entityClaims: [] })).ok);
					}
					for (const body of [
						"not-json",
						JSON.stringify({
							entities: [
								{
									entity_id: "https://entity.example",
									entity_infos: { federation_entity: { display_name: 17 } },
								},
							],
							next: "next-page",
						}),
					]) {
						const result = await fetchEntityCollection(
							endpoint,
							{},
							{
								engine: testEngine,
								httpClient: async () =>
									new Response(body, { headers: { "content-type": "application/json" } }),
							},
						);
						assert.false(result.ok);
						if (!result.ok) assert.equal(result.error.code, InternalErrorCode.InvalidResponse);
					}
					const transport = await fetchEntityCollection(
						endpoint,
						{},
						{
							engine: testEngine,
							httpClient: async () => {
								throw new Error("offline");
							},
						},
					);
					assert.false(transport.ok);
					if (!transport.ok) assert.equal(transport.error.code, InternalErrorCode.Network);
					const extension = {
						entities: [{ entity_id: "https://entity.example", custom: { value: 1 } }],
						custom_envelope: true,
					};
					const result = await fetchEntityCollection(
						endpoint,
						{},
						{ engine: testEngine, httpClient: async () => Response.json(extension) },
					);
					assert.true(result.ok);
					if (result.ok)
						assert.deepEqual(result.value, EntityCollectionResponseSchema.parse(extension));
				},
			);
			QUnit.test("snapshot capacity errors identify the current-anchor budget", async (assert) => {
				const f = await seed();
				const store = new MemoryEntityCollectionStore({ maxSnapshots: 1, clock: f.clock });
				await store.publish(f.snapshot);
				await assert.rejects(
					store.publish({ ...f.snapshot, id: "other", trustAnchor: other }),
					/capacity 1.*current anchors.*maxSnapshots/,
				);
				assert.ok(await store.current(anchor));
			});

			QUnit.test("metadata and extensible schemas enforce wire types", (assert) => {
				assert.true(
					FederationEntityMetadataSchema.safeParse({ federation_collection_endpoint: endpoint })
						.success,
				);
				for (const url of ["http://example.com/collect", `${endpoint}#`, `${endpoint}#fragment`])
					assert.false(
						FederationEntityMetadataSchema.safeParse({ federation_collection_endpoint: url })
							.success,
					);
				assert.true(
					EntityCollectionResponseSchema.safeParse({
						entities: [],
						last_updated: -0.5,
						extension: true,
					}).success,
				);
				assert.true(
					EntityCollectionResponseSchema.safeParse({
						entities: [
							{
								entity_id: leafId,
								entity_types: ["custom"],
								entity_infos: { custom: { extension: true } },
							},
						],
					}).success,
				);
				for (const bad of [
					{},
					{ entities: [{}] },
					{ entities: [], last_updated: Infinity },
					{ entities: [{ entity_id: leafId, entity_infos: { custom: { keywords: "wrong" } } }] },
				])
					assert.false(EntityCollectionResponseSchema.safeParse(bad).success);
				for (const locale of ["en", "en-US", "zh-Hant", "x-private", "i-klingon"])
					assert.true(EntityCollectionRequestSchema.safeParse({ locale: [locale] }).success);
				for (const locale of ["*", "en_US", "", "en-!"])
					assert.false(EntityCollectionRequestSchema.safeParse({ locale: [locale] }).success);
			});

			QUnit.test(
				"standalone and hosted responders apply all anchor selection rules",
				async (assert) => {
					const f = await seed();
					const standalone = new EntityCollectionService({
						trustAnchors: f.trustAnchors,

						options: collectionOptions({ engine: testEngine, clock: f.clock }, f.store),
					});
					assert.false((await standalone.query()).ok);
					assert.equal((await query(standalone, { trustAnchor: anchor })).entities.length, 3);
					const identified = new EntityCollectionService({
						trustAnchors: f.trustAnchors,

						responder: { entityId: leafId, isTrustAnchor: false },
						options: collectionOptions({ engine: testEngine }, f.store),
					});
					assert.deepEqual(await query(identified), { entities: [] });
					assert.equal((await query(f.service)).entities.length, 2);
					const unsupported = await f.service.query({ trustAnchor: other });
					assert.false(unsupported.ok);
					if (!unsupported.ok) assert.equal(unsupported.error.code, "invalid_trust_anchor");
					assert.equal(
						(await f.service.handleRequest(new Request(`${endpoint}&trust_anchor=${other}`)))
							.status,
						404,
					);
				},
			);

			QUnit.test(
				"pagination retains snapshots, binds requests, and allows changed page sizes",
				async (assert) => {
					const f = await seed();
					const first = await query(f.service, { limit: 1 });
					assert.equal(first.entities[0]?.entity_id, "https://a.example");
					assert.ok(first.next);
					await f.store.publish({ ...f.snapshot, id: "second", lastUpdated: 1600, entries: [] });
					const remaining = await query(f.service, { from: first.next, limit: 2 });
					assert.deepEqual(
						remaining.entities.map((entity) => entity.entity_id),
						["https://b.example", "https://c.example"],
					);
					assert.equal(remaining.last_updated, -0.5);
					assert.notOk(remaining.next);
					assert.false((await f.service.query({ from: first.next, query: "different" })).ok);
					assert.false((await f.service.query({ from: "unknown" })).ok);
					f.setNow(now + 901);
					assert.false((await f.service.query({ from: first.next })).ok);
					assert.deepEqual((await query(f.service)).entities, []);
				},
			);

			QUnit.test("omitted, capped, zero, and malformed limits", async (assert) => {
				const f = await seed();
				assert.equal((await query(f.service)).entities.length, 2);
				assert.equal((await query(f.service, { limit: 1000 })).entities.length, 2);
				const zero = await query(f.service, { limit: 0 });
				assert.deepEqual(zero.entities, []);
				assert.ok(zero.next);
				assert.equal(
					(await query(f.service, { from: zero.next, limit: 1 })).entities[0]?.entity_id,
					"https://a.example",
				);
				for (const limit of [-1, 0.5, Infinity, Number.MAX_SAFE_INTEGER + 1])
					assert.false((await f.service.query({ limit })).ok);
			});

			QUnit.test(
				"OR types, AND verified marks, and case-insensitive query compose",
				async (assert) => {
					const f = await seed();
					const all = await query(f.service, { entityType: ["custom_type", "openid_provider"] });
					assert.equal(all.entities.length, 2);
					assert.equal(
						(await query(f.service, { trustMarkType: ["one", "two"] })).entities.length,
						1,
					);
					assert.equal((await query(f.service, { trustMarkType: ["unknown"] })).entities.length, 0);
					assert.equal(
						(await query(f.service, { entityType: ["custom_type"], query: "B DEUTSCH" }))
							.entities[0]?.entity_id,
						"https://b.example",
					);
					const first = await query(f.service, { trustMarkType: ["one"], limit: 1 });
					f.setNow(2000);
					assert.equal((await query(f.service, { trustMarkType: ["one"] })).entities.length, 0);
					assert.false(
						(await f.service.query({ trustMarkType: ["one"], limit: 1, from: first.next })).ok,
					);
				},
			);

			QUnit.test(
				"claim projections and locales retain only requested available values",
				async (assert) => {
					const f = await seed();
					const result = await query(f.service, {
						entityType: ["openid_provider"],
						entityClaims: ["entity_infos", "entity_types"],
						infoClaims: ["display_name"],
						locale: ["EN", "de"],
					});
					const entity = result.entities[0]!;
					assert.deepEqual(entity.entity_types, ["openid_provider", "federation_entity"]);
					assert.deepEqual(entity.entity_infos?.openid_provider, {
						display_name: "A",
						"display_name#en-US": "a English",
						"display_name#de": "a Deutsch",
					});
					assert.deepEqual(entity.entity_infos?.federation_entity, {});
					const minimal = (await query(f.service, { entityClaims: [] })).entities[0]!;
					assert.deepEqual(Object.keys(minimal), ["entity_id"]);
					assert.equal(minimal.entity_id, "https://a.example");
					assert.equal(
						Object.keys(
							(await query(f.service, { infoClaims: ["display_name"], locale: ["fr"] }))
								.entities[0]!.entity_infos!.openid_provider!,
						).length,
						1,
					);
					for (const params of [{ entityClaims: ["unknown"] }, { infoClaims: ["unknown"] }]) {
						const failed = await f.service.query(params);
						assert.false(failed.ok);
						if (!failed.ok) assert.equal(failed.error.code, "unsupported_claim");
					}
					assert.true((await f.service.query({ infoClaims: [...COLLECTION_INFO_CLAIMS] })).ok);
				},
			);

			QUnit.test(
				"HTTP GET and form POST preserve repetitions and fixed query components",
				async (assert) => {
					const f = await seed();
					const client: HttpClient = async (input, init) =>
						f.service.handleRequest(createFederationRequest(String(input), init));
					for (const method of ["GET", "POST"] as const) {
						const result = await fetchEntityCollection(
							endpoint,
							{
								entityType: ["openid_provider", "custom_type"],
								locale: ["en", "de"],
								entityClaims: ["entity_infos", "entity_types"],
							},
							{ engine: testEngine, httpClient: client, method },
						);
						assert.true(result.ok);
					}
					for (const [suffix, code] of [
						["&limit=one", "invalid_request"],
						["&limit=1&limit=2", "invalid_request"],
						["&info_claims=unknown", "unsupported_claim"],
					]) {
						const response = await f.service.handleRequest(new Request(`${endpoint}${suffix}`));
						assert.equal(response.status, 400);
						const body = (await response.json()) as Record<string, unknown>;
						assert.equal(body.error, code);
						assert.equal(typeof body.error_description, "string");
					}
					const badPost = await f.service.handleRequest(
						createFederationRequest(endpoint, {
							method: "POST",
							body: "{}",
							headers: { "content-type": "application/json" },
						}),
					);
					assert.equal(badPost.status, 400);
					const wrongMethod = await f.service.handleRequest(
						new Request(endpoint, { method: "DELETE" }),
					);
					assert.equal(wrongMethod.status, 405);
					assert.equal(
						typeof ((await wrongMethod.json()) as Record<string, unknown>).error_description,
						"string",
					);
				},
			);

			QUnit.test(
				"unknown GET and POST extensions leave filtering and validation unchanged",
				async (assert) => {
					const f = await seed();
					const expected = await query(f.service, {
						query: "https://a.example",
						entityClaims: ["entity_infos"],
						infoClaims: ["display_name"],
						locale: ["en"],
					});
					for (const method of ["GET", "POST"]) {
						const form = new URLSearchParams([
							["future_extension", "first"],
							["future_extension", "second"],
							["__proto__", "ignored"],
							["constructor", "ignored"],
							["query", "https://a.example"],
							["entity_claims", "entity_infos"],
							["info_claims", "display_name"],
							["locale", "en"],
						]);
						const request = (params: URLSearchParams) => {
							const url = new URL(endpoint);
							if (method === "GET")
								for (const [name, value] of params) url.searchParams.append(name, value);
							return createFederationRequest(url, {
								method,
								...(method === "POST" ? { body: params } : {}),
							});
						};
						const response = await f.service.handleRequest(request(form));
						assert.equal(response.status, 200, method);
						assert.deepEqual(
							await response.json(),
							expected,
							`${method}: same filtered projection`,
						);
						for (const [name, value, code, status] of [
							["limit", "one", "invalid_request", 400],
							["info_claims", "unknown", "unsupported_claim", 400],
							["client_assertion", "invalid", "invalid_client", 401],
						] as const) {
							const invalid = new URLSearchParams(form);
							invalid.append(name, value);
							const rejected = await f.service.handleRequest(request(invalid));
							assert.equal(rejected.status, status, `${method}: ${name}`);
							assert.propContains(await rejected.json(), { error: code });
						}
					}
				},
			);

			QUnit.test(
				"mixed authentication permits anonymous POST but rejects supplied invalid credentials",
				async (assert) => {
					const f = await seed();
					const service = new EntityCollectionService({
						trustAnchors: f.trustAnchors,

						endpoint,
						responder: { entityId: anchor, isTrustAnchor: true },
						options: collectionOptions(
							{ engine: testEngine, clock: f.clock },
							f.store,
							new MemoryReplayStore({ engine: testEngine, clock: f.clock }),
						),
						authentication: {
							methods: ["none", "private_key_jwt"],
							receiverEntityId: anchor,
							getClientFederationJwks: async () => ({ keys: [f.key.publicKey] }),
						},
					});
					const client: HttpClient = async (input, init) =>
						service.handleRequest(createFederationRequest(String(input), init));
					assert.true(
						(
							await fetchEntityCollection(
								endpoint,
								{},
								{ engine: testEngine, httpClient: client, method: "POST" },
							)
						).ok,
					);
					assert.false(
						(
							await fetchEntityCollection(
								endpoint,
								{},
								{ engine: testEngine, httpClient: client, clientAssertion: "" },
							)
						).ok,
					);
					assert.false(
						(
							await fetchEntityCollection(
								endpoint,
								{},
								{ engine: testEngine, httpClient: client, clientAssertion: "invalid" },
							)
						).ok,
					);
					const jwt = await signEntityStatement(
						{
							iss: leafId,
							sub: leafId,
							aud: anchor,
							iat: now,
							exp: 1800,
							jti: "unique-client-assertion",
						},
						new SigningEntryFixture(f.key.privateKey),
						{ typ: "JWT" },
					);
					assert.true(
						(
							await fetchEntityCollection(
								endpoint,
								{},
								{ engine: testEngine, httpClient: client, clientAssertion: jwt },
							)
						).ok,
					);
					assert.equal(
						(await service.handleRequest(new Request(`${endpoint}&client_assertion_type=bad`)))
							.status,
						401,
					);
					assert.equal(
						(
							await service.handleRequest(
								createFederationRequest(`${endpoint}&client_assertion=invalid`, {
									method: "POST",
									headers: { "content-type": "application/x-www-form-urlencoded" },
									body: "",
								}),
							)
						).status,
						400,
						"misplaced credentials cannot fall back to anonymous POST",
					);
				},
			);

			QUnit.test(
				"response failures cancel unread streams and never follow redirects",
				async (assert) => {
					let cancelled = 0;
					for (const status of [301, 302, 303, 307, 308]) {
						let calls = 0;
						const result = await fetchEntityCollection(
							endpoint,
							{},
							{
								engine: testEngine,
								clientAssertion: "secret",
								httpClient: async (_url, init) => {
									calls++;
									assert.equal(init?.redirect, "manual");
									return new Response(
										new ReadableStream({
											cancel() {
												cancelled++;
											},
										}),
										{ status, headers: { location: "https://attacker.example" } },
									);
								},
							},
						);
						assert.false(result.ok);
						assert.equal(calls, 1);
					}
					assert.equal(cancelled, 5);
					for (const [body, contentType] of [
						["{}", "application/json"],
						["bad", "application/json"],
						["{}", "text/plain"],
					])
						assert.false(
							(
								await fetchEntityCollection(
									endpoint,
									{},
									{
										engine: testEngine,
										httpClient: async () =>
											new Response(body, { headers: { "content-type": contentType! } }),
									},
								)
							).ok,
						);
					assert.false(
						(
							await fetchEntityCollection(
								endpoint,
								{},
								{
									engine: testEngine,
									maxResponseBytes: 1,
									httpClient: async () =>
										new Response('{"entities":[]}', {
											headers: { "content-type": MediaType.Json },
										}),
								},
							)
						).ok,
					);
					const stalled = await fetchEntityCollection(
						endpoint,
						{},
						{
							engine: testEngine,
							httpTimeoutMs: 5,
							httpClient: async () =>
								new Response(
									new ReadableStream({
										cancel() {
											cancelled++;
										},
									}),
									{ headers: { "content-type": MediaType.Json } },
								),
						},
					);
					assert.false(stalled.ok);
					assert.equal(cancelled, 6);
				},
			);

			QUnit.test(
				"failed, cancelled, and budget-limited refreshes preserve the preceding snapshot",
				async (assert) => {
					const f = await federation();
					assert.true((await f.root.collection!.refresh(anchor)).ok);
					const before = await f.root.collection!.store.current(anchor);
					f.fail("middle.example");
					assert.false((await f.root.collection!.refresh(anchor)).ok);
					assert.deepEqual(await f.root.collection!.store.current(anchor), before);
					const controller = new AbortController();
					controller.abort();
					assert.false(
						(await f.root.collection!.refresh(anchor, { signal: controller.signal })).ok,
					);
					assert.deepEqual(await f.root.collection!.store.current(anchor), before);
					const limited = new EntityCollectionService({
						...f.collection,

						options: collectionOptions(
							{ ...f.collection.options, maxTotalFetches: 1 },
							f.root.collection!.store,
						),
					});
					assert.false((await limited.refresh(anchor)).ok);
					assert.deepEqual(await f.root.collection!.store.current(anchor), before);
				},
			);

			QUnit.test(
				"signed marks require an authorized issuer, correct binding, and current validity",
				async (assert) => {
					for (const mode of [
						"valid",
						"expired",
						"wrong-subject",
						"wrong-type",
						"unauthorized",
						"invalid-signature",
						"malformed",
					] as const) {
						const f = await federation(mode);
						const refreshed = await f.root.collection!.refresh(anchor);
						assert.true(refreshed.ok, `${mode}: ${JSON.stringify(refreshed)}`);
						const unfiltered = await query(f.root.collection!);
						assert.equal(
							unfiltered.entities.some((entity) => String(entity.entity_id) === leafId),
							mode !== "wrong-type" && mode !== "malformed",
							`${mode}: mark trust is separate from mandatory reference syntax`,
						);
						const response = await query(f.root.collection!, { trustMarkType: ["one"] });
						assert.equal(
							response.entities.length,
							mode === "valid" ? 1 : 0,
							`${mode}: ${JSON.stringify(f.diagnostics)}`,
						);
						if (mode === "valid") {
							assert.equal(response.entities[0]?.entity_id, leafId);
							assert.equal(response.entities[0]?.trust_marks?.[0]?.trust_mark_type, "one");
						}
					}
				},
			);

			QUnit.test(
				"cycles terminate and invalid attestations cannot introduce entities",
				async (assert) => {
					const f = await federation();
					await f.middleStorage.subordinate.register({
						entityId: anchor,
						jwks: { keys: [f.rootKey.publicKey] },
						createdAt: now,
						updatedAt: now,
					});
					assert.true((await f.root.collection!.refresh(anchor)).ok);
					assert.equal((await query(f.root.collection!)).entities.length, 2);
					await f.middleStorage.subordinate.update(
						leafId,
						{
							jwks: { keys: [f.rootKey.publicKey] },
						},
						f.collection.options.clock.now(),
					);
					await f.storage.cache.clear();
					assert.true((await f.root.collection!.refresh(anchor)).ok);
					assert.equal(
						(await query(f.root.collection!, { entityType: ["oauth_resource"] })).entities.length,
						0,
					);
					const limited = new EntityCollectionService({
						...f.collection,
						maxEntities: 1,
						options: collectionOptions(f.collection.options),
					});
					assert.false((await limited.refresh(anchor)).ok);
				},
			);

			QUnit.test(
				"byte caps paginate whole entries without dropping requested claims",
				async (assert) => {
					const f = await seed();
					const service = new EntityCollectionService({
						trustAnchors: f.trustAnchors,

						responder: { entityId: anchor, isTrustAnchor: true },
						options: collectionOptions(
							{ engine: testEngine, clock: f.clock, maxResponseBytes: 600 },
							f.store,
						),
					});
					const page = await query(service, { entityClaims: ["entity_types", "entity_infos"] });
					assert.equal(page.entities.length, 1);
					assert.ok(page.next);
					assert.deepEqual(
						page.entities[0]?.entity_infos,
						(await query(f.service)).entities[0]?.entity_infos,
					);
					const tiny = new EntityCollectionService({
						trustAnchors: f.trustAnchors,

						responder: { entityId: anchor, isTrustAnchor: true },
						options: collectionOptions(
							{ engine: testEngine, clock: f.clock, maxResponseBytes: 100 },
							f.store,
						),
					});
					assert.false((await tiny.query()).ok);
				},
			);

			QUnit.test(
				"strict authentication rejects replay, wrong audience, and incomplete assertions",
				async (assert) => {
					const f = await seed();
					const service = new EntityCollectionService({
						trustAnchors: f.trustAnchors,

						responder: { entityId: anchor, isTrustAnchor: true },
						options: collectionOptions(
							{ engine: testEngine, clock: f.clock, clockSkewSeconds: 0 },
							f.store,
							new MemoryReplayStore({ engine: testEngine, clock: f.clock }),
						),
						authentication: {
							methods: ["private_key_jwt"],
							receiverEntityId: anchor,
							allowedAlgorithms: ["ES256"],
							getClientFederationJwks: async () => ({ keys: [f.key.publicKey] }),
						},
					});
					const httpClient: HttpClient = async (input, init) =>
						service.handleRequest(createFederationRequest(String(input), init));
					assert.false(
						(await fetchEntityCollection(endpoint, {}, { engine: testEngine, httpClient })).ok,
					);
					for (const extra of [
						{ aud: other },
						{ exp: 1000 },
						{ jti: "" },
						{ iat: 2000 },
						{ sub: other },
					]) {
						const jwt = await signEntityStatement(
							{
								iss: leafId,
								sub: leafId,
								aud: anchor,
								iat: now,
								exp: 2000,
								jti: globalThis.crypto.randomUUID(),
								...extra,
							},
							new SigningEntryFixture(f.key.privateKey),
							{ typ: "JWT" },
						);
						assert.false(
							(
								await fetchEntityCollection(
									endpoint,
									{},
									{ engine: testEngine, httpClient, clientAssertion: jwt },
								)
							).ok,
							JSON.stringify(extra),
						);
					}
					const jwt = await signEntityStatement(
						{
							iss: leafId,
							sub: leafId,
							aud: anchor,
							exp: 2000,
							jti: globalThis.crypto.randomUUID(),
						},
						new SigningEntryFixture(f.key.privateKey),
						{ typ: "JWT" },
					);
					assert.true(
						(
							await fetchEntityCollection(
								endpoint,
								{},
								{ engine: testEngine, httpClient, clientAssertion: jwt },
							)
						).ok,
					);
					assert.false(
						(
							await fetchEntityCollection(
								endpoint,
								{},
								{ engine: testEngine, httpClient, clientAssertion: jwt },
							)
						).ok,
					);
					const unavailable = new EntityCollectionService({
						trustAnchors: f.trustAnchors,
						responder: { entityId: anchor, isTrustAnchor: true },
						options: collectionOptions({ engine: testEngine, clock: f.clock }, undefined, {
							useJti: async () => {
								throw new Error("unavailable");
							},
						}),
						authentication: {
							methods: ["private_key_jwt"],
							receiverEntityId: anchor,
							getClientFederationJwks: async () => ({ keys: [f.key.publicKey] }),
						},
					});
					const response = await unavailable.handleRequest(
						createFederationRequest(endpoint, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: new URLSearchParams({
								client_assertion: jwt,
								client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
							}),
						}),
					);
					assert.equal(response.status, 500, "replay backend errors remain server failures");
				},
			);

			QUnit.test(
				"request bodies are bounded and cancellation cannot hang a handler",
				async (assert) => {
					const f = await seed();
					const service = new EntityCollectionService({
						trustAnchors: f.trustAnchors,
						options: collectionOptions({ engine: testEngine, httpTimeoutMs: 5 }),
					});
					const form = {
						method: "POST",
						headers: { "content-type": "application/x-www-form-urlencoded" },
					};
					const empty = await service.handleRequest(
						createFederationRequest(endpoint, { ...form, body: "" }),
					);
					const absent = await service.handleRequest(createFederationRequest(endpoint, form));
					assert.equal(absent.status, empty.status);
					assert.deepEqual(
						await absent.json(),
						await empty.json(),
						"Omitting the body uses the empty form",
					);
					let cancelled = false;
					const stalled = createFederationRequest(endpoint, {
						method: "POST",
						headers: { "content-type": "application/x-www-form-urlencoded" },
						body: new ReadableStream({
							cancel() {
								cancelled = true;
							},
						}),
						...({ duplex: "half" } as RequestInit),
					});
					const exposesStream = !!stalled.body;
					const response = await service.handleRequest(stalled);
					assert.equal(response.status, 400);
					assert.equal(cancelled, exposesStream);
					if (!exposesStream)
						assert.false(stalled.bodyUsed, "An opaque stream is rejected without buffering");
					assert.equal(
						(
							await service.handleRequest(
								createFederationRequest(endpoint, {
									method: "POST",
									headers: { "content-type": "application/x-www-form-urlencoded" },
									body: "a".repeat(65537),
								}),
							)
						).status,
						413,
					);
					assert.equal(
						(await service.handleRequest(new Request(`${endpoint}&query=${"a".repeat(65537)}`)))
							.status,
						400,
					);
				},
			);

			QUnit.test("expired evidence and unsupported anchors remain isolated", async (assert) => {
				const f = await seed();
				const service = new EntityCollectionService({
					trustAnchors: new Map([...f.trustAnchors, [other, f.trustAnchors.get(anchor)!]]),

					options: collectionOptions({ engine: testEngine, clock: f.clock }, f.store),
				});
				const unavailable = await service.query({ trustAnchor: other });
				assert.false(unavailable.ok);
				if (!unavailable.ok) assert.equal(unavailable.error.code, "temporarily_unavailable");
				const first = await query(f.service, { limit: 1 });
				assert.false((await service.query({ trustAnchor: other, from: first.next })).ok);
				f.setNow(5000);
				assert.equal((await query(f.service)).entities.length, 0);
			});

			QUnit.test("receiver identity and claim support cannot be misrepresented", async (assert) => {
				const f = await seed();
				const service = new EntityCollectionService({
					trustAnchors: f.trustAnchors,
					authentication: { methods: ["none"], receiverEntityId: leafId },
					options: collectionOptions({ engine: testEngine }),
				});
				assert.deepEqual(await query(service), { entities: [] });
				for (const endpoint of ["", "http://example.com/collect", "https://example.com/collect#"])
					assert.throws(
						() =>
							new EntityCollectionService({
								trustAnchors: f.trustAnchors,
								endpoint,
								options: collectionOptions({ engine: testEngine }),
							}),
					);
				assert.throws(
					() =>
						new EntityCollectionService({
							trustAnchors: f.trustAnchors,
							responder: { entityId: anchor, isTrustAnchor: true },
							authentication: { methods: ["none"], receiverEntityId: leafId },
							options: collectionOptions({ engine: testEngine }),
						}),
				);
				const invalidClaim = await f.service.query({ entityClaims: ["entity_types#en"] });
				assert.false(invalidClaim.ok);
				if (!invalidClaim.ok) assert.equal(invalidClaim.error.code, "unsupported_claim");
			});

			QUnit.test(
				"snapshot/cursor capacity and detached reads protect stored state",
				async (assert) => {
					const f = await seed();
					const snapshot = (await f.store.current(anchor))!;
					snapshot.entries[0]!.entity.entity_infos!.openid_provider!.display_name = "mutated";
					assert.equal(
						(await query(f.service)).entities[0]?.entity_infos?.openid_provider?.display_name,
						"A",
					);
					const limited = new MemoryEntityCollectionStore({
						clock: f.clock,
						maxSnapshots: 1,
						maxCursors: 1,
					});
					await limited.publish(f.snapshot);
					await limited.publish({ ...f.snapshot, id: "replacement" });
					assert.notOk(await limited.snapshot("first"));
					assert.equal((await limited.current(anchor))?.id, "replacement");
					assert.throws(
						() =>
							new EntityCollectionService({
								trustAnchors: f.trustAnchors,
								maxPageSize: 0,
								options: collectionOptions({ engine: testEngine }),
							}),
					);
				},
			);
		});
	}

	{
		const clock = { now: () => 1500 };
		const anchor = entityId("https://ta.example");
		const endpoint = "https://provider.example/collect";
		async function seeded() {
			const store = new MemoryEntityCollectionStore({ clock });
			const snapshot: EntityCollectionSnapshot = {
				id: "previous",
				trustAnchor: anchor,
				lastUpdated: 1200,
				entries: [],
			};
			await store.publish(snapshot);
			return { store, snapshot };
		}
		QUnit.module("Collection regressions", () => {
			QUnit.test(
				"subordinate fetches without issuer context retain their cache contract",
				async (assert) => {
					const cache = new MemoryCache({ clock });
					const subject = entityId("https://client.example");
					const keys = await generateSigningKey("ES256");
					const jwt = await signEntityStatement(
						{ exp: clock.now() + 1000 },
						new SigningEntryFixture(keys.privateKey),
						{ typ: JwtTyp.EntityStatement },
					);
					await cache.set(await esCacheKey(anchor, subject, testEngine), jwt, 1000);
					let requests = 0;
					const result = await fetchSubordinateStatement(`${anchor}/fetch`, subject, {
						engine: testEngine,
						storage: cacheStorage(cache),
						clock,
						httpClient: async () => {
							requests++;
							throw new Error("Unexpected fetch");
						},
					});
					assert.true(result.ok);
					if (result.ok) assert.equal(result.value, jwt);
					assert.equal(requests, 0);
				},
			);

			QUnit.test(
				"aborted limiter waiters settle without acquiring an occupied slot",
				async (assert) => {
					const ac = new AbortController();
					const limiter = createConcurrencyLimiter(1, ac.signal);
					let release!: () => void;
					let started!: () => void;
					const gate = new Promise<void>((resolve) => {
						release = resolve;
					});
					const entered = new Promise<void>((resolve) => {
						started = resolve;
					});
					const active = limiter(async () => {
						started();
						await gate;
						return "active";
					});
					await entered;
					let admitted = 0;
					const queued = [1, 2, 3].map(() =>
						limiter(async () => {
							admitted++;
						}).then(
							() => "ran",
							(error: Error) => error.name,
						),
					);
					ac.abort();
					assert.deepEqual(await Promise.all(queued), ["AbortError", "AbortError", "AbortError"]);
					assert.equal(admitted, 0);
					release();
					assert.equal(await active, "active");
					assert.equal(
						await limiter(async () => "late").catch((error: Error) => error.name),
						"AbortError",
					);
				},
			);

			QUnit.test(
				"resolver completion status identifies limits and cancellation",
				async (assert) => {
					const graph = await createCollectionFederation({
						edges: [
							{ issuer: "ta", subject: "a" },
							{ issuer: "ta", subject: "b" },
							{ issuer: "a", subject: "issuer" },
							{ issuer: "b", subject: "issuer" },
						],
					});
					for (const limits of [
						{ maxTotalFetches: 0 },
						{ maxTotalFetches: 1 },
						{ maxChainDepth: 1 },
						{ maxAuthorityHints: 1 },
					]) {
						const result = await resolveTrustChains(graph.id("issuer"), graph.trustAnchors, {
							engine: testEngine,
							clock,
							httpClient: graph.httpClient,
							maxConcurrentFetches: 1,
							...limits,
						});
						assert.true(result.incomplete === true, JSON.stringify(limits));
						if ("maxAuthorityHints" in limits)
							assert.equal(result.chains.length, 1, "a valid partial result is still incomplete");
					}
					const ac = new AbortController();
					ac.abort();
					assert.true(
						(
							await resolveTrustChains(graph.id("issuer"), graph.trustAnchors, {
								engine: testEngine,
								clock,
								httpClient: graph.httpClient,
								signal: ac.signal,
							})
						).incomplete === true,
					);
					const complete = await resolveTrustChains(graph.id("issuer"), graph.trustAnchors, {
						engine: testEngine,
						clock,
						httpClient: graph.httpClient,
						maxConcurrentFetches: 1,
					});
					assert.equal(complete.chains.length, 2);
					assert.notOk(complete.incomplete);
				},
			);

			QUnit.test(
				"issuer resolution finishes at concurrency one and abort releases refresh queues",
				async (assert) => {
					const graph = await createCollectionFederation({
						edges: [
							{ issuer: "ta", subject: "leaf" },
							{ issuer: "ta", subject: "mid" },
							{ issuer: "mid", subject: "issuer" },
						],
						marked: true,
					});
					const service = new EntityCollectionService({
						trustAnchors: graph.trustAnchors,
						options: collectionOptions({
							engine: testEngine,
							clock,
							httpClient: graph.httpClient,
							maxConcurrentFetches: 1,
						}),
					});
					const ac = new AbortController();
					const first = service.refresh(graph.id("ta"), { signal: ac.signal });
					let timeout: ReturnType<typeof setTimeout> | undefined;
					const result = await Promise.race([
						first,
						new Promise<undefined>((resolve) => {
							timeout = setTimeout(() => resolve(undefined), 1000);
						}),
					]);
					clearTimeout(timeout);
					if (!result) {
						ac.abort();
						assert.ok(result, "refresh must finish instead of deadlocking");
						return;
					}
					assert.true(result.ok, JSON.stringify(result));
					assert.equal(result.ok ? result.value.entityCount : 0, 3);
					const cancelled = new AbortController();
					cancelled.abort();
					assert.false((await service.refresh(graph.id("ta"), { signal: cancelled.signal })).ok);
					assert.true(
						(await service.refresh(graph.id("ta"))).ok,
						"a cancelled refresh must not block its successor",
					);
				},
			);

			QUnit.test(
				"documented default budget matches explicit budget for outside-chain issuers",
				async (assert) => {
					const edges: CollectionGraphEdge[] = [{ issuer: "ta", subject: "leaf" }];
					for (let i = 0; i < 10; i++)
						edges.push(
							{ issuer: "ta", subject: `b${i}` },
							{ issuer: `b${i}`, subject: `a${i}` },
							{ issuer: `a${i}`, subject: "issuer" },
						);
					const graph = await createCollectionFederation({ edges, marked: true });
					const config = {
						trustAnchors: graph.trustAnchors,
						options: {
							engine: testEngine,
							clock,
							httpClient: graph.httpClient,
							maxConcurrentFetches: 64,
						},
					};
					const explicit = await buildCollectionSnapshot(graph.id("ta"), {
						...config,
						options: { ...config.options, maxTotalFetches: 1000 },
					});
					const implicit = await buildCollectionSnapshot(graph.id("ta"), config);
					assert.true(explicit.ok);
					assert.true(implicit.ok);
					if (implicit.ok && explicit.ok)
						assert.deepEqual(implicit.value.entries, explicit.value.entries);
				},
			);

			QUnit.test("truncated issuer resolution preserves the published snapshot", async (assert) => {
				const graph = await createCollectionFederation({
					edges: [
						{ issuer: "ta", subject: "leaf" },
						{ issuer: "ta", subject: "b" },
						{ issuer: "b", subject: "a" },
						{ issuer: "a", subject: "issuer" },
					],
					marked: true,
					listOrder: { ta: ["leaf"] },
				});
				const { store, snapshot } = await seeded();
				const service = new EntityCollectionService({
					trustAnchors: graph.trustAnchors,

					options: collectionOptions(
						{
							engine: testEngine,
							clock,
							httpClient: graph.httpClient,
							maxChainDepth: 1,
							maxConcurrentFetches: 8,
						},
						store,
					),
				});
				assert.false((await service.refresh(graph.id("ta"))).ok);
				assert.deepEqual(await store.current(anchor), snapshot);
			});

			QUnit.test(
				"alternate paths retain valid descendants and merge their expiry bounds",
				async (assert) => {
					for (const order of [
						["a", "b"],
						["b", "a"],
					]) {
						const graph = await createCollectionFederation({
							edges: [
								{
									issuer: "ta",
									subject: "a",
									constraints: { max_path_length: 1 },
									expiresAt: 2000,
								},
								{ issuer: "ta", subject: "b", expiresAt: 4000 },
								{ issuer: "a", subject: "issuer" },
								{ issuer: "b", subject: "issuer" },
								{ issuer: "issuer", subject: "leaf" },
							],
							listOrder: { ta: order },
							marked: true,
						});
						const result = await buildCollectionSnapshot(graph.id("ta"), {
							trustAnchors: graph.trustAnchors,
							options: { engine: testEngine, clock, httpClient: graph.httpClient },
						});
						assert.true(result.ok);
						if (result.ok) {
							assert.equal(result.value.entries.length, 4, order.join(","));
							assert.equal(
								result.value.entries.find(
									(entry) => String(entry.entity.entity_id) === graph.id("leaf"),
								)?.verifiedMarks[0]?.expiresAt,
								4000,
							);
							assert.equal(
								new Set(graph.requests.filter((url) => url.endsWith("/list"))).size,
								graph.requests.filter((url) => url.endsWith("/list")).length,
								"alternate paths reuse listings",
							);
							assert.equal(
								result.value.entries.find(
									(entry) => String(entry.entity.entity_id) === graph.id("issuer"),
								)?.chainExpiresAt,
								4000,
							);
							assert.equal(
								result.value.entries.find(
									(entry) => String(entry.entity.entity_id) === graph.id("leaf"),
								)?.chainExpiresAt,
								4000,
							);
						}
					}
				},
			);

			QUnit.test(
				"same-origin authorities do not share cached subordinate attestations",
				async (assert) => {
					const graph = await createCollectionFederation({
						edges: [
							{ issuer: "ta", subject: "a" },
							{ issuer: "ta", subject: "b" },
							{ issuer: "a", subject: "i" },
							{ issuer: "b", subject: "i" },
						],
						ids: {
							ta: "https://host.example/ta",
							a: "https://host.example/a",
							b: "https://host.example/b",
						},
						badKeyEdge: "a|i",
					});
					for (const cache of [undefined, new MemoryCache({ clock })]) {
						const result = await buildCollectionSnapshot(graph.id("ta"), {
							trustAnchors: graph.trustAnchors,
							options: {
								clock,
								httpClient: graph.httpClient,
								...(cache
									? { engine: testEngine, storage: cacheStorage(cache) }
									: { engine: testEngine }),
							},
						});
						assert.true(result.ok);
						if (result.ok)
							assert.true(
								result.value.entries.some(
									(entry) => String(entry.entity.entity_id) === graph.id("i"),
								),
							);
					}
				},
			);

			QUnit.test(
				"JSON charset parameters work for collection and shared fetch responses",
				async (assert) => {
					for (const contentType of [
						"application/json; charset=utf-8",
						"Application/JSON; charset=UTF-8",
					]) {
						const httpClient: HttpClient = async () =>
							new Response('{"entities":[]}', { headers: { "content-type": contentType } });
						assert.true(
							(await fetchEntityCollection(endpoint, {}, { engine: testEngine, httpClient })).ok,
						);
						assert.true(
							(
								await performFetch(endpoint, {
									engine: testEngine,
									httpClient,
									accept: "application/json",
								})
							).ok,
							"JSON parameters do not change the representation",
						);
						const error = await fetchEntityCollection(
							endpoint,
							{},
							{
								engine: testEngine,
								httpClient: async () =>
									new Response(
										'{"error":"unsupported_claim","error_description":"Unsupported claim"}',
										{ status: 400, headers: { "content-type": contentType } },
									),
							},
						);
						assert.false(error.ok);
						if (!error.ok) assert.equal(error.error.code, "unsupported_claim");
					}
				},
			);

			QUnit.test("empty wire selectors fail before fetching", async (assert) => {
				let calls = 0;
				for (const params of [
					{ entityClaims: [] },
					{ infoClaims: [] },
				] satisfies EntityCollectionRequestParams[]) {
					const result = await fetchEntityCollection(endpoint, params, {
						engine: testEngine,
						httpClient: async () => {
							calls++;
							return new Response('{"entities":[]}');
						},
					});
					assert.false(result.ok);
					if (!result.ok) assert.equal(result.error.code, "invalid_request");
				}
				assert.equal(calls, 0);
			});

			QUnit.test(
				"malformed custom language variants preserve the previous snapshot",
				async (assert) => {
					const { store, snapshot } = await seeded();
					for (const suffix of ["de_DE", "", "en#US"]) {
						const service = new EntityCollectionService({
							trustAnchors: new Map([[anchor, { jwks: { keys: [] } }]]),

							options: collectionOptions({ engine: testEngine, clock }, store),
							infoClaims: ["vendor_label"],
							collector: async () =>
								ok([
									{
										entity: EntityCollectionEntitySchema.parse({
											entity_id: "https://leaf.example",
											entity_infos: {
												custom: { [`vendor_label#${suffix}`]: "Private fixture value" },
											},
										}),
										expiresAt: 5000,
									},
								]),
						});
						const result = await service.refresh(anchor);
						assert.false(result.ok, `reject malformed suffix: ${suffix}`);
						if (!result.ok) assert.equal(result.error.code, "temporarily_unavailable");
						assert.deepEqual(await store.current(anchor), snapshot);
						assert.false(JSON.stringify(result).includes("Private fixture value"));
					}
				},
			);

			QUnit.test(
				"malformed selected snapshot variants fail without returning a partial page",
				async (assert) => {
					const { store, snapshot } = await seeded();
					await store.publish({
						...snapshot,
						id: "malformed",
						entries: ["https://a.example", "https://b.example"].map((id, index) => ({
							entity: EntityCollectionEntitySchema.parse({
								entity_id: id,
								entity_types: ["custom", "other"],
								entity_infos: {
									other: { display_name: "Other" },
									custom: {
										display_name: "Default",
										[index ? "vendor_label#de_DE" : "vendor_label#en"]: "Private fixture value",
									},
								},
							}),
							expiresAt: 5000,
							verifiedMarks: [],
						})),
					});
					const service = new EntityCollectionService({
						trustAnchors: new Map([[anchor, { jwks: { keys: [] } }]]),

						options: collectionOptions({ engine: testEngine, clock }, store),
						infoClaims: ["vendor_label"],
					});
					for (const params of [{}, { locale: ["en"] }, { infoClaims: ["vendor_label"] }]) {
						const result = await service.query({ trustAnchor: anchor, ...params });
						assert.false(result.ok);
						if (!result.ok) assert.equal(result.error.code, "server_error");
					}
					const response = await service.handleRequest(
						new Request(`${endpoint}?trust_anchor=${anchor}&locale=en`),
					);
					assert.equal(response.status, 500);
					assert.true(response.headers.get("content-type")?.startsWith("application/json"));
					const body = (await response.json()) as Record<string, unknown>;
					assert.equal(body.error, "server_error");
					assert.strictEqual(body.entities, undefined);
					assert.false(JSON.stringify(body).includes("Private fixture value"));
					for (const params of [
						{ entityClaims: [] },
						{ infoClaims: [] },
						{ infoClaims: ["display_name"] },
						{ entityType: ["other"] },
						{ query: "https://a.example" },
					]) {
						assert.false(
							(await service.query({ trustAnchor: anchor, ...params })).ok,
							JSON.stringify(params),
						);
					}
					for (const name of ["vendor_label#de_DE", "vendor_label#", "vendor_label#en#US"]) {
						const result = await service.query({ trustAnchor: anchor, infoClaims: [name] });
						assert.false(result.ok);
						if (!result.ok) assert.equal(result.error.code, "unsupported_claim");
					}
				},
			);

			QUnit.test(
				"custom locale validation preserves exact extension names and valid tags",
				async (assert) => {
					const uri = "https://claims.example/#name";
					const info = {
						vendor_label: "Default",
						"vendor_label#en-US": "English",
						"vendor_label#de-DE": "Deutsch",
						"vendor_label#x-private": "Private use",
						"vendor_label#i-klingon": "Grandfathered",
						"vendor_label#de_DE": "Exact declared name",
						[uri]: "URI default",
						[`${uri}#en-US`]: "URI English",
						"opaque#de_DE": "Opaque extension",
					};
					const service = new EntityCollectionService({
						trustAnchors: new Map([[anchor, { jwks: { keys: [] } }]]),
						options: collectionOptions({ engine: testEngine, clock }),
						infoClaims: ["vendor_label", "vendor_label#de_DE", uri],
						collector: async () =>
							ok([
								{
									entity: EntityCollectionEntitySchema.parse({
										entity_id: "https://leaf.example",
										entity_infos: { custom: info },
									}),
									expiresAt: 5000,
								},
							]),
					});
					assert.true((await service.refresh(anchor)).ok);
					for (const [params, expected] of [
						[{}, info],
						[
							{ infoClaims: ["vendor_label"], locale: ["EN", "de"] },
							{
								vendor_label: "Default",
								"vendor_label#en-US": "English",
								"vendor_label#de-DE": "Deutsch",
							},
						],
						[
							{ infoClaims: ["vendor_label"], locale: ["X-private", "I-klingon"] },
							{
								vendor_label: "Default",
								"vendor_label#x-private": "Private use",
								"vendor_label#i-klingon": "Grandfathered",
							},
						],
						[
							{ infoClaims: ["vendor_label#de_DE"], locale: ["en"] },
							{ "vendor_label#de_DE": "Exact declared name" },
						],
						[
							{ infoClaims: [uri], locale: ["en"] },
							{ [uri]: "URI default", [`${uri}#en-US`]: "URI English" },
						],
					] satisfies [EntityCollectionRequestParams, Record<string, string>][]) {
						const result = await service.query({ trustAnchor: anchor, ...params });
						assert.true(result.ok, JSON.stringify(params));
						if (result.ok)
							assert.deepEqual(result.value.entities[0]?.entity_infos?.custom, expected);
					}
				},
			);

			QUnit.test(
				"declared hash-containing claims and their locales preserve their full names",
				async (assert) => {
					const { store } = await seeded();
					const name = "https://claims.example/#name";
					await store.publish({
						id: "custom",
						trustAnchor: anchor,
						lastUpdated: 1500,
						entries: [
							{
								entity: EntityCollectionEntitySchema.parse({
									entity_id: "https://leaf.example",
									entity_infos: {
										custom: {
											[name]: "Default",
											[`${name}#en-US`]: "English",
											[`${name}#de`]: "Deutsch",
										},
									},
								}),
								expiresAt: 5000,
								chainExpiresAt: 5000,
								verifiedMarks: [],
							},
						],
					});
					const service = new EntityCollectionService({
						trustAnchors: new Map([[anchor, { jwks: { keys: [] } }]]),

						options: collectionOptions({ engine: testEngine, clock }, store),
						infoClaims: [name],
					});
					for (const params of [
						{ infoClaims: [name] },
						{ infoClaims: [name], locale: ["en"] },
						{ infoClaims: [`${name}#en-US`], locale: ["en"] },
					]) {
						const result = await service.query({ trustAnchor: anchor, ...params });
						assert.true(result.ok, JSON.stringify(result));
						if (result.ok)
							assert.deepEqual(
								result.value.entities[0]?.entity_infos?.custom,
								params.infoClaims[0] !== name
									? { [`${name}#en-US`]: "English" }
									: params.locale
										? { [name]: "Default", [`${name}#en-US`]: "English" }
										: {
												[name]: "Default",
												[`${name}#en-US`]: "English",
												[`${name}#de`]: "Deutsch",
											},
							);
					}
				},
			);
		});
	}
};
