import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import type { HandlerContext } from "../../../../packages/authority/src/endpoints/context.js";
import { createExtendedListHandler } from "../../../../packages/authority/src/endpoints/extended-list.js";
import { createTrustMarkStatusHandler } from "../../../../packages/authority/src/endpoints/trust-mark-status.js";
import { TrustAnchor } from "../../../../packages/authority/src/index.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	type EntityId,
	entityId,
	type HttpClient,
	type JWK,
	JwtTyp,
	MediaType,
	signEntityStatement,
} from "../../../../packages/core/src/index.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import { createMockFederation, LEAF_ID, TA_ID } from "../../fixtures/index.js";
import { signProtocolFixture } from "../../fixtures/protocol-jwt.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	fixtureSigner,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import * as SubordinateEventsFixture from "../../fixtures/subordinate-events.js";
import {
	createFederationSigningKey,
	createResolveHandler,
	createTestContext,
	ENTITY_ID,
	hostConfig,
	resolveAsClient,
	type TestContextOverrides,
} from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("authority / Trust Mark registry properties", () => {
		const subject = entityId("https://subject.example");
		test("registry properties: inherited issuer and delegation entries are absent", async (t) => {
			for (const type of ["toString", "constructor", "__proto__", "https://marks.example/custom"]) {
				const { ctx } = await createTestContext({
					trustMarkIssuers: Object.create({ [type]: ["https://other.example"] }),
					trustMarkDelegations: Object.create({ [type]: "inherited.jwt.token" }),
				});
				const jwt = await (
					await TrustAnchor.create(fixtureHostConfig(hostConfig(ctx)))
				).issueTrustMark(subject, type);
				const parsed = decodeEntityStatement(jwt);
				t.true(parsed.ok);
				if (parsed.ok) t.false(Object.hasOwn(parsed.value.payload, "delegation"));
			}
		});
		test("registry properties: malformed configuration fails before key or storage access", async (t) => {
			const type = "https://marks.example/custom";
			for (const field of ["trustMarkIssuers", "trustMarkDelegations"] as const) {
				for (const value of [null, undefined, false, {}, 7]) {
					const { ctx } = await createTestContext({
						[field]: { [type]: value },
					} as unknown as TestContextOverrides);
					let accesses = 0;
					ctx.crypto.keyring.entry = async () => {
						accesses++;
						throw new Error("Unexpected key access");
					};
					ctx.storage.trustMark!.valid = async () => {
						accesses++;
						throw new Error("Unexpected storage access");
					};
					await t.rejects(
						(async () => {
							const issuer = new CorePublic.TrustMarkIssuerService({
								issuer: ctx.entityId,
								crypto: ctx.crypto,
								trustMarkIssuers: ctx.trustMarkIssuers,
								delegations: ctx.trustMarkDelegations,
								storage: ctx.storage,
								options: { engine: testEngine },
							});
							await issuer.issueTrustMark(subject, type);
						})(),
					);
					t.equal(accesses, 0);
				}
			}
		});
	});
	module("authority / bounded Resolve assessments and retired Trust Mark keys", () => {
		test("public Resolve defaults to cache-only, local warming is audience-free, and expiry cannot trigger discovery", async (t) => {
			const fed = await createMockFederation();
			let calls = 0;
			let now = Math.floor(Date.now() / 1000);
			const { crypto } = await createTestContext();
			const storage = memoryStorage({ engine: testEngine });
			const server = await TrustAnchor.create(
				fixtureHostConfig({
					entityId: ENTITY_ID,
					crypto,
					storage,
					trustAnchors: fed.trustAnchors,
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${ENTITY_ID}/fetch`,
							federation_list_endpoint: `${ENTITY_ID}/list`,
							federation_resolve_endpoint: `${ENTITY_ID}/resolve`,
						},
					},
					options: {
						...fed.options,
						clock: { now: () => now },
						cacheMaxTtlSeconds: 10,
						httpClient: async (url, init) => {
							calls++;
							return fed.options.httpClient!(url, init);
						},
					},
				}),
			);
			const request = () =>
				new Request(
					`${ENTITY_ID}/resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
					{ headers: { "X-Authenticated-Entity": "https://spoof.example" } },
				);
			t.equal((await server.handleRequest(request())).status, 404);
			t.equal(calls, 0);
			const local = decodeEntityStatement(
				await server.resolveEntity(entityId(LEAF_ID), entityId(TA_ID)),
			);
			t.true(local.ok);
			if (local.ok) t.equal(local.value.payload.aud, undefined);
			const warmedCalls = calls;
			t.true(warmedCalls > 0);
			const first = await server.handleRequest(request());
			t.equal(first.status, 200);
			const decoded = decodeEntityStatement(await first.text());
			t.true(decoded.ok);
			if (decoded.ok) {
				t.equal(decoded.value.payload.aud, undefined);
				if (local.ok) t.equal(decoded.value.payload.exp, local.value.payload.exp);
				t.true(decoded.value.payload.exp > now + 10, "cache TTL does not replace evidence expiry");
			}
			t.equal(calls, warmedCalls);
			const next = await generateSigningKey();
			await crypto.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey(next.privateKey)),
			);
			await crypto.keyring.activate("federation", next.privateKey.kid!);
			const rotated = decodeEntityStatement(await (await server.handleRequest(request())).text());
			t.true(rotated.ok);
			if (rotated.ok) {
				t.equal(rotated.value.header.kid, next.privateKey.kid);
				if (local.ok) t.equal(rotated.value.payload.exp, local.value.payload.exp);
			}
			t.equal(calls, warmedCalls);
			const cacheGet = storage.cache.get.bind(storage.cache);
			storage.cache.get = async <T>(key: string) =>
				key.startsWith("resolve:") ? ({ reuseUntil: now + 10 } as T) : cacheGet<T>(key);
			let lookups = 0;
			const previousEntry = crypto.keyring.entry;
			crypto.keyring.entry = async (...args) => {
				lookups++;
				return previousEntry.apply(crypto.keyring, args);
			};
			t.equal((await server.handleRequest(request())).status, 404);
			t.equal(lookups, 0, "a malformed assessment cannot enter the signing path");
			t.equal(calls, warmedCalls, "an anonymous cache miss cannot trigger discovery");
			storage.cache.get = cacheGet;
			crypto.keyring.entry = previousEntry;
			const currentKeys = crypto.keyring.entry.bind(crypto.keyring, "federation");
			crypto.keyring.entry = async () => {
				now += 10;
				return currentKeys();
			};
			t.equal(
				(await server.handleRequest(request())).status,
				404,
				"expiry during key lookup cannot renew the assessment",
			);
			t.equal(calls, warmedCalls);
		});
		test("authenticated assessments cannot warm the anonymous cache and query changes miss", async (t) => {
			const fed = await createMockFederation();
			let calls = 0;
			const { ctx } = await createTestContext({
				requireAuthForFreshResolution: true,
				trustAnchors: fed.trustAnchors,
				options: {
					...fed.options,
					httpClient: async (url, init) => {
						calls++;
						return fed.options.httpClient!(url, init);
					},
				},
			});
			const handler = createResolveHandler(ctx);
			const url = `${ENTITY_ID}/resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`;
			for (const caller of ["https://client-a.example", "https://client-b.example"]) {
				const response = await resolveAsClient(ctx, new Request(url), caller, handler);
				t.equal(response.status, 200);
				const decoded = decodeEntityStatement(await response.text());
				t.true(decoded.ok);
				if (decoded.ok) t.equal(decoded.value.payload.aud, caller);
			}
			const afterAuthenticated = calls;
			t.equal((await handler(new Request(url))).status, 404);
			t.equal(calls, afterAuthenticated, "the anonymous miss performs no discovery");
			t.equal((await handler(new Request(url), true)).status, 200);
			const previousCalls = calls;
			const anonymous = decodeEntityStatement(await (await handler(new Request(url))).text());
			t.true(anonymous.ok);
			if (anonymous.ok) t.equal(anonymous.value.payload.aud, undefined);
			t.equal((await handler(new Request(`${url}&entity_type=openid_provider`))).status, 404);
			t.equal(calls, previousCalls);
			const old = fed.trustAnchors.get(entityId(TA_ID))!;
			(fed.trustAnchors as Map<EntityId, { jwks: { keys: JWK[] } }>).set(entityId(TA_ID), {
				jwks: { keys: [{ ...old.jwks.keys[0]!, kid: "changed-pin" }] },
			});
			t.equal((await handler(new Request(url))).status, 404);
			t.equal(calls, previousCalls);
		});
		test("cache read failure fails closed while an explicit anonymous discovery opt-in works", async (t) => {
			const fed = await createMockFederation();
			let calls = 0;
			const { ctx } = await createTestContext({
				requireAuthForFreshResolution: true,
				trustAnchors: fed.trustAnchors,
				options: {
					...fed.options,
					httpClient: async (url, init) => {
						calls++;
						return fed.options.httpClient!(url, init);
					},
				},
			});
			const url = `${ENTITY_ID}/resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`;
			const broken = {
				...ctx,
				storage: {
					...ctx.storage,
					subordinate: ctx.storage.subordinate,
					cache: {
						get: async <T>(key: string): Promise<T | undefined> => {
							if (!key.startsWith("resolve:")) return undefined;
							throw new Error("cache unavailable");
						},
						set: async (key: string) => {
							if (!key.startsWith("resolve:")) return;
							throw new Error("write unavailable");
						},
						delete: async () => {},
						clear: async () => {},
					},
				},
			};
			t.equal((await createResolveHandler(broken)(new Request(url))).status, 500);
			t.equal(calls, 0);
			t.equal(
				(
					await createResolveHandler({ ...broken, requireAuthForFreshResolution: false })(
						new Request(url),
					)
				).status,
				200,
			);
			t.true(calls > 0);
		});
		test("normal retirement preserves status for custom types; revoked keys and invalid historical lifetimes fail", async (t) => {
			let now = 1000;
			const initial = await generateSigningKey();
			const next = await generateSigningKey();
			const provider = FixtureCrypto.fromJWK(initial.privateKey, {
				nowMs: () => now * 1000,
			});
			const { ctx, trustMark: trustMarks } = await createTestContext({
				crypto: provider,
				options: { clock: { now: () => now }, clockSkewSeconds: 0, engine: testEngine },
			});
			const tokens: string[] = [];
			for (const type of [
				"urn:example:accreditation",
				"https://marks.example/type?v=1",
				"https://marks.example/type#fragment",
				"custom-type",
			]) {
				const jwt = await signEntityStatement(
					{ iss: ENTITY_ID, sub: LEAF_ID, trust_mark_type: type, iat: now, exp: now + 100 },
					new SigningEntryFixture(initial.privateKey),
					{ typ: JwtTyp.TrustMark },
				);
				await trustMarks.issue({
					trustMarkType: type,
					subject: entityId(LEAF_ID),
					jwt,
					issuedAt: now,
					expiresAt: now + 100,
					active: true,
				});
				tokens.push(jwt);
			}
			const status = async (jwt: string) => {
				const response = await createTrustMarkStatusHandler(ctx)(
					createFederationRequest(`${ENTITY_ID}/status`, {
						method: "POST",
						body: new URLSearchParams({ trust_mark: jwt }),
					}),
				);
				t.equal(response.status, 200);
				const decoded = decodeEntityStatement(await response.text());
				if (!decoded.ok) throw new Error(decoded.error.description);
				return decoded.value.payload.status;
			};
			for (const jwt of tokens) t.equal(await status(jwt), "active");
			now++;
			await provider.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey(next.privateKey)),
			);
			await provider.keyring.activate("federation", next.privateKey.kid!);
			await provider.keyring.retire("federation", initial.privateKey.kid!);
			for (const jwt of tokens) t.equal(await status(jwt), "active");
			for (const [iat, key] of [
				[1001, initial.privateKey],
				[1000, next.privateKey],
			] as const) {
				const jwt = await signProtocolFixture(
					{ iss: ENTITY_ID, sub: LEAF_ID, trust_mark_type: "urn:example:bad", iat, exp: 1100 },
					new SigningEntryFixture(key),
					{ typ: JwtTyp.TrustMark, extraHeaders: { kid: initial.privateKey.kid } },
				);
				await trustMarks.issue({
					trustMarkType: "urn:example:bad",
					subject: entityId(LEAF_ID),
					jwt,
					issuedAt: iat,
					expiresAt: 1100,
					active: true,
				});
				t.equal(await status(jwt), "invalid");
			}
			await provider.keyring.revoke("federation", initial.privateKey.kid!, "keyCompromise");
			for (const jwt of tokens) t.equal(await status(jwt), "invalid");
			now = 1100;
			for (const jwt of tokens) t.equal(await status(jwt), "expired");
		});
	});
	module("authority / Resolve candidate selection", () => {
		async function graph(
			first: "valid" | "signature" | "metadata",
			second: "valid" | "signature" | "metadata",
		) {
			const c = CorePublic,
				clock = { now: () => 1500 };
			const f = await createTestContext({ options: { clock, engine: testEngine } });
			const a = f.ctx.entityId,
				b = c.entityId("https://second.example"),
				leaf = c.entityId("https://subject.example");
			const bKey = await generateSigningKey("ES256"),
				leafKey = await generateSigningKey("ES256");
			const sign = (payload: Record<string, unknown>, key: JWK) =>
				c.signEntityStatement({ iat: 1500, exp: 2500, ...payload }, new SigningEntryFixture(key));
			const leafEC = await sign(
				{
					iss: leaf,
					sub: leaf,
					jwks: { keys: [leafKey.publicKey] },
					authority_hints: [a, b],
					metadata: { openid_provider: { issuer: leaf } },
				},
				leafKey.privateKey,
			);
			const docs = new Map<string, string>([[`${leaf}/.well-known/openid-federation`, leafEC]]);
			for (const [id, key, pub, mode] of [
				[a, f.signingKey, f.publicKey, first],
				[b, bKey.privateKey, bKey.publicKey, second],
			] as const) {
				docs.set(
					`${id}/.well-known/openid-federation`,
					await sign(
						{
							iss: id,
							sub: id,
							jwks: { keys: [pub] },
							metadata: {
								federation_entity: {
									federation_fetch_endpoint: `${id}/fetch`,
									federation_list_endpoint: `${id}/list`,
								},
							},
						},
						key,
					),
				);
				docs.set(
					`${id}/fetch?sub=${encodeURIComponent(leaf)}`,
					await sign(
						{
							iss: id,
							sub: leaf,
							jwks: { keys: [leafKey.publicKey] },
							...(mode === "metadata"
								? {
										metadata_policy: {
											openid_provider: { issuer: { value: "https://different.example" } },
										},
									}
								: {}),
						},
						mode === "signature" ? leafKey.privateKey : key,
					),
				);
			}
			const anchors = c.createTrustAnchorSet([
				{ entityId: a, jwks: { keys: [f.publicKey] } },
				{ entityId: b, jwks: { keys: [bKey.publicKey] } },
			]);
			let calls = 0;
			const httpClient: HttpClient = async (input) => {
				calls++;
				const jwt = docs.get(String(input));
				return new Response(jwt ?? "missing", {
					status: jwt ? 200 : 404,
					headers: { "content-type": jwt ? MediaType.EntityStatement : "text/plain" },
				});
			};
			const ctx: HandlerContext = {
				...f.ctx,
				trustAnchors: anchors,
				options: { engine: testEngine, clock, httpClient, maxConcurrentFetches: 1 },
			};
			const url = `${a}/resolve?${new URLSearchParams([
				["sub", leaf],
				["trust_anchor", a],
				["trust_anchor", b],
			])}`;
			return { ctx, url, docs, leaf, b, calls: () => calls };
		}
		test("a later valid candidate succeeds and the response and cache use that chain", async (t) => {
			const f = await graph("signature", "valid");
			const handler = createResolveHandler({ ...f.ctx, requireAuthForFreshResolution: true });
			const response = await handler(new Request(f.url), true);
			t.equal(response.status, 200);
			const decoded = decodeEntityStatement(await response.text());
			t.true(decoded.ok);
			if (decoded.ok) {
				const chain = decoded.value.payload.trust_chain as string[];
				const anchor = decodeEntityStatement(chain.at(-1)!);
				t.true(anchor.ok);
				if (anchor.ok) t.equal(anchor.value.payload.iss, f.b);
				t.equal(decoded.value.payload.exp, 2500);
			}
			const count = f.calls();
			t.equal((await handler(new Request(f.url))).status, 200);
			t.equal(f.calls(), count, "cache reuses the selected candidate without discovery");
		});
		test("failed candidates distinguish chain failures from metadata-only failures", async (t) => {
			for (const [a, b, code] of [
				["signature", "signature", "invalid_trust_chain"],
				["metadata", "metadata", "invalid_metadata"],
				["metadata", "signature", "invalid_trust_chain"],
			] as const) {
				const f = await graph(a, b);
				const response = await createResolveHandler(f.ctx)(new Request(f.url));
				t.equal(response.status, 400);
				t.equal(((await response.json()) as { error: string }).error, code);
			}
		});
		test("discovery distinguishes missing subjects, invalid evidence and unavailable upstreams", async (t) => {
			for (const status of [404, 503, 201]) {
				const f = await graph("valid", "valid");
				const ctx = {
					...f.ctx,
					options: {
						...f.ctx.options,
						httpClient: async () => new Response("unavailable", { status }),
					},
				};
				const response = await createResolveHandler(ctx)(new Request(f.url));
				t.equal(response.status, status === 404 ? 404 : 503);
				t.equal(
					((await response.json()) as { error: string }).error,
					status === 404 ? "not_found" : "temporarily_unavailable",
				);
			}
			const broken = await graph("valid", "valid");
			for (const url of broken.docs.keys())
				if (url.includes("/fetch?")) broken.docs.set(url, "undecodable.statement");
			const failed = await createResolveHandler(broken.ctx)(new Request(broken.url));
			t.equal(failed.status, 400);
			t.equal(((await failed.json()) as { error: string }).error, "invalid_trust_chain");
			const f = await graph("valid", "valid");
			f.docs.set(`${f.leaf}/.well-known/openid-federation`, "malformed.jwt.document");
			const response = await createResolveHandler(f.ctx)(new Request(f.url));
			t.equal(response.status, 400);
			t.equal(((await response.json()) as { error: string }).error, "invalid_trust_chain");
		});

		test("failed candidates retain unavailable discovery branches without hiding a later success", async (t) => {
			for (const candidate of ["signature", "metadata", "valid"] as const) {
				const f = await graph(candidate, "valid");
				const transport = f.ctx.options!.httpClient!;
				const response = await createResolveHandler({
					...f.ctx,
					options: {
						...f.ctx.options,
						httpClient: (input, init) =>
							String(input).startsWith(`${f.b}/`)
								? Promise.resolve(new Response("unavailable", { status: 503 }))
								: transport(input, init),
					},
				})(new Request(f.url));
				t.equal(response.status, candidate === "valid" ? 200 : 503);
				if (response.status !== 200)
					t.equal(((await response.json()) as { error: string }).error, "temporarily_unavailable");
				else await response.body?.cancel();
			}
		});
		test("Resolve filters only own entity types without mutating object prototypes", async (t) => {
			const f = await graph("valid", "valid");
			const before = Object.getOwnPropertyDescriptors(Object.prototype);
			for (const name of ["toString", "constructor", "__proto__"]) {
				const response = await createResolveHandler(f.ctx)(
					new Request(`${f.url}&entity_type=${name}`),
				);
				t.equal(response.status, 404);
			}
			const response = await createResolveHandler(f.ctx)(
				new Request(
					`${f.url}&entity_type=toString&entity_type=openid_provider&entity_type=openid_provider`,
				),
			);
			t.equal(response.status, 200);
			const decoded = decodeEntityStatement(await response.text());
			t.true(decoded.ok);
			if (decoded.ok)
				t.deepEqual(Object.keys(decoded.value.payload.metadata!), ["openid_provider"]);
			t.deepEqual(Object.getOwnPropertyNames(Object.prototype), Object.keys(before));
			for (const [name, saved] of Object.entries(before)) {
				const current = Object.getOwnPropertyDescriptor(Object.prototype, name);
				for (const attribute of [
					"value",
					"get",
					"set",
					"writable",
					"enumerable",
					"configurable",
				] as const)
					t.strictEqual(current?.[attribute], saved[attribute], `${name}.${attribute}`);
			}
		});
		test("Resolve rechecks freshness and cancellation after successful or failed cache writes", async (t) => {
			const f = await graph("valid", "valid");
			for (const outcome of ["valid", "expired", "cancelled"] as const) {
				for (const fails of [false, true]) {
					let now = 1500,
						writes = 0;
					const controller = new AbortController();
					const handler = createResolveHandler({
						...f.ctx,
						options: { ...f.ctx.options, clock: { now: () => now } },
						storage: {
							...f.ctx.storage,
							cache: {
								get: async () => undefined,
								delete: async () => {},
								clear: async () => {},
								set: async (key) => {
									if (!key.startsWith("resolve:")) return;
									writes++;
									await Promise.resolve();
									now = outcome === "expired" ? 2500 : 1550;
									if (outcome === "cancelled") controller.abort();
									if (fails) throw new Error("Cache write failed");
								},
							},
						},
					});
					const response = await handler(new Request(f.url, { signal: controller.signal }), true);
					t.equal(writes, 1);
					t.equal(
						response.status,
						outcome === "valid" ? 200 : 503,
						`${outcome}, cache failure: ${fails}`,
					);
					if (outcome === "valid") {
						const decoded = decodeEntityStatement(await response.text());
						t.true(decoded.ok);
						if (decoded.ok) t.equal(decoded.value.payload.exp, 2500);
					} else {
						const body = (await response.json()) as { error: string };
						t.equal(body.error, "temporarily_unavailable");
					}
				}
			}
		});
		test("auxiliary EC expiry bounds cache reuse without shortening the returned chain expiry", async (t) => {
			const c = CorePublic;
			let now = 1500,
				ecExpiry = 1600,
				calls = 0;
			const clock = { now: () => now },
				f = await createTestContext({ options: { clock, engine: testEngine } });
			const anchor = f.ctx.entityId,
				mid = c.entityId("https://intermediate.example"),
				leaf = c.entityId("https://subject.example");
			const mk = await generateSigningKey("ES256"),
				lk = await generateSigningKey("ES256");
			const fed = (id: string) => ({
				federation_entity: {
					federation_fetch_endpoint: `${id}/fetch`,
					federation_list_endpoint: `${id}/list`,
				},
			});
			const sign = (payload: Record<string, unknown>, key: JWK) =>
				c.signEntityStatement({ iat: 1500, exp: 2500, ...payload }, new SigningEntryFixture(key));
			const docs = new Map<string, string>([
				[
					`${anchor}/.well-known/openid-federation`,
					await sign(
						{ iss: anchor, sub: anchor, jwks: { keys: [f.publicKey] }, metadata: fed(anchor) },
						f.signingKey,
					),
				],
				[
					`${leaf}/.well-known/openid-federation`,
					await sign(
						{
							iss: leaf,
							sub: leaf,
							jwks: { keys: [lk.publicKey] },
							authority_hints: [mid],
							metadata: { openid_provider: { issuer: leaf } },
						},
						lk.privateKey,
					),
				],
				[
					`${mid}/fetch?sub=${encodeURIComponent(leaf)}`,
					await sign({ iss: mid, sub: leaf, jwks: { keys: [lk.publicKey] } }, mk.privateKey),
				],
				[
					`${anchor}/fetch?sub=${encodeURIComponent(mid)}`,
					await sign({ iss: anchor, sub: mid, jwks: { keys: [mk.publicKey] } }, f.signingKey),
				],
			]);
			const context: HandlerContext = {
				...f.ctx,
				requireAuthForFreshResolution: true,
				trustAnchors: c.createTrustAnchorSet([{ entityId: anchor, jwks: { keys: [f.publicKey] } }]),
				options: {
					engine: testEngine,
					clock,
					cacheMaxTtlSeconds: 1000,
					clockSkewSeconds: 0,
					httpClient: async (input) => {
						calls++;
						const jwt =
							String(input) === `${mid}/.well-known/openid-federation`
								? await sign(
										{
											iss: mid,
											sub: mid,
											exp: ecExpiry,
											jwks: { keys: [mk.publicKey] },
											authority_hints: [anchor],
											metadata: fed(mid),
										},
										mk.privateKey,
									)
								: docs.get(String(input));
						return new Response(jwt ?? "missing", {
							status: jwt ? 200 : 404,
							headers: { "content-type": MediaType.EntityStatement },
						});
					},
				},
			};
			const handler = createResolveHandler(context);
			const request = () =>
				new Request(
					`${anchor}/resolve?${new URLSearchParams({ sub: leaf, trust_anchor: anchor })}`,
				);
			const response = await handler(request(), true);
			t.equal(response.status, 200);
			const decoded = decodeEntityStatement(await response.text());
			t.true(decoded.ok);
			if (decoded.ok) t.equal(decoded.value.payload.exp, 2500);
			const count = calls;
			now = 1599;
			t.equal((await handler(request())).status, 200);
			t.equal(calls, count);
			now = 1600;
			t.equal(
				(await handler(request())).status,
				404,
				"expired auxiliary evidence cannot be served from cache",
			);
			ecExpiry = 2200;
			t.equal((await handler(request(), true)).status, 200);
			t.true(calls > count, "fresh local resolution obtains new evidence");
			for (const expires of [false, true])
				for (const fails of [false, true]) {
					now = 1500;
					ecExpiry = 1600;
					let writes = 0;
					const slowCacheHandler = createResolveHandler({
						...context,
						storage: {
							...context.storage,
							cache: {
								get: async () => undefined,
								delete: async () => {},
								clear: async () => {},
								set: async (key) => {
									if (!key.startsWith("resolve:")) return;
									writes++;
									await Promise.resolve();
									now = expires ? 1600 : 1599;
									if (fails) throw new Error("Cache write failed");
								},
							},
						},
					});
					const response = await slowCacheHandler(request(), true);
					t.equal(writes, 1);
					t.equal(
						response.status,
						expires ? 503 : 200,
						`auxiliary expiry: ${expires}, cache failure: ${fails}`,
					);
					if (expires)
						t.equal(
							((await response.json()) as { error: string }).error,
							"temporarily_unavailable",
						);
					else {
						const decoded = decodeEntityStatement(await response.text());
						t.true(decoded.ok);
						if (decoded.ok) t.equal(decoded.value.payload.exp, 2500);
					}
				}
		});
		test("candidate attempts share fetch limits and respect cancellation", async (t) => {
			// Either branch may finish first; neither can supply a valid chain within the budget.
			const f = await graph("signature", "signature");
			const response = await createResolveHandler({
				...f.ctx,
				options: { ...f.ctx.options, maxTotalFetches: 4 },
			})(new Request(f.url));
			t.equal(response.status, 503);
			t.equal(f.calls(), 4);
			const aborted = await graph("signature", "valid");
			t.equal(
				(
					await createResolveHandler(aborted.ctx)(
						new Request(aborted.url, { signal: AbortSignal.abort() }),
					)
				).status,
				503,
			);
			t.equal(aborted.calls(), 0);
		});
		test("unsupported explicit timestamps do not disable time-filter recommendations", async (t) => {
			const f = await SubordinateEventsFixture.fixture();
			await f.authority.registerSubordinate(f.record);
			const handler = createExtendedListHandler(
				{
					entityId: SubordinateEventsFixture.issuer,
					crypto: f.crypto,
					storage: f.storage,
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${SubordinateEventsFixture.issuer}/fetch`,
							federation_list_endpoint: `${SubordinateEventsFixture.issuer}/list`,
						},
					},
					options: { engine: testEngine, clock: f.clock },
					clientKeyProvider: { getClientFederationJwks: async () => undefined },
				},
				{ supportAuditTimestamps: false, defaultClaims: [] },
			);
			for (const filter of ["updated_after=0", "updated_before=2000"]) {
				const response = await handler(new Request(`${f.config.entityId}/list?${filter}`));
				t.equal(response.status, 200);
				const body = (await response.json()) as {
					immediate_subordinate_entities: Record<string, unknown>[];
				};
				t.equal(body.immediate_subordinate_entities[0]?.registered, 1500);
				const suppressed = await handler(
					new Request(`${f.config.entityId}/list?${filter}&audit_timestamps=false`),
				);
				const omitted = (await suppressed.json()) as {
					immediate_subordinate_entities: Record<string, unknown>[];
				};
				t.notOk(Object.hasOwn(omitted.immediate_subordinate_entities[0]!, "registered"));
			}
			t.equal(
				(await handler(new Request(`${f.config.entityId}/list?audit_timestamps=true`))).status,
				400,
			);
		});
	});
};
