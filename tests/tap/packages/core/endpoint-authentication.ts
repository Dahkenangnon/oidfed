import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import { runAsyncOperation } from "../../../../packages/core/src/async-operation.js";
import {
	FederationErrorCode,
	InternalErrorCode,
	MediaType,
} from "../../../../packages/core/src/constants.js";
import { fetchFederationEndpoint } from "../../../../packages/core/src/endpoint-client.js";
import { buildCollectionSnapshot } from "../../../../packages/core/src/entity-collection/refresh.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import type { JWK } from "../../../../packages/core/src/schemas/jwk.js";
import { MemoryCache } from "../../../../packages/core/src/storage/cache.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import type { HttpClient } from "../../../../packages/core/src/types.js";
import { cacheStorage, collectionOptions, replayStorage } from "../../../storage-fixtures.js";
import * as EntityCollectionFixture from "../../fixtures/entity-collection.js";
import {
	generateSigningKey,
	instrumentSigningEntry,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import * as SubordinateEventsFixture from "../../fixtures/subordinate-events.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("core / endpoint request boundaries", () => {
		test("callback budgets also apply when synchronous work settles before the timer", async (t) => {
			// Move only the monotonic clock: some worker runtimes freeze it between I/O events.
			const original = Object.getOwnPropertyDescriptor(performance, "now");
			let tick = 0;
			Object.defineProperty(performance, "now", { configurable: true, value: () => tick });
			try {
				const options = { httpTimeoutMs: 10 };
				t.equal(await runAsyncOperation(() => ++tick, options), 1);
				await t.rejects(
					runAsyncOperation(() => {
						tick += 10;
						return true;
					}, options),
					/^TimeoutError:/,
				);
				const controller = new AbortController();
				await t.rejects(
					runAsyncOperation(
						() => {
							tick += 10;
							controller.abort();
						},
						{ ...options, signal: controller.signal },
					),
					/^AbortError:/,
				);
			} finally {
				if (original) Object.defineProperty(performance, "now", original);
				else Reflect.deleteProperty(performance, "now");
			}
			await t.rejects(
				runAsyncOperation(() => new Promise(() => {}), { httpTimeoutMs: 5 }),
				/^TimeoutError:/,
			);
		});
		test("direct POST selectors use membership while credentials and extensions remain exact", async (t) => {
			const c = CorePublic;
			const unordered = ["entity_type", "proof"];
			let handled = 0;
			const gate = c.createEndpointAuthenticatedHandler(
				{
					receiverEntityId: "https://authority.example",
					methods: ["example_auth"],
					operationParameterNames: ["extension", "sub"],
					extensions: {
						methods: {
							example_auth: {
								parameters: ["proof"],
								authenticate: () => c.ok({ entityId: "https://client.example" }),
							},
						},
					},
				},
				async () => {
					handled++;
					return new Response("ok");
				},
				{ engine: testEngine },
				"GET",
				unordered,
			);
			unordered.length = 0;
			for (const values of [
				["a", "b"],
				["b", "a"],
				["a", "b", "a"],
			]) {
				const response = await gate(
					createFederationRequest("https://authority.example/list?entity_type=a&entity_type=b", {
						method: "POST",
						body: new URLSearchParams([
							["proof", "ok"],
							...values.map((v): [string, string] => ["entity_type", v]),
						]),
					}),
				);
				t.equal(response.status, 200);
			}
			for (const [query, posted, expected] of [
				["entity_type=a&entity_type=b", "entity_type=a&entity_type=c&proof=ok", 400],
				["extension=a&extension=b", "extension=b&extension=a&proof=ok", 400],
				["sub=a", "sub=b&proof=ok", 400],
				["proof=a&proof=b", "proof=b&proof=a", 401],
				["future_extension=a", "future_extension=b&proof=ok", 200],
			] as const) {
				const response = await gate(
					createFederationRequest(`https://authority.example/list?${query}`, {
						method: "POST",
						body: new URLSearchParams(posted),
					}),
				);
				t.equal(response.status, expected);
			}
			t.equal(handled, 4, "only valid requests reach the endpoint");
			t.true(Object.isFrozen(c.LIST_UNORDERED_PARAMETERS));
		});
		test("known responders reject mismatched audiences before preparing credentials or fetching the endpoint", async (t) => {
			const c = CorePublic,
				issuer = c.entityId("https://issuer.example"),
				subject = c.entityId("https://holder.example"),
				type = "urn:example:mark";
			const key = await generateSigningKey("ES256"),
				signer = new SigningEntryFixture(key.privateKey);
			const clock = { now: () => 1000 };
			const anchors = c.createTrustAnchorSet([
				{ entityId: issuer, jwks: { keys: [key.publicKey] } },
			]);
			const ec = await c.signEntityStatement(
				{
					iss: issuer,
					sub: issuer,
					iat: 1000,
					exp: 2000,
					jwks: { keys: [key.publicKey] },
					trust_mark_issuers: { [type]: [issuer] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://transport.example/fetch",
							federation_list_endpoint: "https://transport.example/list",
							federation_trust_mark_endpoint: "https://transport.example/marks",
						},
					},
				},
				signer,
			);
			const mark = await c.signTrustMark({
				issuer,
				subject,
				trustMarkType: type,
				signer,
				clock,
				ttlSeconds: 100,
			});
			for (const operation of ["collection", "holder"] as const)
				for (const method of ["custom", "private_key_jwt"] as const)
					for (const matches of [false, true])
						for (const selected of [false, true]) {
							let prepared = 0,
								signatures = 0,
								requests = 0;
							const audience = matches ? issuer : "https://wrong.example";
							const authentication: CorePublic.EndpointClientAuthentication =
								method === "custom"
									? {
											method: "example_auth",
											audience,
											prepare: () => {
												prepared++;
												return { parameters: { proof: "ok" } };
											},
										}
									: {
											method: "private_key_jwt",
											audience,
											clientId: subject,
											signer: instrumentSigningEntry(signer, (payload, header) => {
												signatures++;
												return signer.signJwt(payload, header);
											}),
										};
							const options: CorePublic.FederationOptions = {
								clock,
								...(selected
									? {
											engine: testEngine,
											getEndpointAuthentication: (
												context: CorePublic.EndpointAuthenticationContext,
											) => {
												t.equal(context.responder, issuer);
												t.true(Object.isFrozen(context));
												return authentication;
											},
										}
									: { engine: testEngine, authentication }),
								httpClient: async (input, init) => {
									if (String(input) === `${issuer}/.well-known/openid-federation`)
										return new Response(ec, {
											headers: { "content-type": MediaType.EntityStatement },
										});
									requests++;
									t.equal(init?.method, "POST");
									if (method === "private_key_jwt") {
										const jwt = new URLSearchParams(String(init?.body)).get("client_assertion")!;
										const decoded = c.decodeEntityStatement(jwt);
										t.true(decoded.ok && decoded.value.payload.aud === issuer);
									}
									return operation === "collection"
										? Response.json([])
										: new Response(mark, { headers: { "content-type": MediaType.TrustMark } });
								},
							};
							if (operation === "collection") {
								const result = await buildCollectionSnapshot(issuer, {
									trustAnchors: anchors,
									options,
								});
								t.equal(result.ok, matches);
								if (!result.ok) t.equal(result.error.code, FederationErrorCode.InvalidRequest);
							} else {
								const holder = new c.TrustMarkHolder(subject, [], async () => {});
								const run = holder.fetchAndAttachTrustMark({
									issuer,
									trustMarkType: type,
									trustAnchors: anchors,
									options,
								});
								if (matches) {
									await run;
									t.equal(holder.getTrustMarks().length, 1);
								} else {
									await t.rejects(run, /audience/);
									t.equal(holder.getTrustMarks().length, 0);
								}
							}
							t.equal(requests, matches ? 1 : 0);
							t.equal(prepared, matches && method === "custom" ? 1 : 0);
							t.equal(signatures, matches && method === "private_key_jwt" ? 1 : 0);
						}
		});
	});

	module("core / per-responder authentication", () => {
		test("collection traversal selects credentials per authority and can request an endpoint anonymously", async (t) => {
			const c = CorePublic,
				a = c.entityId("https://anchor.example"),
				m = c.entityId("https://intermediate.example"),
				leaf = c.entityId("https://member.example"),
				client = c.entityId("https://crawler.example");
			const ak = await generateSigningKey("ES256"),
				mk = await generateSigningKey("ES256"),
				lk = await generateSigningKey("ES256");
			const ca = await generateSigningKey("ES256"),
				cm = await generateSigningKey("ES256");
			const clock = { now: () => 1000 };
			const root = "https://directory.example/root",
				middle = "https://directory.example/middle";
			const sign = (payload: Record<string, unknown>, key: JWK) =>
				c.signEntityStatement({ iat: 1000, exp: 2000, ...payload }, new SigningEntryFixture(key));
			const fed = (base: string) => ({
				federation_entity: {
					federation_fetch_endpoint: `${base}/fetch`,
					federation_list_endpoint: `${base}/list`,
				},
			});
			const docs = new Map([
				[
					`${a}/.well-known/openid-federation`,
					await sign(
						{ iss: a, sub: a, jwks: { keys: [ak.publicKey] }, metadata: fed(root) },
						ak.privateKey,
					),
				],
				[
					`${m}/.well-known/openid-federation`,
					await sign(
						{
							iss: m,
							sub: m,
							jwks: { keys: [mk.publicKey] },
							metadata: fed(middle),
							authority_hints: [a],
						},
						mk.privateKey,
					),
				],
				[
					`${leaf}/.well-known/openid-federation`,
					await sign(
						{
							iss: leaf,
							sub: leaf,
							jwks: { keys: [lk.publicKey] },
							metadata: { openid_provider: { issuer: leaf } },
							authority_hints: [m],
						},
						lk.privateKey,
					),
				],
			]);
			const rootSS = await sign({ iss: a, sub: m, jwks: { keys: [mk.publicKey] } }, ak.privateKey);
			const midSS = await sign(
				{ iss: m, sub: leaf, jwks: { keys: [lk.publicKey] } },
				mk.privateKey,
			);
			const anchors = c.createTrustAnchorSet([{ entityId: a, jwks: { keys: [ak.publicKey] } }]);
			for (const customMiddle of [false, true]) {
				const selections: [string, string | undefined][] = [];
				const getEndpointAuthentication: CorePublic.EndpointAuthenticationProvider = async (
					context,
				) => {
					t.true(Object.isFrozen(context));
					t.ok(context.signal);
					selections.push([context.endpoint, context.responder]);
					await Promise.resolve();
					if (context.endpoint === `${middle}/fetch`) return undefined;
					if (context.responder === m && customMiddle)
						return {
							method: "example_auth",
							audience: m,
							prepare: () => ({ parameters: { proof: "middle-credential" } }),
						};
					t.ok(context.responder === a || context.responder === m);
					return {
						method: "private_key_jwt",
						clientId: client,
						audience: context.responder!,
						signer: new SigningEntryFixture(
							context.responder === a ? ca.privateKey : cm.privateKey,
						),
					};
				};
				let requests = 0;
				const result = await buildCollectionSnapshot(a, {
					trustAnchors: anchors,
					options: {
						engine: testEngine,
						clock,
						getEndpointAuthentication,
						httpClient: async (input, init) => {
							requests++;
							const url = new URL(String(input)),
								ec = docs.get(url.href);
							if (ec) {
								t.equal(init?.method, "GET");
								return new Response(ec, { headers: { "content-type": MediaType.EntityStatement } });
							}
							const base = url.pathname.startsWith("/root/") ? root : middle;
							const responder = base === root ? a : m;
							const anonymous = base === middle && url.pathname.endsWith("/fetch");
							t.equal(init?.method, anonymous ? "GET" : "POST");
							const params =
								init?.method === "POST" ? new URLSearchParams(String(init.body)) : url.searchParams;
							t.false(url.searchParams.has("client_assertion"));
							if (anonymous) t.false(params.has("client_assertion"));
							else if (customMiddle && responder === m)
								t.equal(params.get("proof"), "middle-credential");
							else {
								const verified = await c.verifyClientAssertion(
									params.get("client_assertion")!,
									{ keys: [responder === a ? ca.publicKey : cm.publicKey] },
									responder,
									{ engine: testEngine, clock },
								);
								t.true(
									verified.ok,
									"assertion matches this responder and its selected signing key",
								);
							}
							if (url.pathname.endsWith("/list"))
								return Response.json([responder === a ? m : leaf]);
							t.equal(params.get("sub"), responder === a ? m : leaf);
							return new Response(responder === a ? rootSS : midSS, {
								headers: { "content-type": MediaType.EntityStatement },
							});
						},
					},
				});
				t.true(result.ok);
				if (result.ok)
					t.deepEqual(
						result.value.entries.map((entry) => String(entry.entity.entity_id)).sort(),
						[String(m), String(leaf)].sort(),
					);
				t.equal(requests, 7);
				t.deepEqual(selections, [
					[`${root}/list`, a],
					[`${root}/fetch`, a],
					[`${middle}/list`, m],
					[`${middle}/fetch`, m],
				]);
			}
		});
		test("standalone clients do not infer a responder from an endpoint origin or a requested anchor", async (t) => {
			const c = CorePublic,
				anchor = c.entityId("https://anchor.example"),
				subject = c.entityId("https://member.example"),
				responder = "https://resolver.example";
			let selected = 0;
			const options: CorePublic.FederationOptions = {
				engine: testEngine,
				getEndpointAuthentication: (context) => {
					selected++;
					t.strictEqual(context.responder, undefined);
					t.equal(context.endpoint, "https://transport.example/resolve");
					return {
						method: "example_auth",
						audience: responder,
						prepare: (input) => {
							t.equal(input.audience, responder);
							return { parameters: { proof: "ok" } };
						},
					};
				},
				httpClient: async (_input, init) => {
					t.equal(init?.method, "POST");
					return new Response("jwt", { headers: { "content-type": MediaType.ResolveResponse } });
				},
			};
			t.true(
				(
					await c.fetchResolveResponse(
						"https://transport.example/resolve",
						{ sub: subject, trustAnchor: anchor },
						options,
					)
				).ok,
			);
			t.equal(selected, 1);
			for (const call of [
				(o: CorePublic.FederationOptions) =>
					c.fetchListSubordinates("https://transport.example/list", undefined, o),
				(o: CorePublic.FederationOptions) =>
					c.fetchTrustMark(
						"https://transport.example/marks",
						{ sub: subject, trustMarkType: "type" },
						o,
					),
			]) {
				const result = await call({
					engine: testEngine,
					getEndpointAuthentication: (context) => {
						t.strictEqual(context.responder, undefined);
						return undefined;
					},
					httpClient: async (input, init) => {
						t.equal(init?.method, "GET");
						return String(input).includes("/list")
							? Response.json([])
							: new Response("jwt", { headers: { "content-type": MediaType.TrustMark } });
					},
				});
				t.true(result.ok);
			}
		});
		test("invalid selections and conflicting authentication never reach preparation or transport", async (t) => {
			const c = CorePublic,
				issuer = c.entityId("https://issuer.example"),
				sub = c.entityId("https://subject.example");
			let prepared = 0,
				requests = 0,
				selections = 0;
			const authentication = {
				method: "example_auth",
				audience: issuer,
				prepare: () => {
					prepared++;
					return { parameters: { proof: "ok" } };
				},
			};
			const providers: CorePublic.EndpointAuthenticationProvider[] = [
				() => {
					throw new Error("private callback detail");
				},
				async () => {
					throw new Error("private callback detail");
				},
				(() => null) as unknown as CorePublic.EndpointAuthenticationProvider,
				(() => false) as unknown as CorePublic.EndpointAuthenticationProvider,
				() => ({ ...authentication, audience: "https://wrong.example" }),
			];
			for (const getEndpointAuthentication of providers) {
				const result = await c.fetchSubordinateStatement("https://transport.example/fetch", sub, {
					engine: testEngine,
					issuer,
					getEndpointAuthentication,
					httpClient: async () => {
						requests++;
						return new Response("jwt");
					},
				});
				t.false(result.ok);
				if (!result.ok) t.false(result.error.description.includes("private callback detail"));
			}
			const getEndpointAuthentication: CorePublic.EndpointAuthenticationProvider = () => {
				selections++;
				return authentication;
			};
			t.false(
				(
					await c.fetchSubordinateStatement("https://transport.example/fetch", sub, {
						engine: testEngine,
						issuer,
						authentication,
						getEndpointAuthentication,
					})
				).ok,
			);
			t.false(
				(
					await c.fetchEntityCollection(
						"https://transport.example/collection",
						{},
						{ engine: testEngine, getEndpointAuthentication, clientAssertion: "jwt" },
					)
				).ok,
			);
			t.false(
				(
					await c.fetchSubordinateStatement("https://transport.example/fetch", sub, {
						engine: testEngine,
						issuer,
						getEndpointAuthentication,
						offline: true,
					})
				).ok,
			);
			t.false(
				(
					await c.fetchSubordinateStatement("https://127.0.0.1/fetch", sub, {
						engine: testEngine,
						issuer,
						getEndpointAuthentication,
					})
				).ok,
			);
			t.equal(selections, 0);
			t.equal(prepared, 0);
			t.equal(requests, 0);
		});
		test("cancellation settles a pending authentication selector and observes its late rejection", async (t) => {
			const c = CorePublic,
				issuer = c.entityId("https://issuer.example"),
				sub = c.entityId("https://subject.example");
			const controller = new AbortController();
			let started!: () => void,
				rejectSelection!: (cause: Error) => void,
				requests = 0;
			const ready = new Promise<void>((resolve) => {
				started = resolve;
			});
			const pending = c.fetchSubordinateStatement("https://transport.example/fetch", sub, {
				engine: testEngine,
				issuer,
				signal: controller.signal,
				getEndpointAuthentication: (context) => {
					t.equal(context.signal, controller.signal);
					started();
					return new Promise((_resolve, reject) => {
						rejectSelection = reject;
					});
				},
				httpClient: async () => {
					requests++;
					return new Response("jwt");
				},
			});
			await ready;
			controller.abort();
			const result = await pending;
			t.false(result.ok);
			if (!result.ok) t.equal(result.error.code, InternalErrorCode.Timeout);
			rejectSelection(new Error("late private callback detail"));
			await Promise.resolve();
			t.equal(requests, 0);
			t.false(
				(
					await c.fetchSubordinateStatement("https://transport.example/fetch", sub, {
						engine: testEngine,
						issuer,
						signal: AbortSignal.abort(),
						getEndpointAuthentication: () => {
							throw new Error("must not be called");
						},
					})
				).ok,
			);
		});
		test("concurrent requests select authentication independently without changing shared options", async (t) => {
			const c = CorePublic,
				a = c.entityId("https://a.example"),
				b = c.entityId("https://b.example"),
				sub = c.entityId("https://subject.example");
			const audiences: string[] = [];
			const options: CorePublic.FederationOptions = {
				engine: testEngine,
				getEndpointAuthentication: async ({ responder }) => {
					await Promise.resolve();
					return {
						method: "example_auth",
						audience: responder!,
						prepare: ({ audience }) => ({ parameters: { proof: audience } }),
					};
				},
				httpClient: async (input, init) => {
					const proof = new URLSearchParams(String(init?.body)).get("proof")!;
					t.equal(proof, new URL(String(input)).origin);
					audiences.push(proof);
					return new Response("jwt", { headers: { "content-type": MediaType.EntityStatement } });
				},
			};
			const results = await Promise.all(
				[a, b].map((issuer) =>
					c.fetchSubordinateStatement(`${issuer}/fetch`, sub, { ...options, issuer }),
				),
			);
			t.true(results.every((result) => result.ok));
			t.deepEqual(audiences.sort(), [a, b].sort());
			t.strictEqual(options.authentication, undefined);
		});
	});

	module("core / endpoint client authentication", () => {
		test("POST endpoint clients use portable redirect rejection without forwarding credentials", async (t) => {
			const endpoint = "https://issuer.example/status";
			const key = await generateSigningKey("ES256");
			for (const authenticated of [false, true]) {
				for (const status of [200, 301, 302, 303, 307, 308]) {
					let calls = 0;
					const result = await fetchFederationEndpoint(
						endpoint,
						new URLSearchParams({ trust_mark: "opaque-mark" }),
						{
							method: "POST",
							redirect: "error",
							expectedStatus: 200,
							accept: MediaType.TrustMarkStatusResponse,
							...(authenticated
								? {
										engine: testEngine,
										authentication: {
											method: "private_key_jwt" as const,
											audience: "https://issuer.example",
											clientId: "https://holder.example",
											signer: new SigningEntryFixture(key.privateKey),
										},
									}
								: { engine: testEngine }),
							httpClient: async (input, init) => {
								calls++;
								t.strictEqual(
									init?.redirect,
									"manual",
									"edge runtimes need manual mode to reject redirects",
								);
								const request = createFederationRequest(input, init);
								t.strictEqual(request.url, endpoint);
								t.strictEqual(request.method, "POST");
								const body = new URLSearchParams(await request.text());
								t.strictEqual(body.get("trust_mark"), "opaque-mark");
								t.strictEqual(body.has("client_assertion"), authenticated);
								return new Response(status === 200 ? "signed-response" : null, {
									status,
									headers: {
										"content-type": MediaType.TrustMarkStatusResponse,
										...(status !== 200 ? { location: "https://other.example/status" } : {}),
									},
								});
							},
						},
						"https://issuer.example",
					);
					t.strictEqual(result.ok, status === 200);
					t.strictEqual(calls, 1, "no redirect follow-up or anonymous retry");
				}
			}
		});
		test("standalone clients use the configured audience and never retry authentication failures anonymously", async (t) => {
			const c = CorePublic,
				endpoint = "https://directory.example/api",
				responder = c.entityId("https://campus.example"),
				clientId = c.entityId("https://researchhub.example"),
				anchor = c.entityId("https://other-anchor.example");
			const key = await generateSigningKey("ES256"),
				signer = new SigningEntryFixture(key.privateKey),
				clock = { now: () => 1000 };
			const clients: {
				name: string;
				media: string;
				body: string;
				selector: readonly [string, string];
				call: (options: CorePublic.FederationOptions) => Promise<CorePublic.Result<unknown>>;
			}[] = [
				{
					name: "list",
					media: MediaType.Json,
					body: "[]",
					selector: ["entity_type", "openid_provider"],
					call: (o) => c.fetchListSubordinates(endpoint, { entityType: "openid_provider" }, o),
				},
				{
					name: "trust mark",
					media: MediaType.TrustMark,
					body: "jwt",
					selector: ["trust_mark_type", "urn:example:mark"],
					call: (o) =>
						c.fetchTrustMark(endpoint, { sub: clientId, trustMarkType: "urn:example:mark" }, o),
				},
				{
					name: "resolve",
					media: MediaType.ResolveResponse,
					body: "jwt",
					selector: ["trust_anchor", anchor],
					call: (o) => c.fetchResolveResponse(endpoint, { sub: clientId, trustAnchor: anchor }, o),
				},
				{
					name: "extended list",
					media: MediaType.Json,
					body: '{"immediate_subordinate_entities":[]}',
					selector: ["entity_type", "openid_provider"],
					call: (o) =>
						c.fetchExtendedSubordinatesList(endpoint, { entityType: "openid_provider" }, o),
				},
				{
					name: "collection",
					media: MediaType.Json,
					body: '{"entities":[]}',
					selector: ["trust_anchor", anchor],
					call: (o) => c.fetchEntityCollection(endpoint, { trustAnchor: anchor }, o),
				},
			];
			for (const client of clients) {
				for (const selected of [false, true]) {
					for (const outcome of ["success", "rejected", "signer failure"] as const) {
						let requests = 0,
							selections = 0,
							signatures = 0;
						const authentication: CorePublic.EndpointClientAuthentication = {
							method: "private_key_jwt",
							audience: responder,
							clientId,
							signer: instrumentSigningEntry(signer, async (payload, header) => {
								signatures++;
								if (outcome === "signer failure") throw new Error("Private signer failure details");
								return signer.signJwt(payload, header);
							}),
						};
						const result = await client.call({
							clock,
							...(selected
								? {
										engine: testEngine,
										getEndpointAuthentication: async (
											context: CorePublic.EndpointAuthenticationContext,
										) => {
											selections++;
											t.strictEqual(context.responder, undefined, client.name);
											t.equal(context.endpoint, endpoint);
											return authentication;
										},
									}
								: { engine: testEngine, authentication }),
							httpClient: async (input, init) => {
								requests++;
								t.equal(init?.method, "POST", client.name);
								t.false(new URL(String(input)).searchParams.has("client_assertion"));
								const form = new URLSearchParams(String(init?.body));
								t.equal(form.get(client.selector[0]), client.selector[1]);
								const verified = await c.verifyClientAssertion(
									form.get("client_assertion")!,
									{ keys: [key.publicKey] },
									responder,
									{ engine: testEngine, clock },
								);
								t.true(verified.ok, `${client.name}: signature and configured audience verified`);
								if (outcome === "rejected" && requests === 1)
									return Response.json({ error: "invalid_client" }, { status: 401 });
								return new Response(client.body, { headers: { "content-type": client.media } });
							},
						});
						t.equal(result.ok, outcome === "success", `${client.name}: ${outcome}`);
						t.equal(requests, outcome === "signer failure" ? 0 : 1, "no anonymous retry");
						t.equal(signatures, 1);
						t.equal(selections, selected ? 1 : 0);
					}
				}
				for (const failure of ["selector", "custom preparation"] as const) {
					let requests = 0;
					const fail = async () => {
						throw new Error("Private credential failure details");
					};
					const result = await client.call({
						...(failure === "selector"
							? { engine: testEngine, getEndpointAuthentication: fail }
							: {
									engine: testEngine,
									authentication: { method: "example_auth", audience: responder, prepare: fail },
								}),
						httpClient: async () => {
							requests++;
							return new Response(client.body, { headers: { "content-type": client.media } });
						},
					});
					t.false(result.ok, `${client.name}: ${failure}`);
					if (!result.ok) t.false(result.error.description.includes("Private credential"));
					t.equal(requests, 0, "failed credential callbacks never become anonymous requests");
				}
			}
		});
		test("all endpoint clients compose anonymous, signed, and custom authenticated requests", async (t) => {
			const c = CorePublic;
			const f = await SubordinateEventsFixture.fixture();
			await f.authority.registerSubordinate(f.record);
			const events = await f.authority.getSubordinateEvents(SubordinateEventsFixture.subject);
			const endpoint = "https://transport.example/api?tenant=academic";
			const issuer = SubordinateEventsFixture.issuer,
				subject = SubordinateEventsFixture.subject;
			type Options = CorePublic.FederationOptions & {
				method?: "GET" | "POST";
				clientAssertion?: string;
			};
			const clients: {
				name: string;
				body: string;
				media: string;
				call: (options: Options, url?: string) => Promise<CorePublic.Result<unknown>>;
			}[] = [
				{
					name: "fetch",
					body: "jwt",
					media: MediaType.EntityStatement,
					call: (o, url = endpoint) => c.fetchSubordinateStatement(url, subject, { ...o, issuer }),
				},
				{
					name: "list",
					body: "[]",
					media: MediaType.Json,
					call: (o, url = endpoint) =>
						c.fetchListSubordinates(
							url,
							{ entityType: ["openid_provider", "openid_relying_party"] },
							o,
						),
				},
				{
					name: "extended",
					body: '{"immediate_subordinate_entities":[]}',
					media: MediaType.Json,
					call: (o, url = endpoint) =>
						c.fetchExtendedSubordinatesList(
							url,
							{ claims: [], entityType: ["openid_provider", "openid_relying_party"] },
							o,
						),
				},
				{
					name: "resolve",
					body: "jwt",
					media: MediaType.ResolveResponse,
					call: (o, url = endpoint) =>
						c.fetchResolveResponse(
							url,
							{ sub: subject, trustAnchor: [issuer, c.entityId("https://other.example")] },
							o,
						),
				},
				{
					name: "collection",
					body: '{"entities":[]}',
					media: MediaType.Json,
					call: (o, url = endpoint) =>
						c.fetchEntityCollection(
							url,
							{ entityType: ["openid_provider", "openid_relying_party"] },
							o,
						),
				},
				{
					name: "events",
					body: events,
					media: MediaType.EntityEventsStatement,
					call: (o, url = endpoint) =>
						c.fetchSubordinateEvents(url, subject, {
							...o,
							issuer,
							issuerJwks: { keys: [f.key.publicKey] },
						}),
				},
			];
			const auth: CorePublic.EndpointClientAuthentication = {
				method: "private_key_jwt",
				audience: issuer,
				clientId: subject,
				signer: new SigningEntryFixture(f.clientKey.privateKey),
			};
			for (const client of clients) {
				for (const mode of ["anonymous", "signed", "custom"] as const) {
					let calls = 0;
					const result = await client.call({
						clock: f.clock,
						...(mode === "signed"
							? { engine: testEngine, authentication: auth }
							: mode === "custom"
								? {
										engine: testEngine,
										authentication: {
											method: "example_auth",
											audience: issuer,
											prepare: () => ({
												headers: { Authorization: "Example token" },
												parameters: { example_token: "token" },
											}),
										},
									}
								: { engine: testEngine }),
						httpClient: async (input, init) => {
							calls++;
							const url = new URL(String(input));
							t.equal(url.searchParams.get("tenant"), "academic");
							t.equal(init?.method, mode === "anonymous" ? "GET" : "POST", client.name);
							t.equal(init?.redirect, "manual");
							t.false(url.searchParams.has("client_assertion"));
							const form =
								mode === "anonymous" ? url.searchParams : new URLSearchParams(String(init?.body));
							if (["list", "extended", "collection"].includes(client.name))
								t.deepEqual(form.getAll("entity_type"), [
									"openid_provider",
									"openid_relying_party",
								]);
							if (client.name === "extended") t.equal(form.get("claims"), "");
							if (client.name === "resolve") t.equal(form.getAll("trust_anchor").length, 2);
							if (mode === "signed") {
								t.equal(
									new Headers(init?.headers).get("content-type"),
									"application/x-www-form-urlencoded",
								);
								const signed = await c.verifyEntityStatement(
									form.get("client_assertion")!,
									{ keys: [f.clientKey.publicKey] },
									{ engine: testEngine, expectedTyp: "JWT", clock: f.clock },
								);
								t.true(signed.ok);
								if (signed.ok) {
									t.equal(signed.value.payload.aud, issuer);
									t.equal(signed.value.payload.iss, subject);
									t.ok(signed.value.payload.jti);
								}
							}
							if (mode === "custom") {
								t.equal(new Headers(init?.headers).get("authorization"), "Example token");
								t.equal(form.get("example_token"), "token");
							}
							return new Response(client.body, { headers: { "content-type": client.media } });
						},
					});
					t.true(result.ok, `${client.name}: ${mode}`);
					t.equal(calls, 1);
				}
				const rejected = await client.call({
					engine: testEngine,
					clock: f.clock,
					httpClient: async () =>
						new Response(
							JSON.stringify({
								error: "invalid_client",
								error_description: "Authentication required",
							}),
							{ status: 401, headers: { "content-type": MediaType.Json } },
						),
				});
				t.false(rejected.ok);
				if (!rejected.ok) t.equal(rejected.error.code, FederationErrorCode.InvalidClient);
				for (const status of [201, 206, 307]) {
					t.false(
						(
							await client.call({
								engine: testEngine,
								clock: f.clock,
								httpClient: async () =>
									new Response(client.body, {
										status,
										headers: {
											"content-type": client.media,
											location: "https://elsewhere.example",
										},
									}),
							})
						).ok,
						`${client.name} rejects ${status}`,
					);
				}
				for (const extra of [
					{ engine: testEngine, offline: true },
					{ engine: testEngine, signal: AbortSignal.abort() },
					{ engine: testEngine, additionalParameters: { entity_type: "override" } },
					{
						engine: testEngine,
						authentication: {
							method: "example_auth",
							audience: issuer,
							prepare: () => ({ parameters: { entity_type: "override" } }),
						},
					},
				] satisfies Options[]) {
					let calls = 0;
					t.false(
						(
							await client.call({
								...extra,
								clock: f.clock,
								httpClient: async () => {
									calls++;
									throw new Error("Must not fetch");
								},
							})
						).ok,
					);
					t.equal(calls, 0);
				}
				let calls = 0;
				t.false(
					(
						await client.call(
							{
								engine: testEngine,
								authentication: auth,
								httpClient: async () => {
									calls++;
									throw new Error("Must not fetch");
								},
							},
							`${endpoint}&client_assertion=secret`,
						)
					).ok,
				);
				t.equal(calls, 0);
			}
			for (const client of clients.filter((client) =>
				["collection", "events"].includes(client.name),
			)) {
				let calls = 0;
				const options: Options = {
					engine: testEngine,
					clock: f.clock,
					clientAssertion: "caller-signed-assertion",
					httpClient: async (_url, init) => {
						calls++;
						t.equal(init?.method, "POST");
						t.equal(
							new URLSearchParams(String(init?.body)).get("client_assertion"),
							"caller-signed-assertion",
						);
						return new Response(client.body, { headers: { "content-type": client.media } });
					},
				};
				t.true((await client.call(options)).ok);
				t.equal(calls, 1);
				t.false((await client.call({ ...options, authentication: auth })).ok);
				t.equal(calls, 1, "conflicting authentication fails locally");
			}
			for (const client of clients.filter((client) => ["fetch", "events"].includes(client.name))) {
				let calls = 0;
				let signatures = 0;
				t.false(
					(
						await client.call({
							engine: testEngine,
							authentication: {
								...auth,
								audience: "https://wrong.example",
								signer: instrumentSigningEntry(auth.signer, async () => {
									signatures++;
									throw new Error("Must not sign");
								}),
							},
							httpClient: async () => {
								calls++;
								throw new Error("Must not fetch");
							},
						})
					).ok,
				);
				t.equal(calls, 0, "known issuer binds authentication audience");
				t.equal(signatures, 0, "issuer mismatch is rejected before signing");
			}
		});
		test("fixed unordered selectors accept equivalent sets through authenticated endpoint handlers", async (t) => {
			const c = CorePublic;
			const f = await SubordinateEventsFixture.fixture();
			const issuer = SubordinateEventsFixture.issuer;
			const pairs = ["https://a.example", "https://b.example"];
			type Call = (
				url: string,
				values: string[],
				options: CorePublic.FederationOptions,
			) => Promise<CorePublic.Result<unknown>>;
			const clients: {
				name: string;
				call: Call;
				body: string;
				media: string;
				values?: string[];
			}[] = [
				{
					name: "entity_type",
					call: (u, v, o) => c.fetchListSubordinates(u, { entityType: v }, o),
					body: "[]",
					media: MediaType.Json,
				},
				{
					name: "entity_type",
					call: (u, v, o) => c.fetchExtendedSubordinatesList(u, { entityType: v }, o),
					body: '{"immediate_subordinate_entities":[]}',
					media: MediaType.Json,
				},
				{
					name: "trust_mark_type",
					call: (u, v, o) => c.fetchExtendedSubordinatesList(u, { trustMarkType: v }, o),
					body: '{"immediate_subordinate_entities":[]}',
					media: MediaType.Json,
				},
				{
					name: "trust_anchor",
					call: (u, v, o) =>
						c.fetchResolveResponse(u, { sub: issuer, trustAnchor: v.map(c.entityId) }, o),
					body: "jwt",
					media: MediaType.ResolveResponse,
				},
				{
					name: "entity_type",
					call: (u, v, o) =>
						c.fetchResolveResponse(u, { sub: issuer, trustAnchor: issuer, entityType: v }, o),
					body: "jwt",
					media: MediaType.ResolveResponse,
				},
				...(
					[
						["entity_type", "entityType"],
						["trust_mark_type", "trustMarkType"],
						["entity_claims", "entityClaims"],
						["info_claims", "infoClaims"],
						["locale", "locale"],
					] as const
				).map(([name, key]) => ({
					name,
					call: ((u, v, o) => c.fetchEntityCollection(u, { [key]: v }, o)) as Call,
					body: '{"entities":[]}',
					media: MediaType.Json,
					...(name === "locale" ? { values: ["en", "fr"] } : {}),
				})),
			];
			for (const client of clients) {
				const values = client.values ?? pairs;
				const fixed = [values[0]!, values[1]!, values[0]!];
				const query = new URLSearchParams(fixed.map((v) => [client.name, v] as [string, string]));
				const url = `https://transport.example/api?${query}`;
				let calls = 0;
				const handler = c.createEndpointAuthenticatedHandler(
					{
						receiverEntityId: issuer,
						methods: ["none", "private_key_jwt"],
						getClientFederationJwks: async () => ({ keys: [f.clientKey.publicKey] }),
					},
					async (request) => {
						t.deepEqual(new URL(request.url).searchParams.getAll(client.name), fixed);
						return new Response(client.body, { headers: { "content-type": client.media } });
					},
					{
						engine: testEngine,
						clock: f.clock,
						storage: replayStorage(new MemoryReplayStore({ engine: testEngine, clock: f.clock })),
					},
				);
				const base: CorePublic.FederationOptions = {
					engine: testEngine,
					clock: f.clock,
					httpClient: async (input, init) => {
						calls++;
						t.true(String(input).startsWith(url), "advertised query retains its representation");
						if (init?.method === "POST") {
							const form = new URLSearchParams(String(init.body));
							t.deepEqual(form.getAll(client.name), fixed);
							const assertion = c.decodeEntityStatement(form.get("client_assertion")!);
							t.true(assertion.ok);
							if (assertion.ok)
								t.equal(
									assertion.value.payload.aud,
									issuer,
									"audience is independent of transport origin",
								);
						}
						return handler(createFederationRequest(String(input), init));
					},
				};
				const authentication: CorePublic.EndpointClientAuthentication = {
					method: "private_key_jwt",
					audience: issuer,
					clientId: SubordinateEventsFixture.subject,
					signer: new SigningEntryFixture(f.clientKey.privateKey),
				};
				for (const options of [base, { ...base, authentication }]) {
					for (const supplied of [[...values].reverse(), [values[1]!, values[1]!, values[0]!]]) {
						const result = await client.call(url, supplied, options);
						t.true(result.ok, `${client.name}: reordered and repeated selections agree`);
					}
					const before = calls;
					for (const supplied of [
						[values[0]!],
						[...values, client.name === "locale" ? "de" : "https://extra.example"],
					])
						t.false((await client.call(url, supplied, options)).ok);
					t.equal(calls, before, "different sets fail before HTTP");
				}
			}
		});
		test("scalar and extension selectors keep exact comparison rules", async (t) => {
			for (const name of ["sub", "extension", "constructor", "__proto__", "trust_mark_type"]) {
				let calls = 0;
				const endpoint = `https://transport.example/api?${new URLSearchParams([
					[name, "a"],
					[name, "b"],
				])}`;
				for (const values of [
					["a", "b"],
					["b", "a"],
					["a", "b", "a"],
				]) {
					const result = await fetchFederationEndpoint(
						endpoint,
						new URLSearchParams(values.map((value) => [name, value] as [string, string])),
						{
							engine: testEngine,
							httpClient: async () => {
								calls++;
								return new Response("jwt", {
									headers: { "content-type": MediaType.EntityStatement },
								});
							},
						},
					);
					t.equal(result.ok, values.join() === "a,b");
				}
				t.equal(calls, 1, "unknown and scalar parameters do not gain set semantics");
			}
		});
		test("POST clients echo fixed operation selectors and leave routing in the URL", async (t) => {
			const f = await SubordinateEventsFixture.fixture();
			const endpoint =
				"https://transport.example/api?version=1&locale=en&entity_type=b&entity_type=a&campus=north";
			const authentication = {
				method: "private_key_jwt" as const,
				audience: SubordinateEventsFixture.issuer,
				clientId: SubordinateEventsFixture.subject,
				signer: new SigningEntryFixture(f.clientKey.privateKey),
			};
			let calls = 0;
			const httpClient: HttpClient = async (url, init) => {
				calls++;
				t.equal(String(url), endpoint);
				t.equal(init?.method, "POST");
				const form = new URLSearchParams(String(init?.body));
				t.deepEqual(form.getAll("entity_type"), ["b", "a"]);
				t.equal(form.get("campus"), "north");
				t.false(form.has("version"));
				t.false(form.has("locale"));
				return new Response("jwt", { headers: { "content-type": MediaType.EntityStatement } });
			};
			const request = (
				options: Omit<Parameters<typeof fetchFederationEndpoint>[2], "engine" | "httpClient">,
			) =>
				fetchFederationEndpoint(
					endpoint,
					new URLSearchParams(),
					{ ...options, httpClient, engine: testEngine },
					undefined,
					CorePublic.LIST_UNORDERED_PARAMETERS,
					CorePublic.ENDPOINT_OPERATION_PARAMETERS.list,
				);
			const additionalParameters = { campus: "north" };
			for (const options of [
				{ method: "POST", additionalParameters },
				{ clientAssertion: "signed-by-caller", additionalParameters },
				{ getEndpointAuthentication: () => authentication, additionalParameters },
			] as const)
				t.true((await request(options)).ok);
			for (const options of [
				{ method: "GET", additionalParameters },
				{ method: "POST", additionalParameters: { campus: "south" } },
				{ method: "POST", additionalParameters: { campus: [] } },
			] as const)
				t.false((await request(options)).ok);
			t.equal(calls, 3);
		});
		test("Collection accepts equivalent fixed selector sets on direct GET and POST", async (t) => {
			const c = CorePublic,
				f = await EntityCollectionFixture.seed();
			for (const [name, values] of [
				["entity_type", ["openid_provider", "custom_type"]],
				["trust_mark_type", ["urn:mark:a", "urn:mark:b"]],
				["entity_claims", ["entity_types", "entity_infos"]],
				["info_claims", ["display_name", "logo_uri"]],
				["locale", ["en", "fr"]],
			] as const) {
				const fixed = new URLSearchParams(values.map((value) => [name, value] as [string, string]));
				const endpoint = `https://collection.example/collect?${fixed}`;
				const service = new c.EntityCollectionService({
					trustAnchors: f.trustAnchors,

					endpoint,
					options: collectionOptions({ engine: testEngine, clock: f.clock }, f.store),
					responder: { entityId: EntityCollectionFixture.anchor, isTrustAnchor: true },
				});
				for (const method of ["GET", "POST"] as const) {
					const baseline = await service.handleRequest(
						createFederationRequest(endpoint, {
							method,
							...(method === "POST" ? { body: fixed } : {}),
						}),
					);
					t.equal(baseline.status, 200, name);
					const expected = await baseline.json();
					for (const supplied of [
						[values[1], values[0]],
						[values[1], values[0], values[1]],
					]) {
						const form = new URLSearchParams(
							supplied.map((value) => [name, value] as [string, string]),
						);
						const response = await service.handleRequest(
							createFederationRequest(`https://collection.example/collect?${form}`, {
								method,
								...(method === "POST" ? { body: form } : {}),
							}),
						);
						t.equal(response.status, 200, `${method}: ${name}`);
						t.deepEqual(await response.json(), expected);
					}
					for (const supplied of [[values[0]], [...values, "extra"]]) {
						const form = new URLSearchParams(
							supplied.map((value) => [name, value] as [string, string]),
						);
						const response = await service.handleRequest(
							createFederationRequest(`https://collection.example/collect?${form}`, {
								method,
								...(method === "POST" ? { body: form } : {}),
							}),
						);
						t.equal(response.status, 400, "different set is still rejected");
					}
				}
			}
			const service = new c.EntityCollectionService({
				trustAnchors: f.trustAnchors,

				endpoint: "https://collection.example/collect?limit=10",
				options: collectionOptions({ engine: testEngine, clock: f.clock }, f.store),
				responder: { entityId: EntityCollectionFixture.anchor, isTrustAnchor: true },
			});
			for (const method of ["GET", "POST"] as const) {
				const form = new URLSearchParams("limit=10&limit=10");
				const response = await service.handleRequest(
					createFederationRequest(`https://collection.example/collect?${form}`, {
						method,
						...(method === "POST" ? { body: form } : {}),
					}),
				);
				t.equal(response.status, 400, "duplicate scalar remains invalid");
			}
		});

		test("EC discovery stays GET and strict status checks do not replace cache reuse", async (t) => {
			const c = CorePublic,
				f = await SubordinateEventsFixture.fixture();
			const jwt = await f.authority.getEntityConfiguration();
			for (const status of [200, 201, 206]) {
				const result = await c.fetchEntityConfiguration(SubordinateEventsFixture.issuer, {
					engine: testEngine,
					authentication: {
						method: "private_key_jwt",
						audience: SubordinateEventsFixture.issuer,
						clientId: SubordinateEventsFixture.subject,
						signer: new SigningEntryFixture(f.clientKey.privateKey),
					},
					httpClient: async (_url, init) => {
						t.equal(init?.method, "GET");
						t.notOk(init?.body);
						return new Response(jwt, {
							status,
							headers: { "content-type": MediaType.EntityStatement },
						});
					},
				});
				t.equal(result.ok, status === 200);
			}
			const cache = new MemoryCache({ clock: f.clock });
			let calls = 0;
			const options = {
				storage: cacheStorage(cache),
				issuer: SubordinateEventsFixture.issuer,
				clock: f.clock,
				httpClient: async () => {
					calls++;
					return new Response(jwt, { headers: { "content-type": MediaType.EntityStatement } });
				},
			};
			t.true(
				(
					await c.fetchSubordinateStatement(
						"https://a.example/fetch",
						SubordinateEventsFixture.subject,
						{ ...options, engine: testEngine },
					)
				).ok,
			);
			t.true(
				(
					await c.fetchSubordinateStatement(
						"https://a.example/fetch",
						SubordinateEventsFixture.subject,
						{ engine: testEngine, ...options, offline: true },
					)
				).ok,
			);
			t.equal(calls, 1);
		});
		test("Collection fixed selectors apply equally to GET and POST and cannot be overridden", async (t) => {
			const c = CorePublic,
				f = await EntityCollectionFixture.seed();
			const endpoint = "https://collection.example/collect?tenant=academic&entity_type=custom_type";
			const service = new c.EntityCollectionService({
				trustAnchors: f.trustAnchors,

				endpoint,
				options: collectionOptions({ engine: testEngine, clock: f.clock }, f.store),
				responder: { entityId: EntityCollectionFixture.anchor, isTrustAnchor: true },
			});
			const httpClient: HttpClient = async (url, init) =>
				service.handleRequest(createFederationRequest(String(url), init));
			for (const method of ["GET", "POST"] as const) {
				for (const params of [{}, { entityType: ["custom_type"] }]) {
					const result = await c.fetchEntityCollection(endpoint, params, {
						engine: testEngine,
						method,
						httpClient,
					});
					t.true(result.ok);
					if (result.ok)
						t.deepEqual(
							result.value.entities.map((e) => e.entity_id),
							["https://b.example"],
						);
				}
				t.false(
					(
						await c.fetchEntityCollection(
							endpoint,
							{ entityType: ["openid_provider"] },
							{ engine: testEngine, method, httpClient },
						)
					).ok,
				);
			}
			t.equal(
				(await service.handleRequest(new Request(`${endpoint}&entity_type=openid_provider`)))
					.status,
				400,
			);
			for (const [url, body] of [
				[endpoint, ""],
				["https://collection.example/collect?tenant=academic", ""],
				[endpoint, "entity_type=openid_provider"],
				[endpoint, "entity_type=custom_type&tenant=elsewhere"],
				[`${endpoint}&locale=en`, ""],
				[`${endpoint}&client_assertion=secret`, ""],
				[`${endpoint}&client_id=unexpected`, ""],
			]) {
				const response = await service.handleRequest(
					createFederationRequest(url!, { method: "POST", body: new URLSearchParams(body) }),
				);
				t.equal(response.status, 400);
				t.equal(((await response.json()) as { error: string }).error, "invalid_request");
			}
			const unknown = await service.handleRequest(
				createFederationRequest(`${endpoint}&future_extension=first`, {
					method: "POST",
					body: new URLSearchParams({ entity_type: "custom_type", future_extension: "second" }),
				}),
			);
			t.equal(unknown.status, 200);
			t.deepEqual(
				((await unknown.json()) as { entities: Array<{ entity_id: string }> }).entities.map(
					(entry) => entry.entity_id,
				),
				["https://b.example"],
			);
			for (const query of ["", "&tenant=elsewhere"]) {
				const url = `https://collection.example/collect?entity_type=custom_type${query}`;
				for (const method of ["GET", "POST"]) {
					const response = await service.handleRequest(
						createFederationRequest(url, {
							method,
							...(method === "POST"
								? { body: new URLSearchParams({ entity_type: "custom_type" }) }
								: {}),
						}),
					);
					t.equal(response.status, 404);
					t.equal(((await response.json()) as { error: string }).error, "not_found");
				}
			}
		});
	});
};
