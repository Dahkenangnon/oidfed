import type QUnit from "qunit";
import { createConcurrencyLimiter } from "../../../../packages/core/src/async-operation.js";
import {
	InternalErrorCode,
	JwtTyp,
	MediaType,
	WELL_KNOWN_OPENID_FEDERATION,
} from "../../../../packages/core/src/constants.js";
import { isErr, isOk } from "../../../../packages/core/src/errors.js";
import type * as CorePublic from "../../../../packages/core/src/index.js";
import { stripPrivateFields } from "../../../../packages/core/src/jose/keys.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import type { JWK } from "../../../../packages/core/src/schemas/jwk.js";
import { discoverEntity } from "../../../../packages/core/src/trust-chain/discovery.js";
import { resolveTrustChainForAnchor } from "../../../../packages/core/src/trust-chain/peer.js";
import { resolveTrustChains } from "../../../../packages/core/src/trust-chain/resolve.js";
import { validateTrustChain } from "../../../../packages/core/src/trust-chain/validate.js";
import type { EntityId, HttpClient, TrustAnchorSet } from "../../../../packages/core/src/types.js";
import { entityId } from "../../../../packages/core/src/types.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── trust-chain/resolve ───────────────────────────────────────────
	{
		const rs_now = Math.floor(Date.now() / 1000);
		async function rs_signEC(eid: string, signingKey: JWK, overrides?: Record<string, unknown>) {
			return signEntityStatement(
				{
					iss: eid,
					sub: eid,
					iat: rs_now,
					exp: rs_now + 3600,
					jwks: { keys: [stripPrivateFields(signingKey)] },
					...overrides,
				},
				new SigningEntryFixture(signingKey),
				{ typ: JwtTyp.EntityStatement },
			);
		}
		async function rs_signSS(
			issuer: string,
			subject: string,
			signingKey: JWK,
			overrides?: Record<string, unknown>,
		) {
			return signEntityStatement(
				{
					iss: issuer,
					sub: subject,
					iat: rs_now,
					exp: rs_now + 3600,
					jwks: { keys: [stripPrivateFields(signingKey)] },
					...overrides,
				},
				new SigningEntryFixture(signingKey),
				{ typ: JwtTyp.EntityStatement },
			);
		}
		module("core / createConcurrencyLimiter", () => {
			test("serialized operations release after sync and async failures and remain instance-local", async (t) => {
				const first = createConcurrencyLimiter(1);
				const other = createConcurrencyLimiter(1);
				const order: number[] = [];
				let release!: () => void;
				const gate = new Promise<void>((resolve) => {
					release = resolve;
				});
				const blocked = first(async () => {
					order.push(1);
					await gate;
				});
				const syncFailure = first(() => {
					order.push(2);
					throw new Error("sync failure");
				});
				const asyncFailure = first(async () => {
					order.push(3);
					throw new Error("async failure");
				});
				const success = first(async () => {
					order.push(4);
					return "complete";
				});
				const settled = Promise.allSettled([blocked, syncFailure, asyncFailure, success]);
				t.equal(await other(async () => "independent"), "independent");
				t.deepEqual(order, [1], "later mutations remain queued");
				release();
				const results = await settled;
				t.deepEqual(order, [1, 2, 3, 4]);
				t.deepEqual(
					results.map((result) => result.status),
					["fulfilled", "rejected", "rejected", "fulfilled"],
				);
				t.equal(await success, "complete");
			});

			test("limits concurrent executions", async (t) => {
				const limiter = createConcurrencyLimiter(2);
				let active = 0,
					maxActive = 0;
				const task = async () => {
					active++;
					maxActive = Math.max(maxActive, active);
					await new Promise((r) => setTimeout(r, 50));
					active--;
					return "done";
				};
				const results = await Promise.all([
					limiter(task),
					limiter(task),
					limiter(task),
					limiter(task),
				]);
				t.ok(maxActive <= 2);
				t.deepEqual(results, ["done", "done", "done", "done"]);
			});
			test("queues excess requests and releases on completion", async (t) => {
				const limiter = createConcurrencyLimiter(1);
				const order: number[] = [];
				const task = (id: number) => async () => {
					order.push(id);
					await new Promise((r) => setTimeout(r, 10));
					return id;
				};
				const results = await Promise.all([limiter(task(1)), limiter(task(2)), limiter(task(3))]);
				t.deepEqual(results, [1, 2, 3]);
				t.deepEqual(order, [1, 2, 3]);
			});
		});
		module("core / Trust Anchors with superiors", () => {
			async function setup() {
				const anchor = "https://national.example.com" as EntityId;
				const superior = "https://regional.example.com" as EntityId;
				const leaf = "https://university.example.com" as EntityId;
				const anchorKeys = await generateSigningKey("ES256");
				const superiorKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const anchorEc = await rs_signEC(anchor, anchorKeys.privateKey, {
					authority_hints: [superior],
					trust_anchor_hints: [superior],
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${anchor}/fetch`,
							federation_list_endpoint: `${anchor}/fetch`,
						},
					},
				});
				const superiorEc = await rs_signEC(superior, superiorKeys.privateKey, {
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${superior}/fetch`,
							federation_list_endpoint: `${superior}/fetch`,
						},
					},
				});
				const leafEc = await rs_signEC(leaf, leafKeys.privateKey, { authority_hints: [anchor] });
				const anchorSs = await rs_signSS(superior, anchor, superiorKeys.privateKey, {
					jwks: { keys: [anchorKeys.publicKey] },
				});
				const leafSs = await rs_signSS(anchor, leaf, anchorKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
				});
				const responses = new Map([
					[`${anchor}${WELL_KNOWN_OPENID_FEDERATION}`, anchorEc],
					[`${superior}${WELL_KNOWN_OPENID_FEDERATION}`, superiorEc],
					[`${leaf}${WELL_KNOWN_OPENID_FEDERATION}`, leafEc],
					[`${superior}/fetch?sub=${encodeURIComponent(anchor)}`, anchorSs],
					[`${anchor}/fetch?sub=${encodeURIComponent(leaf)}`, leafSs],
				]);
				const requests: string[] = [];
				const httpClient: HttpClient = async (input) => {
					const url =
						typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
					requests.push(url);
					const jwt = responses.get(url);
					return jwt
						? new Response(jwt, { headers: { "Content-Type": MediaType.EntityStatement } })
						: new Response("Not found", { status: 404 });
				};
				const anchors = new Map([[anchor, { jwks: { keys: [anchorKeys.publicKey] } }]]);
				return {
					anchor,
					superior,
					leaf,
					anchorEc,
					superiorEc,
					anchorSs,
					leafEc,
					leafSs,
					superiorKeys,
					anchorKeys,
					responses,
					requests,
					httpClient,
					anchors,
				};
			}
			for (const unavailable of [false, true]) {
				test(`discovers a pinned anchor with an unconfigured superior (unavailable: ${unavailable})`, async (t) => {
					const f = await setup();
					if (unavailable) f.responses.delete(`${f.superior}${WELL_KNOWN_OPENID_FEDERATION}`);
					const options = { httpClient: f.httpClient };
					const result = await resolveTrustChains(f.anchor, f.anchors, {
						...options,
						engine: testEngine,
					});
					t.deepEqual(
						result.chains.map((c) => c.statements),
						[[f.anchorEc]],
					);
					t.ok(result.errors.length > 0, "reports the unsuccessful superior path");
					const discovery = await discoverEntity(f.anchor, f.anchors, {
						...options,
						engine: testEngine,
					});
					t.true(discovery.ok);
					if (discovery.ok) t.equal(discovery.value.trustChain.trustAnchorId, f.anchor);
				});
			}
			test("preserves paths to both configured anchors", async (t) => {
				const f = await setup();
				f.anchors.set(f.superior, { jwks: { keys: [f.superiorKeys.publicKey] } });
				const options = { httpClient: f.httpClient };
				const result = await resolveTrustChains(f.anchor, f.anchors, {
					...options,
					engine: testEngine,
				});
				t.deepEqual(
					result.chains.map((c) => c.statements),
					[[f.anchorEc], [f.anchorEc, f.anchorSs, f.superiorEc]],
				);
				t.deepEqual(result.errors, []);
				for (const [anchor, expected] of [
					[f.anchor, [f.anchorEc]],
					[f.superior, [f.anchorEc, f.anchorSs, f.superiorEc]],
				] as const) {
					const selected = await resolveTrustChainForAnchor(f.anchor, anchor, f.anchors, {
						...options,
						engine: testEngine,
					});
					t.true(selected.ok);
					if (selected.ok) t.deepEqual(selected.value, expected);
				}
			});
			test("discovers a subordinate through an anchor with superiors", async (t) => {
				const f = await setup();
				const discovery = await discoverEntity(f.leaf, f.anchors, {
					engine: testEngine,
					httpClient: f.httpClient,
				});
				t.true(discovery.ok);
				if (discovery.ok) t.equal(discovery.value.trustChain.trustAnchorId, f.anchor);
				t.true(
					f.requests.some((url) => url.startsWith(f.superior)),
					"explores the superior without discarding the usable nearer chain",
				);
			});
			test("a subordinate resolves to both configured ancestor anchors", async (t) => {
				const f = await setup();
				f.anchors.set(f.superior, { jwks: { keys: [f.superiorKeys.publicKey] } });
				const options = { httpClient: f.httpClient };
				const result = await resolveTrustChains(f.leaf, f.anchors, {
					...options,
					engine: testEngine,
				});
				t.deepEqual(
					result.chains.map((chain) => chain.statements),
					[
						[f.leafEc, f.leafSs, f.anchorEc],
						[f.leafEc, f.leafSs, f.anchorSs, f.superiorEc],
					],
				);
				t.deepEqual(result.errors, []);
				for (const chain of result.chains) {
					const checked = await validateTrustChain(chain.statements, f.anchors, {
						engine: testEngine,
						...options,
						entityConfigurations: chain.entityConfigurations,
					});
					t.true(checked.valid);
					t.equal(chain.entityConfigurations?.get(f.anchor), f.anchorEc);
					const selected = await resolveTrustChainForAnchor(
						f.leaf,
						chain.trustAnchorId,
						f.anchors,
						{ ...options, engine: testEngine },
					);
					t.true(selected.ok);
					if (selected.ok) t.deepEqual(selected.value, chain.statements);
				}
			});
			test("a higher anchor remains reachable through an unconfigured intermediate", async (t) => {
				const f = await setup(),
					middle = entityId("https://middle.example.com");
				const middleKeys = await generateSigningKey("ES256");
				f.anchors.set(f.superior, { jwks: { keys: [f.superiorKeys.publicKey] } });
				const metadata = (id: string) => ({
					federation_entity: {
						federation_fetch_endpoint: `${id}/fetch`,
						federation_list_endpoint: `${id}/list`,
					},
				});
				const anchorEc = await rs_signEC(f.anchor, f.anchorKeys.privateKey, {
					authority_hints: [middle],
					metadata: metadata(f.anchor),
				});
				const middleEc = await rs_signEC(middle, middleKeys.privateKey, {
					authority_hints: [f.superior],
					metadata: metadata(middle),
				});
				const middleSs = await rs_signSS(middle, f.anchor, middleKeys.privateKey, {
					jwks: { keys: [f.anchorKeys.publicKey] },
				});
				const superiorSs = await rs_signSS(f.superior, middle, f.superiorKeys.privateKey, {
					jwks: { keys: [middleKeys.publicKey] },
				});
				f.responses.set(`${f.anchor}${WELL_KNOWN_OPENID_FEDERATION}`, anchorEc);
				f.responses.set(`${middle}${WELL_KNOWN_OPENID_FEDERATION}`, middleEc);
				f.responses.set(`${middle}/fetch?sub=${encodeURIComponent(f.anchor)}`, middleSs);
				f.responses.set(`${f.superior}/fetch?sub=${encodeURIComponent(middle)}`, superiorSs);
				const result = await resolveTrustChains(f.leaf, f.anchors, {
					engine: testEngine,
					httpClient: f.httpClient,
				});
				t.deepEqual(
					result.chains.map((chain) => chain.trustAnchorId),
					[f.anchor, f.superior],
				);
				t.deepEqual(result.errors, []);
				const higher = result.chains[1];
				if (!higher) return;
				t.deepEqual(higher.statements, [f.leafEc, f.leafSs, middleSs, superiorSs, f.superiorEc]);
				t.true(
					(
						await validateTrustChain(higher.statements, f.anchors, {
							engine: testEngine,
							httpClient: f.httpClient,
							entityConfigurations: higher.entityConfigurations,
						})
					).valid,
				);
			});
			test("stale nearer-anchor pins do not hide a chain authenticated by the higher anchor", async (t) => {
				const f = await setup(),
					stale = await generateSigningKey("ES256");
				f.anchors.set(f.anchor, { jwks: { keys: [stale.publicKey] } });
				f.anchors.set(f.superior, { jwks: { keys: [f.superiorKeys.publicKey] } });
				const result = await discoverEntity(f.leaf, f.anchors, {
					engine: testEngine,
					httpClient: f.httpClient,
				});
				t.true(result.ok);
				if (result.ok) t.equal(result.value.trustChain.trustAnchorId, f.superior);
			});
			test("superior failures, limits and loops retain completed subordinate chains", async (t) => {
				for (const failure of [
					"missing",
					"fetch budget",
					"depth",
					"steps",
					"cancelled",
					"loop",
				] as const) {
					const f = await setup(),
						controller = new AbortController();
					f.anchors.set(f.superior, { jwks: { keys: [f.superiorKeys.publicKey] } });
					if (failure === "missing")
						f.responses.delete(`${f.superior}${WELL_KNOWN_OPENID_FEDERATION}`);
					if (failure === "loop") {
						const ec = await rs_signEC(f.superior, f.superiorKeys.privateKey, {
							authority_hints: [f.anchor],
							metadata: {
								federation_entity: {
									federation_fetch_endpoint: `${f.superior}/fetch`,
									federation_list_endpoint: `${f.superior}/list`,
								},
							},
						});
						f.responses.set(`${f.superior}${WELL_KNOWN_OPENID_FEDERATION}`, ec);
					}
					const options: CorePublic.FederationOptions = {
						signal: controller.signal,
						...(failure === "fetch budget"
							? { engine: testEngine, maxTotalFetches: 3 }
							: { engine: testEngine }),
						...(failure === "depth"
							? { engine: testEngine, maxChainDepth: 1 }
							: { engine: testEngine }),
						...(failure === "steps"
							? { engine: testEngine, maxResolutionSteps: 1 }
							: { engine: testEngine }),
						httpClient: async (input, init) => {
							if (failure === "cancelled" && String(input).startsWith(f.superior))
								controller.abort();
							return f.httpClient(input, init);
						},
					};
					const result = await resolveTrustChains(f.leaf, f.anchors, options);
					t.deepEqual(result.chains[0]?.statements, [f.leafEc, f.leafSs, f.anchorEc], failure);
					t.equal(result.chains.length, failure === "loop" ? 2 : 1);
					t.ok(result.errors.length > 0 || result.incomplete);
					if (["fetch budget", "depth", "steps", "cancelled"].includes(failure))
						t.true(result.incomplete);
					if (failure === "fetch budget") t.equal(f.requests.length, 3);
					if (failure === "loop")
						t.true(result.errors.some((error) => error.code === InternalErrorCode.LoopDetected));
					t.equal(new Set(f.requests).size, f.requests.length, "no repeated transport fetches");
				}
			});
			test("retains the direct candidate when the upward fetch budget runs out", async (t) => {
				const f = await setup();
				const result = await resolveTrustChains(f.anchor, f.anchors, {
					engine: testEngine,
					httpClient: f.httpClient,
					maxTotalFetches: 1,
				});
				t.deepEqual(
					result.chains.map((c) => c.statements),
					[[f.anchorEc]],
				);
				t.true(result.incomplete);
				t.true(result.errors.some((e) => e.description.includes("Fetch budget exhausted")));
				t.deepEqual(f.requests, [`${f.anchor}${WELL_KNOWN_OPENID_FEDERATION}`]);
			});
		});
		module("core / resolveTrustChains", () => {
			test("resolves single path: leaf → TA", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const taEc = await rs_signEC("https://ta.example.com", taKeys.privateKey, {
					jwks: { keys: [taKeys.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://ta.example.com/federation_fetch",
							federation_list_endpoint: "https://ta.example.com/federation_fetch",
						},
					},
				});
				const leafEc = await rs_signEC("https://leaf.example.com", leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
					metadata: { federation_entity: { organization_name: "Leaf" } },
				});
				const ss = await rs_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					{ jwks: { keys: [leafKeys.publicKey] } },
				);
				const responses: Record<string, string> = {
					"https://leaf.example.com/.well-known/openid-federation": leafEc,
					"https://ta.example.com/.well-known/openid-federation": taEc,
					"https://ta.example.com/federation_fetch?sub=https%3A%2F%2Fleaf.example.com": ss,
				};
				const mockFetch = async (url: string | URL | Request) => {
					const body = responses[url.toString()];
					return body
						? new Response(body, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							})
						: new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await resolveTrustChains("https://leaf.example.com" as EntityId, taSet, {
					engine: testEngine,
					httpClient: mockFetch,
				});
				t.ok(result.chains.length >= 1);
				t.equal(result.chains[0]?.entityId, "https://leaf.example.com");
				t.equal(result.chains[0]?.trustAnchorId, "https://ta.example.com");
				t.equal(result.chains[0]?.statements.length, 3);
			});
			test("resolves two paths: leaf → int1 → TA and leaf → int2 → TA", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const int1Keys = await generateSigningKey("ES256");
				const int2Keys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const taEc = await rs_signEC("https://ta.example.com", taKeys.privateKey, {
					jwks: { keys: [taKeys.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://ta.example.com/federation_fetch",
							federation_list_endpoint: "https://ta.example.com/federation_fetch",
						},
					},
				});
				const int1Ec = await rs_signEC("https://int1.example.com", int1Keys.privateKey, {
					jwks: { keys: [int1Keys.publicKey] },
					authority_hints: ["https://ta.example.com"],
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://int1.example.com/federation_fetch",
							federation_list_endpoint: "https://int1.example.com/federation_fetch",
						},
					},
				});
				const int2Ec = await rs_signEC("https://int2.example.com", int2Keys.privateKey, {
					jwks: { keys: [int2Keys.publicKey] },
					authority_hints: ["https://ta.example.com"],
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://int2.example.com/federation_fetch",
							federation_list_endpoint: "https://int2.example.com/federation_fetch",
						},
					},
				});
				const leafEc = await rs_signEC("https://leaf.example.com", leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://int1.example.com", "https://int2.example.com"],
				});
				const ssInt1Leaf = await rs_signSS(
					"https://int1.example.com",
					"https://leaf.example.com",
					int1Keys.privateKey,
					{ jwks: { keys: [leafKeys.publicKey] } },
				);
				const ssInt2Leaf = await rs_signSS(
					"https://int2.example.com",
					"https://leaf.example.com",
					int2Keys.privateKey,
					{ jwks: { keys: [leafKeys.publicKey] } },
				);
				const ssTaInt1 = await rs_signSS(
					"https://ta.example.com",
					"https://int1.example.com",
					taKeys.privateKey,
					{ jwks: { keys: [int1Keys.publicKey] } },
				);
				const ssTaInt2 = await rs_signSS(
					"https://ta.example.com",
					"https://int2.example.com",
					taKeys.privateKey,
					{ jwks: { keys: [int2Keys.publicKey] } },
				);
				const responses: Record<string, string> = {
					"https://leaf.example.com/.well-known/openid-federation": leafEc,
					"https://int1.example.com/.well-known/openid-federation": int1Ec,
					"https://int2.example.com/.well-known/openid-federation": int2Ec,
					"https://ta.example.com/.well-known/openid-federation": taEc,
					"https://int1.example.com/federation_fetch?sub=https%3A%2F%2Fleaf.example.com":
						ssInt1Leaf,
					"https://int2.example.com/federation_fetch?sub=https%3A%2F%2Fleaf.example.com":
						ssInt2Leaf,
					"https://ta.example.com/federation_fetch?sub=https%3A%2F%2Fint1.example.com": ssTaInt1,
					"https://ta.example.com/federation_fetch?sub=https%3A%2F%2Fint2.example.com": ssTaInt2,
				};
				const mockFetch = async (url: string | URL | Request) => {
					const body = responses[url.toString()];
					return body
						? new Response(body, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							})
						: new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await resolveTrustChains("https://leaf.example.com" as EntityId, taSet, {
					engine: testEngine,
					httpClient: mockFetch,
				});
				t.equal(result.chains.length, 2);
			});
			test("detects loop: A → B → A", async (t) => {
				const aKeys = await generateSigningKey("ES256");
				const bKeys = await generateSigningKey("ES256");
				const aEc = await rs_signEC("https://a.example.com", aKeys.privateKey, {
					jwks: { keys: [aKeys.publicKey] },
					authority_hints: ["https://b.example.com"],
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://a.example.com/federation_fetch",
							federation_list_endpoint: "https://a.example.com/federation_fetch",
						},
					},
				});
				const bEc = await rs_signEC("https://b.example.com", bKeys.privateKey, {
					jwks: { keys: [bKeys.publicKey] },
					authority_hints: ["https://a.example.com"],
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://b.example.com/federation_fetch",
							federation_list_endpoint: "https://b.example.com/federation_fetch",
						},
					},
				});
				const ssBA = await rs_signSS(
					"https://b.example.com",
					"https://a.example.com",
					bKeys.privateKey,
					{ jwks: { keys: [aKeys.publicKey] } },
				);
				const ssAB = await rs_signSS(
					"https://a.example.com",
					"https://b.example.com",
					aKeys.privateKey,
					{ jwks: { keys: [bKeys.publicKey] } },
				);
				const responses: Record<string, string> = {
					"https://a.example.com/.well-known/openid-federation": aEc,
					"https://b.example.com/.well-known/openid-federation": bEc,
					"https://b.example.com/federation_fetch?sub=https%3A%2F%2Fa.example.com": ssBA,
					"https://a.example.com/federation_fetch?sub=https%3A%2F%2Fb.example.com": ssAB,
				};
				const mockFetch = async (url: string | URL | Request) => {
					const body = responses[url.toString()];
					return body
						? new Response(body, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							})
						: new Response("Not found", { status: 404 });
				};
				const result = await resolveTrustChains("https://a.example.com" as EntityId, new Map(), {
					engine: testEngine,
					httpClient: mockFetch,
					maxChainDepth: 5,
				});
				t.equal(result.chains.length, 0);
				t.ok(result.errors.length > 0);
			});
			test("respects maxChainDepth", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const taEc = await rs_signEC("https://ta.example.com", taKeys.privateKey, {
					jwks: { keys: [taKeys.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://ta.example.com/federation_fetch",
							federation_list_endpoint: "https://ta.example.com/federation_fetch",
						},
					},
				});
				const leafEc = await rs_signEC("https://leaf.example.com", leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
				});
				const ss = await rs_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					{ jwks: { keys: [leafKeys.publicKey] } },
				);
				const responses: Record<string, string> = {
					"https://leaf.example.com/.well-known/openid-federation": leafEc,
					"https://ta.example.com/.well-known/openid-federation": taEc,
					"https://ta.example.com/federation_fetch?sub=https%3A%2F%2Fleaf.example.com": ss,
				};
				const mockFetch = async (url: string | URL | Request) => {
					const body = responses[url.toString()];
					return body
						? new Response(body, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							})
						: new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await resolveTrustChains("https://leaf.example.com" as EntityId, taSet, {
					engine: testEngine,
					httpClient: mockFetch,
					maxChainDepth: 0,
				});
				t.equal(result.chains.length, 0);
			});
			test("inspects no more authority_hints than maxAuthorityHints", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const taEc = await rs_signEC("https://ta.example.com", taKeys.privateKey, {
					jwks: { keys: [taKeys.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://ta.example.com/federation_fetch",
							federation_list_endpoint: "https://ta.example.com/federation_fetch",
						},
					},
				});
				const leafEc = await rs_signEC("https://leaf.example.com", leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: [
						"https://ta.example.com",
						"https://hint2.example.com",
						"https://hint3.example.com",
						"https://hint4.example.com",
						"https://hint5.example.com",
					],
				});
				const ss = await rs_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					{ jwks: { keys: [leafKeys.publicKey] } },
				);
				const responses: Record<string, string> = {
					"https://leaf.example.com/.well-known/openid-federation": leafEc,
					"https://ta.example.com/.well-known/openid-federation": taEc,
					"https://ta.example.com/federation_fetch?sub=https%3A%2F%2Fleaf.example.com": ss,
				};
				const fetchedUrls: string[] = [];
				const mockFetch = async (url: string | URL | Request) => {
					const urlStr = url.toString();
					fetchedUrls.push(urlStr);
					const body = responses[urlStr];
					return body
						? new Response(body, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							})
						: new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				await resolveTrustChains("https://leaf.example.com" as EntityId, taSet, {
					engine: testEngine,
					httpClient: mockFetch,
					maxAuthorityHints: 2,
				});
				// Only the first two hints should have produced an EC fetch:
				// "https://ta.example.com" and "https://hint2.example.com".
				const fetchedHintEcs = fetchedUrls.filter((u) =>
					u.endsWith("/.well-known/openid-federation"),
				);
				t.true(fetchedHintEcs.includes("https://ta.example.com/.well-known/openid-federation"));
				t.true(fetchedHintEcs.includes("https://hint2.example.com/.well-known/openid-federation"));
				t.false(fetchedHintEcs.includes("https://hint3.example.com/.well-known/openid-federation"));
				t.false(fetchedHintEcs.includes("https://hint4.example.com/.well-known/openid-federation"));
				t.false(fetchedHintEcs.includes("https://hint5.example.com/.well-known/openid-federation"));
			});
			test("rejects leaf EC where iss/sub don't match entityId", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const fakeLeafEc = await rs_signEC("https://imposter.example.com", leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
				});
				const mockFetch = async (url: string | URL | Request) => {
					const urlStr = url.toString();
					if (urlStr.includes("leaf.example.com/.well-known"))
						return new Response(fakeLeafEc, {
							status: 200,
							headers: { "Content-Type": "application/entity-statement+jwt" },
						});
					return new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await resolveTrustChains("https://leaf.example.com" as EntityId, taSet, {
					engine: testEngine,
					httpClient: mockFetch,
				});
				t.equal(result.chains.length, 0);
				t.ok(result.errors.length > 0);
				t.equal(result.errors[0]?.code, "ERR_TRUST_CHAIN_INVALID");
				t.true(result.errors[0]?.description?.includes("identity mismatch") ?? false);
			});
			test("compares Entity Identifiers by exact code-point equality", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const precomposed = "https://entity.example.com/caf\u00e9";
				const decomposed = "https://entity.example.com/cafe\u0301";
				t.notEqual(precomposed, decomposed);
				t.equal(precomposed.normalize("NFC"), decomposed.normalize("NFC"));
				const leafEc = await rs_signEC(precomposed, leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
				});
				const mockFetch = async (url: string | URL | Request) => {
					const urlStr = url.toString();
					if (urlStr.endsWith("/.well-known/openid-federation")) {
						return new Response(leafEc, {
							status: 200,
							headers: { "Content-Type": "application/entity-statement+jwt" },
						});
					}
					return new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await resolveTrustChains(decomposed as EntityId, taSet, {
					engine: testEngine,
					httpClient: mockFetch,
				});
				t.equal(result.chains.length, 0);
				t.true(result.errors[0]?.description?.includes("identity mismatch") ?? false);
			});
			test("errors when authority hint entity has no federation_fetch_endpoint", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const taEc = await rs_signEC("https://ta.example.com", taKeys.privateKey, {
					jwks: { keys: [taKeys.publicKey] },
				});
				const leafEc = await rs_signEC("https://leaf.example.com", leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
				});
				const responses: Record<string, string> = {
					"https://leaf.example.com/.well-known/openid-federation": leafEc,
					"https://ta.example.com/.well-known/openid-federation": taEc,
				};
				const mockFetch = async (url: string | URL | Request) => {
					const body = responses[url.toString()];
					return body
						? new Response(body, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							})
						: new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await resolveTrustChains("https://leaf.example.com" as EntityId, taSet, {
					engine: testEngine,
					httpClient: mockFetch,
				});
				t.equal(result.chains.length, 0);
				t.ok(result.errors.length > 0);
				t.true(
					result.errors.some((e) => e.description?.includes("federation_fetch_endpoint") ?? false),
				);
			});
			test("handles HTTP failure on one path without aborting others", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const intKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const taEc = await rs_signEC("https://ta.example.com", taKeys.privateKey, {
					jwks: { keys: [taKeys.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://ta.example.com/federation_fetch",
							federation_list_endpoint: "https://ta.example.com/federation_fetch",
						},
					},
				});
				const intEc = await rs_signEC("https://int.example.com", intKeys.privateKey, {
					jwks: { keys: [intKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://int.example.com/federation_fetch",
							federation_list_endpoint: "https://int.example.com/federation_fetch",
						},
					},
				});
				const leafEc = await rs_signEC("https://leaf.example.com", leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://broken.example.com", "https://int.example.com"],
				});
				const ssIntLeaf = await rs_signSS(
					"https://int.example.com",
					"https://leaf.example.com",
					intKeys.privateKey,
					{ jwks: { keys: [leafKeys.publicKey] } },
				);
				const ssTaInt = await rs_signSS(
					"https://ta.example.com",
					"https://int.example.com",
					taKeys.privateKey,
					{ jwks: { keys: [intKeys.publicKey] } },
				);
				const responses: Record<string, string> = {
					"https://leaf.example.com/.well-known/openid-federation": leafEc,
					"https://int.example.com/.well-known/openid-federation": intEc,
					"https://ta.example.com/.well-known/openid-federation": taEc,
					"https://int.example.com/federation_fetch?sub=https%3A%2F%2Fleaf.example.com": ssIntLeaf,
					"https://ta.example.com/federation_fetch?sub=https%3A%2F%2Fint.example.com": ssTaInt,
				};
				const mockFetch = async (url: string | URL | Request) => {
					const body = responses[url.toString()];
					return body
						? new Response(body, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							})
						: new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await resolveTrustChains("https://leaf.example.com" as EntityId, taSet, {
					engine: testEngine,
					httpClient: mockFetch,
				});
				t.ok(result.chains.length >= 1);
				t.ok(result.errors.length >= 1);
			});
			test("handles looped authority-hint branch without aborting valid branches", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const intKeys = await generateSigningKey("ES256");
				const loopKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const taEc = await rs_signEC("https://ta.example.com", taKeys.privateKey, {
					jwks: { keys: [taKeys.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://ta.example.com/federation_fetch",
							federation_list_endpoint: "https://ta.example.com/federation_fetch",
						},
					},
				});
				const intEc = await rs_signEC("https://int.example.com", intKeys.privateKey, {
					jwks: { keys: [intKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://int.example.com/federation_fetch",
							federation_list_endpoint: "https://int.example.com/federation_fetch",
						},
					},
				});
				const loopEc = await rs_signEC("https://loop.example.com", loopKeys.privateKey, {
					jwks: { keys: [loopKeys.publicKey] },
					authority_hints: ["https://leaf.example.com"],
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://loop.example.com/federation_fetch",
							federation_list_endpoint: "https://loop.example.com/federation_fetch",
						},
					},
				});
				const leafEc = await rs_signEC("https://leaf.example.com", leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://loop.example.com", "https://int.example.com"],
				});
				const ssLoopLeaf = await rs_signSS(
					"https://loop.example.com",
					"https://leaf.example.com",
					loopKeys.privateKey,
					{ jwks: { keys: [leafKeys.publicKey] } },
				);
				const ssIntLeaf = await rs_signSS(
					"https://int.example.com",
					"https://leaf.example.com",
					intKeys.privateKey,
					{ jwks: { keys: [leafKeys.publicKey] } },
				);
				const ssTaInt = await rs_signSS(
					"https://ta.example.com",
					"https://int.example.com",
					taKeys.privateKey,
					{ jwks: { keys: [intKeys.publicKey] } },
				);
				const responses: Record<string, string> = {
					"https://leaf.example.com/.well-known/openid-federation": leafEc,
					"https://loop.example.com/.well-known/openid-federation": loopEc,
					"https://int.example.com/.well-known/openid-federation": intEc,
					"https://ta.example.com/.well-known/openid-federation": taEc,
					"https://loop.example.com/federation_fetch?sub=https%3A%2F%2Fleaf.example.com":
						ssLoopLeaf,
					"https://int.example.com/federation_fetch?sub=https%3A%2F%2Fleaf.example.com": ssIntLeaf,
					"https://ta.example.com/federation_fetch?sub=https%3A%2F%2Fint.example.com": ssTaInt,
				};
				const mockFetch = async (url: string | URL | Request) => {
					const body = responses[url.toString()];
					return body
						? new Response(body, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							})
						: new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await resolveTrustChains("https://leaf.example.com" as EntityId, taSet, {
					engine: testEngine,
					httpClient: mockFetch,
				});
				t.equal(result.chains.length, 1);
				t.equal(result.chains[0]?.trustAnchorId, "https://ta.example.com");
				t.true(result.errors.some((e) => e.code === "ERR_LOOP_DETECTED"));
			});
			test("handles untrusted self-signed branch without aborting valid branches", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const intKeys = await generateSigningKey("ES256");
				const untrustedKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const taEc = await rs_signEC("https://ta.example.com", taKeys.privateKey, {
					jwks: { keys: [taKeys.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://ta.example.com/federation_fetch",
							federation_list_endpoint: "https://ta.example.com/federation_fetch",
						},
					},
				});
				const intEc = await rs_signEC("https://int.example.com", intKeys.privateKey, {
					jwks: { keys: [intKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://int.example.com/federation_fetch",
							federation_list_endpoint: "https://int.example.com/federation_fetch",
						},
					},
				});
				const untrustedEc = await rs_signEC(
					"https://untrusted.example.com",
					untrustedKeys.privateKey,
					{
						jwks: { keys: [untrustedKeys.publicKey] },
						metadata: {
							federation_entity: {
								federation_fetch_endpoint: "https://untrusted.example.com/federation_fetch",
								federation_list_endpoint: "https://untrusted.example.com/federation_fetch",
							},
						},
					},
				);
				const leafEc = await rs_signEC("https://leaf.example.com", leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://untrusted.example.com", "https://int.example.com"],
				});
				const ssUntrustedLeaf = await rs_signSS(
					"https://untrusted.example.com",
					"https://leaf.example.com",
					untrustedKeys.privateKey,
					{ jwks: { keys: [leafKeys.publicKey] } },
				);
				const ssIntLeaf = await rs_signSS(
					"https://int.example.com",
					"https://leaf.example.com",
					intKeys.privateKey,
					{ jwks: { keys: [leafKeys.publicKey] } },
				);
				const ssTaInt = await rs_signSS(
					"https://ta.example.com",
					"https://int.example.com",
					taKeys.privateKey,
					{ jwks: { keys: [intKeys.publicKey] } },
				);
				const responses: Record<string, string> = {
					"https://leaf.example.com/.well-known/openid-federation": leafEc,
					"https://untrusted.example.com/.well-known/openid-federation": untrustedEc,
					"https://int.example.com/.well-known/openid-federation": intEc,
					"https://ta.example.com/.well-known/openid-federation": taEc,
					"https://untrusted.example.com/federation_fetch?sub=https%3A%2F%2Fleaf.example.com":
						ssUntrustedLeaf,
					"https://int.example.com/federation_fetch?sub=https%3A%2F%2Fleaf.example.com": ssIntLeaf,
					"https://ta.example.com/federation_fetch?sub=https%3A%2F%2Fint.example.com": ssTaInt,
				};
				const mockFetch = async (url: string | URL | Request) => {
					const body = responses[url.toString()];
					return body
						? new Response(body, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							})
						: new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await resolveTrustChains("https://leaf.example.com" as EntityId, taSet, {
					engine: testEngine,
					httpClient: mockFetch,
				});
				t.equal(result.chains.length, 1);
				t.equal(result.chains[0]?.trustAnchorId, "https://ta.example.com");
				t.true(
					result.errors.some((e) => e.description.includes("not a trust anchor")),
					"expected untrusted branch to be recorded without aborting valid resolution",
				);
			});
			test("exhausts fetch budget when maxTotalFetches: 1", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const taEc = await rs_signEC("https://ta.example.com", taKeys.privateKey, {
					jwks: { keys: [taKeys.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://ta.example.com/federation_fetch",
							federation_list_endpoint: "https://ta.example.com/federation_fetch",
						},
					},
				});
				const leafEc = await rs_signEC("https://leaf.example.com", leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
				});
				const ss = await rs_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
				);
				const mockFetch = async (input: string | URL | Request) => {
					const url = typeof input === "string" ? input : input.toString();
					if (url.includes(".well-known/openid-federation")) {
						if (url.includes("leaf"))
							return new Response(leafEc, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							});
						if (url.includes("ta"))
							return new Response(taEc, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							});
					}
					if (url.includes("federation_fetch"))
						return new Response(ss, {
							status: 200,
							headers: { "Content-Type": "application/entity-statement+jwt" },
						});
					return new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await resolveTrustChains("https://leaf.example.com" as EntityId, taSet, {
					engine: testEngine,
					httpClient: mockFetch,
					maxTotalFetches: 1,
				});
				t.equal(result.chains.length, 0);
				t.true(result.errors.some((e) => e.description.includes("budget")));
			});
			test("exhausts fetch budget on subordinate statement fetch when maxTotalFetches: 2", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const taEc = await rs_signEC("https://ta.example.com", taKeys.privateKey, {
					jwks: { keys: [taKeys.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://ta.example.com/federation_fetch",
							federation_list_endpoint: "https://ta.example.com/federation_fetch",
						},
					},
				});
				const leafEc = await rs_signEC("https://leaf.example.com", leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
				});
				const ss = await rs_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
				);
				const mockFetch = async (input: string | URL | Request) => {
					const url = typeof input === "string" ? input : input.toString();
					if (url.includes(".well-known/openid-federation")) {
						if (url.includes("leaf"))
							return new Response(leafEc, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							});
						if (url.includes("ta"))
							return new Response(taEc, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							});
					}
					if (url.includes("federation_fetch"))
						return new Response(ss, {
							status: 200,
							headers: { "Content-Type": "application/entity-statement+jwt" },
						});
					return new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await resolveTrustChains("https://leaf.example.com" as EntityId, taSet, {
					engine: testEngine,
					httpClient: mockFetch,
					maxTotalFetches: 2,
				});
				t.equal(result.chains.length, 0);
				t.true(result.errors.some((e) => e.description.includes("budget")));
			});
		});
		module("core / resolveTrustChainForAnchor", () => {
			async function setupSimpleFederation() {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const taEc = await rs_signEC("https://ta.example.com", taKeys.privateKey, {
					jwks: { keys: [taKeys.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: "https://ta.example.com/federation_fetch",
							federation_list_endpoint: "https://ta.example.com/federation_fetch",
						},
					},
				});
				const leafEc = await rs_signEC("https://leaf.example.com", leafKeys.privateKey, {
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
					metadata: { federation_entity: { organization_name: "Leaf" } },
				});
				const ss = await rs_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					{ jwks: { keys: [leafKeys.publicKey] } },
				);
				const responses: Record<string, string> = {
					"https://leaf.example.com/.well-known/openid-federation": leafEc,
					"https://ta.example.com/.well-known/openid-federation": taEc,
					"https://ta.example.com/federation_fetch?sub=https%3A%2F%2Fleaf.example.com": ss,
				};
				const mockFetch = async (url: string | URL | Request) => {
					const body = responses[url.toString()];
					return body
						? new Response(body, {
								status: 200,
								headers: { "Content-Type": "application/entity-statement+jwt" },
							})
						: new Response("Not found", { status: 404 });
				};
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				return { taSet, mockFetch };
			}
			test("resolves chain ending at the requested Trust Anchor", async (t) => {
				const { taSet, mockFetch } = await setupSimpleFederation();
				const result = await resolveTrustChainForAnchor(
					"https://leaf.example.com" as EntityId,
					"https://ta.example.com" as EntityId,
					taSet,
					{ engine: testEngine, httpClient: mockFetch },
				);
				t.true(isOk(result));
				if (isOk(result)) {
					t.true(result.value.length >= 2);
				}
			});
			test("errors when the requested TA is not in the pre-trusted set", async (t) => {
				const { taSet, mockFetch } = await setupSimpleFederation();
				const result = await resolveTrustChainForAnchor(
					"https://leaf.example.com" as EntityId,
					"https://other-ta.example.com" as EntityId,
					taSet,
					{ engine: testEngine, httpClient: mockFetch },
				);
				t.true(isErr(result));
			});
			test("errors when no chain to the requested TA can be built", async (t) => {
				const { taSet } = await setupSimpleFederation();
				const noopFetch = async () => new Response("Not found", { status: 404 });
				const result = await resolveTrustChainForAnchor(
					"https://leaf.example.com" as EntityId,
					"https://ta.example.com" as EntityId,
					taSet,
					{ engine: testEngine, httpClient: noopFetch },
				);
				t.true(isErr(result));
			});
		});
	}
};
