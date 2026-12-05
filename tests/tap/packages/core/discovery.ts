import type QUnit from "qunit";
import { InternalErrorCode, JwtTyp, MediaType } from "../../../../packages/core/src/constants.js";
import type { SignEntityStatementOptions } from "../../../../packages/core/src/index.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import {
	decodeEntityConfiguration,
	decodeEntityStatement,
} from "../../../../packages/core/src/jose/verify.js";
import { MemoryCache } from "../../../../packages/core/src/storage/cache.js";
import { resolveTrustChains } from "../../../../packages/core/src/trust-chain/resolve.js";
import { validateTrustChain } from "../../../../packages/core/src/trust-chain/validate.js";
import type { HttpClient } from "../../../../packages/core/src/types.js";
import { entityId } from "../../../../packages/core/src/types.js";
import { cacheStorage, collectionOptions } from "../../../storage-fixtures.js";
import {
	type CollectionGraphEdge,
	createCollectionFederation,
} from "../../fixtures/collection-federation.js";
import { OP_ID } from "../../fixtures/index.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("core / authority hints validation", () => {
		for (const hints of [
			undefined,
			[],
			["https://superior.example"],
			["https://a.example", "https://b.example"],
		]) {
			const label = hints === undefined ? "omitted" : `${hints.length} hints`;
			test(`validates authority_hints consistently (${label})`, async (t) => {
				const { publicKey, privateKey } = await generateSigningKey("ES256");
				const id = entityId("https://anchor.example");
				const jwks = { keys: [publicKey] };
				const payload = {
					iss: id,
					sub: id,
					iat: 1000,
					exp: 5000,
					jwks,
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${id}/fetch`,
							federation_list_endpoint: `${id}/list`,
						},
					},
					...(hints === undefined ? {} : { authority_hints: hints }),
				};
				const accepted = hints === undefined || hints.length > 0;
				for (const schema of [
					CorePublic.EntityConfigurationSchema,
					CorePublic.EntityStatementPayloadSchema,
				]) {
					const parsed = schema.safeParse(payload);
					t.equal(parsed.success, accepted);
					if (!parsed.success)
						t.true(parsed.error.issues.some((issue) => issue.path[0] === "authority_hints"));
				}
				const jwt = await signEntityStatement(payload, new SigningEntryFixture(privateKey));
				for (const result of [
					CorePublic.validateEntityStatementClaims(payload, { kind: "entity-configuration" }),
					decodeEntityConfiguration(jwt),
				]) {
					t.equal(result.ok, accepted);
					if (!result.ok) {
						t.equal(result.error.code, InternalErrorCode.TrustChainInvalid);
						t.true(result.error.description.includes("authority_hints"));
					}
				}
				const decoded = decodeEntityStatement(jwt);
				t.true(decoded.ok, "raw decoding remains available for inspection");
				if (decoded.ok) t.deepEqual(decoded.value.payload.authority_hints, hints);
				const chain = await validateTrustChain(
					[jwt],
					CorePublic.createTrustAnchorSet([{ entityId: id, jwks }]),
					{ engine: testEngine, clock: { now: () => 1500 }, verboseErrors: true },
				);
				t.equal(chain.valid, accepted);
				if (!accepted) {
					t.true(chain.errors.some((error) => error.field === "authority_hints"));
					t.throws(
						() =>
							CorePublic.buildEntityConfigurationPayload({
								entityId: id,
								jwks,
								metadata: payload.metadata,
								authorityHints: hints,
								issuedAt: 1000,
							}),
						/authority_hints must not be empty/,
					);
				}
			});
		}
	});
	module("core / authenticated resolution", () => {
		const clock = { now: () => 1500 };
		const edges = [
			{ issuer: "ta", subject: "middle" },
			{ issuer: "middle", subject: "leaf" },
		];
		for (const position of ["supplied", "leaf", "middle", "ta"] as const)
			test(`rejects invalid ${position} ECs before following their hints or endpoints`, async (t) => {
				const graph = await createCollectionFederation({ edges });
				const name = position === "supplied" ? "leaf" : position;
				const decoded = decodeEntityStatement(graph.configurations.get(name)!);
				if (!decoded.ok) throw new Error(decoded.error.description);
				const original = decoded.value.payload;
				const other = name === "ta" ? "leaf" : "ta";
				const cases: {
					name: string;
					payload?: Record<string, unknown>;
					options?: SignEntityStatementOptions;
					wrongKey?: boolean;
				}[] = [
					{ name: "wrong identity", payload: { iss: graph.id(other), sub: graph.id(other) } },
					{ name: "subordinate statement", payload: { iss: graph.id(other) } },
					{ name: "wrong signature", wrongKey: true },
					{ name: "expired", payload: { exp: 1400 } },
					{ name: "future", payload: { iat: 1600 } },
					{ name: "wrong type", options: { typ: JwtTyp.TrustMark } },
					{ name: "missing keys", payload: { jwks: null } },
					{ name: "malformed metadata", payload: { metadata: "bad" } },
					{ name: "critical claim", payload: { crit: ["unknown_claim"], unknown_claim: true } },
					{ name: "registration audience", payload: { aud: graph.id(other) } },
					{ name: "trust chain header", options: { extraHeaders: { trust_chain: [] } } },
					{ name: "peer trust chain header", options: { extraHeaders: { peer_trust_chain: [] } } },
				];
				for (const invalid of cases) {
					graph.requests.length = 0;
					const key = graph.keys.get(invalid.wrongKey ? other : name)!.privateKey;
					const jwt = await signEntityStatement(
						{ ...original, ...invalid.payload },
						new SigningEntryFixture({ ...key, kid: graph.keys.get(name)!.publicKey.kid }),
						invalid.options,
					);
					if (position !== "supplied")
						graph.routes.set(
							`${graph.id(name)}/.well-known/openid-federation`,
							() => new Response(jwt, { headers: { "content-type": MediaType.EntityStatement } }),
						);
					const result = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
						clock,
						clockSkewSeconds: 0,
						httpClient: graph.httpClient,
						...(position === "supplied"
							? { engine: testEngine, entityConfigurationJwt: jwt }
							: { engine: testEngine }),
					});
					t.equal(result.chains.length, 0, invalid.name);
					t.true(
						result.errors.some(
							(error) =>
								error.description.includes("Invalid EC") ||
								error.description.includes("identity mismatch"),
						),
						invalid.name,
					);
					t.notOk(result.incomplete, invalid.name);
					t.equal(
						graph.requests.length,
						position === "supplied" ? 0 : position === "leaf" ? 1 : position === "middle" ? 2 : 4,
						invalid.name,
					);
					t.false(
						graph.requests.some((url) => url.startsWith(`${graph.id(name)}/fetch`)),
						invalid.name,
					);
				}
			});
		test("does not fetch a statement from an intermediate without superiors", async (t) => {
			const graph = await createCollectionFederation({ edges });
			const parsed = decodeEntityStatement(graph.configurations.get("middle")!);
			if (!parsed.ok) throw new Error(parsed.error.description);
			const { authority_hints: _hints, ...payload } = parsed.value.payload;
			const jwt = await signEntityStatement(
				payload,
				new SigningEntryFixture(graph.keys.get("middle")!.privateKey),
			);
			graph.routes.set(
				`${graph.id("middle")}/.well-known/openid-federation`,
				() => new Response(jwt, { headers: { "content-type": MediaType.EntityStatement } }),
			);
			const result = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				clock,
				httpClient: graph.httpClient,
			});
			t.equal(result.chains.length, 0);
			t.equal(graph.requests.length, 2);
			t.true(result.errors.some((error) => error.description.includes("no authority_hints")));
		});
		test("shares invalid ECs within a call, retries later, and preserves valid sibling paths", async (t) => {
			const graph = await createCollectionFederation({
				edges: [
					{ issuer: "ta", subject: "shared" },
					{ issuer: "shared", subject: "a" },
					{ issuer: "shared", subject: "b" },
					{ issuer: "a", subject: "leaf" },
					{ issuer: "b", subject: "leaf" },
					{ issuer: "ta", subject: "leaf" },
				],
			});
			const route = `${graph.id("shared")}/.well-known/openid-federation`;
			const original = graph.routes.get(route)!;
			const parsed = decodeEntityStatement(graph.configurations.get("shared")!);
			if (!parsed.ok) throw new Error(parsed.error.description);
			const expired = await signEntityStatement(
				{ ...parsed.value.payload, exp: 1400 },
				new SigningEntryFixture(graph.keys.get("shared")!.privateKey),
			);
			graph.routes.set(
				route,
				() => new Response(expired, { headers: { "content-type": MediaType.EntityStatement } }),
			);
			const first = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				clock,
				httpClient: graph.httpClient,
			});
			t.equal(first.chains.length, 1);
			t.equal(graph.requests.filter((url) => url === route).length, 1);
			t.false(first.chains[0]!.entityConfigurations?.has(graph.id("shared")));
			graph.routes.set(route, original);
			const second = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				clock,
				httpClient: graph.httpClient,
			});
			t.equal(second.chains.length, 3);
			t.equal(graph.requests.filter((url) => url === route).length, 2);
		});
		test("rechecks shared EC expiry before following it on a later branch", async (t) => {
			const graph = await createCollectionFederation({
				edges: [
					{ issuer: "ta", subject: "shared" },
					{ issuer: "shared", subject: "a" },
					{ issuer: "shared", subject: "b" },
					{ issuer: "a", subject: "leaf" },
					{ issuer: "b", subject: "leaf" },
				],
			});
			const parsed = decodeEntityStatement(graph.configurations.get("shared")!);
			if (!parsed.ok) throw new Error(parsed.error.description);
			const jwt = await signEntityStatement(
				{ ...parsed.value.payload, exp: 1800 },
				new SigningEntryFixture(graph.keys.get("shared")!.privateKey),
			);
			const route = `${graph.id("shared")}/.well-known/openid-federation`;
			graph.routes.set(
				route,
				() => new Response(jwt, { headers: { "content-type": MediaType.EntityStatement } }),
			);
			let now = 1500;
			let releaseB: () => void = () => {};
			const firstShared = new Promise<void>((resolve) => {
				releaseB = resolve;
			});
			const httpClient: HttpClient = async (input, init) => {
				const url = new URL(String(input));
				if (url.origin === graph.id("b") && url.pathname === "/fetch") await firstShared;
				const response = await graph.httpClient(input, init);
				if (url.origin === graph.id("shared") && url.pathname === "/fetch") {
					now = 2000;
					releaseB();
				}
				return response;
			};
			const result = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				clock: { now: () => now },
				clockSkewSeconds: 0,
				httpClient,
			});
			t.equal(result.chains.length, 1);
			t.true(result.errors.some((error) => error.code === InternalErrorCode.Expired));
			t.equal(graph.requests.filter((url) => url === route).length, 1);
			t.equal(
				graph.requests.filter((url) => url.startsWith(`${graph.id("shared")}/fetch`)).length,
				1,
			);
		});
		test("restricts registration exceptions to a supplied request with the expected audience", async (t) => {
			const graph = await createCollectionFederation({
				edges: [{ issuer: "ta", subject: "leaf" }],
			});
			const parsed = decodeEntityStatement(graph.configurations.get("leaf")!);
			if (!parsed.ok) throw new Error(parsed.error.description);
			const request = await signEntityStatement(
				{ ...parsed.value.payload, aud: OP_ID },
				new SigningEntryFixture(graph.keys.get("leaf")!.privateKey),
				{ extraHeaders: { trust_chain: [graph.configurations.get("leaf")!] } },
			);
			const options = { clock, httpClient: graph.httpClient };
			for (const extra of [
				{ entityConfigurationJwt: request },
				{ entityConfigurationJwt: request, explicitRegistrationAudience: graph.id("ta") },
				{
					entityConfigurationJwt: graph.configurations.get("leaf")!,
					explicitRegistrationAudience: OP_ID,
				},
				{ explicitRegistrationAudience: OP_ID },
			]) {
				const result = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
					engine: testEngine,
					...options,
					...extra,
				});
				t.equal(result.chains.length, 0);
				t.true(result.errors.length > 0);
				t.equal(graph.requests.length, 0);
			}
			const valid = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				...options,
				entityConfigurationJwt: request,
				explicitRegistrationAudience: OP_ID,
			});
			t.equal(valid.chains.length, 1, JSON.stringify(valid.errors));
			t.equal(valid.chains[0]?.statements[0], request);
			const anchor = decodeEntityStatement(graph.configurations.get("ta")!);
			if (!anchor.ok) throw new Error(anchor.error.description);
			const anchorWithAudience = await signEntityStatement(
				{ ...anchor.value.payload, aud: OP_ID },
				new SigningEntryFixture(graph.keys.get("ta")!.privateKey),
			);
			graph.routes.set(
				`${graph.id("ta")}/.well-known/openid-federation`,
				() =>
					new Response(anchorWithAudience, {
						headers: { "content-type": MediaType.EntityStatement },
					}),
			);
			graph.requests.length = 0;
			const invalid = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				...options,
				entityConfigurationJwt: request,
				explicitRegistrationAudience: OP_ID,
			});
			t.equal(invalid.chains.length, 0);
			t.equal(
				graph.requests.length,
				1,
				"fetched EC cannot inherit the starting request's audience exception",
			);
		});
	});
	module("core / resolution sharing", () => {
		const clock = { now: () => 1500 };
		const converging = [
			{ issuer: "ta", subject: "shared" },
			{ issuer: "shared", subject: "a" },
			{ issuer: "shared", subject: "b" },
			{ issuer: "a", subject: "leaf" },
			{ issuer: "b", subject: "leaf" },
		];
		test("fetches duplicate hints once and preserves distinct converging paths", async (t) => {
			for (const duplicate of [true, false])
				for (const concurrent of [1, 6])
					for (const cached of [false, true]) {
						const graph = await createCollectionFederation({
							edges: duplicate
								? [
										{ issuer: "ta", subject: "leaf" },
										{ issuer: "ta", subject: "leaf" },
									]
								: converging,
						});
						const count = duplicate ? 3 : 10;
						const options = {
							clock,
							httpClient: graph.httpClient,
							maxConcurrentFetches: concurrent,
							maxTotalFetches: count,
							...(cached ? { storage: cacheStorage(new MemoryCache({ clock })) } : {}),
						};
						const result = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
							...options,
							engine: testEngine,
						});
						t.notOk(result.incomplete, JSON.stringify(result.errors));
						t.equal(result.chains.length, duplicate ? 1 : 2);
						t.equal(graph.requests.length, count);
						t.equal(new Set(graph.requests).size, count);
						t.equal(
							new Set(result.chains.map((c) => JSON.stringify(c.statements))).size,
							result.chains.length,
						);
						for (const chain of result.chains)
							t.true(
								(
									await validateTrustChain(chain.statements, graph.trustAnchors, {
										engine: testEngine,
										...options,
										entityConfigurations: chain.entityConfigurations,
										httpClient: async () => {
											throw new Error("Resolved ECs must be reused");
										},
									})
								).valid,
							);
					}
		});
		test("warm cache and supplied subject statements consume no network budget", async (t) => {
			const graph = await createCollectionFederation({ edges: converging });
			const cache = new MemoryCache({ clock });
			const options = { clock, storage: cacheStorage(cache), httpClient: graph.httpClient };
			t.equal(
				(
					await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
						...options,
						engine: testEngine,
					})
				).chains.length,
				2,
			);
			graph.requests.length = 0;
			const cached = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				...options,
				maxTotalFetches: 0,
			});
			t.equal(cached.chains.length, 2);
			t.notOk(cached.incomplete);
			t.equal(graph.requests.length, 0);
			const original = await cache.get<string>(
				await CorePublic.ecCacheKey(graph.id("leaf"), testEngine),
			);
			const decoded = CorePublic.decodeEntityStatement(graph.configurations.get("leaf")!);
			if (!decoded.ok) throw new Error("Invalid test EC");
			const supplied = await signEntityStatement(
				{ ...decoded.value.payload, authority_hints: [graph.id("a")] },
				new SigningEntryFixture(graph.keys.get("leaf")!.privateKey),
			);
			const result = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				...options,
				entityConfigurationJwt: supplied,
				maxTotalFetches: 0,
			});
			t.equal(result.chains.length, 1);
			t.equal(result.chains[0]?.statements[0], supplied);
			t.equal(
				await cache.get<string>(await CorePublic.ecCacheKey(graph.id("leaf"), testEngine)),
				original,
			);
			t.equal(graph.requests.length, 0);
		});
		test("failed retrievals are shared within a call and retried by a later call", async (t) => {
			const graph = await createCollectionFederation({ edges: converging });
			let failing = true,
				attempts = 0;
			const httpClient: HttpClient = async (url, init) => {
				if (String(url) === `${graph.id("shared")}/.well-known/openid-federation`) {
					attempts++;
					if (failing) throw new Error("shared unavailable");
				}
				return graph.httpClient(url, init);
			};
			const first = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				clock,
				httpClient,
			});
			t.equal(attempts, 1);
			t.equal(first.chains.length, 0);
			t.true(first.errors.some((e) => e.description === "shared unavailable"));
			failing = false;
			const second = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				clock,
				httpClient,
			});
			t.equal(attempts, 2);
			t.equal(second.chains.length, 2);
			let network = 0;
			const bounded = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				clock,
				maxTotalFetches: 2,
				httpClient: async (url, init) => {
					network++;
					if (String(url) !== `${graph.id("leaf")}/.well-known/openid-federation`)
						throw new Error("unavailable");
					return graph.httpClient(url, init);
				},
			});
			t.equal(network, 2);
			t.true(bounded.incomplete);
			t.true(
				bounded.errors.some(
					(e) =>
						e.code === InternalErrorCode.TrustChainInvalid &&
						e.description === "Fetch budget exhausted",
				),
			);
		});
		test("keeps exact identities, subject filters and branch-local loop detection", async (t) => {
			const graph = await createCollectionFederation({
				edges: [...converging, { issuer: "a", subject: "shared" }],
				ids: { a: "https://org.example/a", b: "https://org.example/b" },
			});
			const seen: string[] = [];
			const result = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				clock,
				httpClient: graph.httpClient,
				authorityHintFilter: (hint, subject) => {
					seen.push(`${subject}|${hint.href}`);
					return !(subject === graph.id("b") && hint.href === new URL(graph.id("shared")).href);
				},
			});
			t.equal(result.chains.length, 1);
			t.true(result.errors.some((e) => e.code === InternalErrorCode.LoopDetected));
			t.true(seen.includes(`${graph.id("a")}|${new URL(graph.id("shared")).href}`));
			t.true(seen.includes(`${graph.id("b")}|${new URL(graph.id("shared")).href}`));
			t.true(
				(
					await validateTrustChain(result.chains[0]!.statements, graph.trustAnchors, {
						engine: testEngine,
						clock,
						entityConfigurations: result.chains[0]!.entityConfigurations,
					})
				).valid,
			);
			t.equal(new Set(graph.requests).size, graph.requests.length);
		});
		test("retains the raw hint cap before deduplication", async (t) => {
			const graph = await createCollectionFederation({
				edges: [
					{ issuer: "ta", subject: "leaf" },
					{ issuer: "ta", subject: "leaf" },
				],
			});
			let filtered = 0;
			const result = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				clock,
				httpClient: graph.httpClient,
				maxAuthorityHints: 1,
				authorityHintFilter: () => {
					filtered++;
					return true;
				},
			});
			t.equal(result.chains.length, 1);
			t.true(result.incomplete);
			t.equal(filtered, 1);
		});
		test("enforces exact traversal boundaries independently of the network budget", async (t) => {
			const graph = await createCollectionFederation({
				edges: [
					{ issuer: "ta", subject: "a" },
					{ issuer: "a", subject: "leaf" },
				],
			});
			const cache = new MemoryCache({ clock });
			const options = { clock, storage: cacheStorage(cache), httpClient: graph.httpClient };
			await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				...options,
				engine: testEngine,
			});
			graph.requests.length = 0;
			for (const maxResolutionSteps of [1, 2]) {
				const result = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
					engine: testEngine,
					...options,
					maxTotalFetches: 0,
					maxResolutionSteps,
				});
				t.equal(result.chains.length, maxResolutionSteps === 2 ? 1 : 0);
				t.equal(result.incomplete === true, maxResolutionSteps === 1);
				t.equal(
					result.errors.filter((e) => e.description.includes("resolution steps")).length,
					maxResolutionSteps === 1 ? 1 : 0,
				);
			}
			t.equal(graph.requests.length, 0);
			for (const value of [0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
				await t.rejects(
					resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
						engine: testEngine,
						...options,
						maxResolutionSteps: value,
					}),
					/maxResolutionSteps must be a positive safe integer/,
				);
				t.throws(
					() =>
						new CorePublic.EntityCollectionService({
							trustAnchors: graph.trustAnchors,
							options: collectionOptions({ engine: testEngine, maxResolutionSteps: value }),
						}),
				);
			}
			t.equal(CorePublic.DEFAULT_MAX_RESOLUTION_STEPS, 1000);
		});
		test("bounds layered path enumeration and preserves admitted candidates", async (t) => {
			const edges: CollectionGraphEdge[] = [];
			let previous = ["leaf"];
			for (let depth = 0; depth < 7; depth++) {
				const next = [0, 1, 2].map((i) => `layer${depth}-${i}`);
				for (const subject of previous) for (const issuer of next) edges.push({ issuer, subject });
				previous = next;
			}
			for (const subject of previous) edges.push({ issuer: "ta", subject });
			const graph = await createCollectionFederation({ edges });
			const result = await resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
				engine: testEngine,
				clock,
				httpClient: graph.httpClient,
				maxTotalFetches: 1000,
			});
			t.true(result.incomplete);
			t.equal(result.errors.filter((e) => e.description.includes("resolution steps")).length, 1);
			t.true(result.chains.length < 2187);
			t.equal(new Set(graph.requests).size, graph.requests.length);
			const simple = await createCollectionFederation({
				edges: [
					{ issuer: "ta", subject: "leaf" },
					{ issuer: "a", subject: "leaf" },
					{ issuer: "ta", subject: "a" },
				],
			});
			const partial = await resolveTrustChains(simple.id("leaf"), simple.trustAnchors, {
				engine: testEngine,
				clock,
				httpClient: simple.httpClient,
				maxResolutionSteps: 1,
			});
			t.true(partial.incomplete);
			t.equal(partial.chains.length, 1);
			t.true(
				(
					await validateTrustChain(partial.chains[0]!.statements, simple.trustAnchors, {
						engine: testEngine,
						clock,
					})
				).valid,
			);
		});
		test("cancels pending shared requests and queued work without exceeding concurrency", async (t) => {
			for (const maxConcurrentFetches of [1, 2]) {
				const graph = await createCollectionFederation({ edges: converging });
				const controller = new AbortController();
				let active = 0,
					peak = 0,
					started = 0;
				let enter!: () => void;
				const entered = new Promise<void>((resolve) => {
					enter = resolve;
				});
				const httpClient: HttpClient = async (url, init) => {
					active++;
					peak = Math.max(peak, active);
					started++;
					try {
						if (String(url) === `${graph.id("shared")}/.well-known/openid-federation`) {
							enter();
							await new Promise<void>((_, reject) => {
								const abort = () => reject(new DOMException("aborted", "AbortError"));
								init?.signal?.addEventListener("abort", abort, { once: true });
								if (init?.signal?.aborted) abort();
							});
						}
						return await graph.httpClient(url, init);
					} finally {
						active--;
					}
				};
				const pending = resolveTrustChains(graph.id("leaf"), graph.trustAnchors, {
					engine: testEngine,
					clock,
					httpClient,
					signal: controller.signal,
					maxConcurrentFetches,
				});
				await entered;
				controller.abort();
				const atAbort = started;
				const result = await pending;
				t.true(result.incomplete);
				t.equal(result.chains.length, 0);
				t.true(result.errors.some((e) => e.code === InternalErrorCode.Timeout));
				t.equal(started, atAbort);
				t.equal(active, 0);
				t.true(peak <= maxConcurrentFetches);
			}
		});
		test("collection retains its snapshot when required issuer resolution hits the work limit", async (t) => {
			const graph = await createCollectionFederation({
				edges: [
					{ issuer: "ta", subject: "a" },
					{ issuer: "a", subject: "issuer" },
					{ issuer: "ta", subject: "leaf" },
				],
				marked: true,
			});
			const leaf = CorePublic.decodeEntityConfiguration(graph.configurations.get("leaf")!);
			if (!leaf.ok) throw new Error("Invalid fixture");
			let marked = false;
			const service = new CorePublic.EntityCollectionService({
				trustAnchors: graph.trustAnchors,
				options: collectionOptions({
					engine: testEngine,
					clock,
					httpClient: graph.httpClient,
					maxResolutionSteps: 1,
				}),
				collector: async () =>
					CorePublic.ok([
						{
							entity: CorePublic.EntityCollectionEntitySchema.parse({
								entity_id: graph.id("leaf"),
								...(marked ? { trust_marks: leaf.value.payload.trust_marks } : {}),
							}),
							expiresAt: 4000,
						},
					]),
			});
			t.true((await service.refresh(graph.id("ta"))).ok);
			const previous = await service.store.current(graph.id("ta"));
			t.ok(previous);
			marked = true;
			t.false((await service.refresh(graph.id("ta"))).ok);
			t.deepEqual(await service.store.current(graph.id("ta")), previous);
		});
	});
};
