import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import { FederationErrorCode, JwtTyp, MediaType } from "../../../../packages/core/src/constants.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import { MemoryCache } from "../../../../packages/core/src/storage/cache.js";
import type { HttpClient, ValidatedTrustChain } from "../../../../packages/core/src/types.js";
import { cacheStorage } from "../../../storage-fixtures.js";
import {
	fixtureCryptoFromRead,
	instrumentSigningEntry,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { trustChainPaths } from "../../fixtures/trust-chain-paths.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("core / configurable trust establishment", () => {
		async function paths() {
			const f = await trustChainPaths({ example: { route: "leaf" } });
			const a = await f.chain(["subject", "a", "anchor"]);
			const b = await f.chain(["subject", "b", "anchor"]);
			const leaf = await f.sign("subject", "subject", {
				authority_hints: [f.ids.a, f.ids.b],
				metadata: { example: { route: "leaf" } },
			});
			a[0] = leaf;
			b[0] = leaf;
			a[1] = await f.sign("a", "subject", { metadata: { example: { route: "a" } } });
			b[1] = await f.sign("b", "subject", { metadata: { example: { route: "b" } } });
			const documents = new Map<string, string>([
				[`${f.ids.subject}/.well-known/openid-federation`, leaf],
				[`${f.ids.anchor}/.well-known/openid-federation`, a[3]!],
				[`${f.ids.a}/.well-known/openid-federation`, f.options.entityConfigurations.get(f.ids.a)!],
				[`${f.ids.b}/.well-known/openid-federation`, f.options.entityConfigurations.get(f.ids.b)!],
				[`${f.ids.a}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, a[1]!],
				[`${f.ids.b}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, b[1]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.a)}`, a[2]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.b)}`, b[2]!],
			]);
			const httpClient: HttpClient = async (input) => {
				const url = new URL(input instanceof Request ? input.url : input.toString());
				url.searchParams.delete("iss");
				const jwt = documents.get(url.toString());
				return new Response(jwt ?? "missing", {
					status: jwt ? 200 : 404,
					headers: { "content-type": MediaType.EntityStatement },
				});
			};
			return { ...f, a, b, options: { ...f.options, httpClient } };
		}
		test("zero fetch budgets accept cached and supplied evidence without transport", async (t) => {
			const f = await paths();
			const cache = new MemoryCache({ clock: f.options.clock });
			t.true(
				(
					await CorePublic.discoverEntity(f.ids.subject, f.anchors, {
						...f.options,
						storage: cacheStorage(cache),
					})
				).ok,
			);
			let requests = 0;
			const options = {
				...f.options,
				maxTotalFetches: 0,
				httpClient: async () => {
					requests++;
					throw new Error("Network access must not occur");
				},
			};
			t.true(
				(
					await CorePublic.discoverEntity(f.ids.subject, f.anchors, {
						...options,
						storage: cacheStorage(cache),
					})
				).ok,
			);
			const supplied = await CorePublic.discoverEntityFromChain(f.ids.subject, f.a, f.anchors, {
				...options,
			});
			t.true(supplied.ok, JSON.stringify(supplied));
			if (supplied.ok) {
				t.true(
					(
						await CorePublic.refreshTrustChain(supplied.value.trustChain, f.anchors, {
							...options,
						})
					).ok,
					"fresh evidence needs no refresh fetch",
				);
				t.false(
					(
						await CorePublic.refreshTrustChain(supplied.value.trustChain, f.anchors, {
							...options,
							forceRefresh: true,
						})
					).ok,
					"forced refresh cannot fetch new evidence with a zero allowance",
				);
			}
			t.true(
				(
					await CorePublic.resolveTrustChainForAnchor(f.ids.subject, f.ids.anchor, f.anchors, {
						...options,
						storage: cacheStorage(cache),
					})
				).ok,
			);
			t.false(
				(
					await CorePublic.discoverEntityFromChain(f.ids.subject, f.a, f.anchors, {
						...options,
						entityConfigurations: new Map(),
					})
				).ok,
				"missing intermediate evidence fails",
			);
			t.false(
				(
					await CorePublic.discoverEntity(f.ids.subject, f.anchors, {
						...options,
					})
				).ok,
			);
			for (const budget of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
				t.false(
					CorePublic.createTrustChainOperation({ engine: testEngine, maxTotalFetches: budget }).ok,
				);
			}
			t.strictEqual(requests, 0);
		});
		test("resolver selection rejects truncated discovery without signing or caching it", async (t) => {
			const f = await paths();
			let selected = 0,
				signed = 0,
				writes = 0;
			const signer = new SigningEntryFixture(f.keys.anchor.privateKey);
			const crypto = fixtureCryptoFromRead(async () => ({
				jwks: { keys: [f.keys.anchor.publicKey] },
				signer: instrumentSigningEntry(
					signer,
					async (...args: [payload: Uint8Array, header: Readonly<Record<string, unknown>>]) => {
						signed++;
						return signer.signJwt(...args);
					},
				),
			}));
			const cache = new MemoryCache({ clock: f.options.clock });
			const originalSet = cache.set.bind(cache);
			cache.set = async (key, value, ttl) => {
				writes++;
				return originalSet(key, value, ttl);
			};
			const config = {
				entityId: f.ids.anchor,
				trustAnchors: f.anchors,
				crypto,
				storage: cacheStorage(cache),
				options: {
					...f.options,
					maxAuthorityHints: 1,
					chainSelection: (chains: ValidatedTrustChain[]) => {
						selected++;
						return chains[0]!;
					},
				},
			};
			const service = new CorePublic.FederationResolverService(config);
			const url = `${f.ids.anchor}/resolve?sub=${f.ids.subject}&trust_anchor=${f.ids.anchor}`;
			const rejected = await service.resolve(new Request(url));
			t.strictEqual(rejected.status, 503);
			t.strictEqual(
				((await rejected.json()) as { error: string }).error,
				FederationErrorCode.TemporarilyUnavailable,
			);
			t.strictEqual(selected, 0);
			t.strictEqual(signed, 0);
			t.strictEqual(writes, 0);
			t.strictEqual(
				(await service.handleRequest(new Request(url))).status,
				404,
				"no successful cached assessment",
			);
			const complete = new CorePublic.FederationResolverService({
				...config,
				options: { ...config.options, maxAuthorityHints: 2 },
			});
			t.strictEqual((await complete.resolve(new Request(url))).status, 200);
			t.strictEqual(selected, 1);
			t.strictEqual(signed, 1);
			const defaultSelection = new CorePublic.FederationResolverService({
				...config,
				options: { ...f.options, maxAuthorityHints: 1 },
			});
			t.strictEqual(
				(await defaultSelection.resolve(new Request(url))).status,
				200,
				"default selection retains valid partial-path behavior",
			);
		});
		test("selection uses validated candidates and protects their evidence", async (t) => {
			const f = await paths();
			const chosen = await CorePublic.discoverEntity(f.ids.subject, f.anchors, {
				...f.options,
				chainSelection: (chains) =>
					chains.find((chain) => chain.resolvedMetadata.example?.route === "b")!,
			});
			t.true(chosen.ok, JSON.stringify(chosen));
			if (!chosen.ok) return;
			t.strictEqual(chosen.value.resolvedMetadata.example?.route, "b");
			const snapshot = JSON.stringify(chosen.value.trustChain);
			for (const strategy of [
				() => {
					throw new Error("host failed");
				},
				() => Promise.reject(new Error("async failed")),
				(chains: ValidatedTrustChain[]) => structuredClone(chains[0]),
				(chains: ValidatedTrustChain[]) => {
					(chains[0]!.resolvedMetadata.example as Record<string, unknown>).route = "forged";
					return chains[0];
				},
			])
				t.false(
					CorePublic.selectTrustChain([chosen.value.trustChain], {
						...f.options,
						chainSelection: strategy as CorePublic.ChainSelectionStrategy,
					}).ok,
				);
			t.strictEqual(JSON.stringify(chosen.value.trustChain), snapshot);
			const supplied = await CorePublic.discoverEntityFromChain(f.ids.subject, f.b, f.anchors, {
				...f.options,
				offline: true,
			});
			t.true(supplied.ok);
			t.false(
				(
					await CorePublic.discoverEntityFromChain(f.ids.a, f.b, f.anchors, {
						...f.options,
					})
				).ok,
			);
			const budget = await CorePublic.discoverEntity(f.ids.subject, f.anchors, {
				...f.options,
				maxTotalFetches: 1,
				chainSelection: CorePublic.longestExpiry,
			});
			t.false(budget.ok);
		});
		test("standalone resolver selects paths and supports local and delegated assessments", async (t) => {
			const f = await paths();
			const service = new CorePublic.FederationResolverService({
				entityId: f.ids.anchor,
				crypto: fixtureCryptoFromRead(async () => ({
					jwks: { keys: [f.keys.anchor.publicKey] },
					signer: new SigningEntryFixture(f.keys.anchor.privateKey),
				})),
				trustAnchors: f.anchors,
				requireAuthForFreshResolution: false,
				options: {
					...f.options,
					chainSelection: (chains) =>
						chains.find((chain) => chain.resolvedMetadata.example?.route === "b")!,
				},
			});
			const source: CorePublic.TrustResolutionSource = {
				kind: "resolver",
				resolver: {
					entityId: f.ids.anchor,
					endpoint: `${f.ids.anchor}/resolve`,
					trust: { kind: "pinned", jwks: { keys: [f.keys.anchor.publicKey] } },
				},
			};
			const options = {
				...f.options,
				trustResolution: source,
				httpClient: async (input: string | URL | Request, init?: RequestInit) =>
					new URL(input instanceof Request ? input.url : input.toString()).pathname === "/resolve"
						? service.handleRequest(createFederationRequest(input, init))
						: f.options.httpClient(input, init),
			};
			const delegated = await CorePublic.assessEntity(f.ids.subject, f.anchors, {
				...options,
				mode: "resolver",
			});
			t.true(delegated.ok, JSON.stringify(delegated));
			if (!delegated.ok) return;
			t.strictEqual(delegated.value.kind, "resolver");
			t.strictEqual(
				delegated.value.resolvedMetadata.example &&
					(delegated.value.resolvedMetadata.example as Record<string, unknown>).route,
				"b",
			);
			t.true(CorePublic.isEntityAssessment(delegated.value));
			t.false(CorePublic.isEntityAssessment(structuredClone(delegated.value)));
			const local = await CorePublic.assessEntity(f.ids.subject, f.anchors, {
				...options,
			});
			t.true(local.ok, JSON.stringify(local));
			if (local.ok) t.strictEqual(local.value.kind, "local");
			t.false(
				(
					await CorePublic.assessEntity(f.ids.subject, f.anchors, {
						...options,
						mode: "resolver",
						chainSelection: CorePublic.shortestChain,
					})
				).ok,
			);
			t.false(
				(
					await CorePublic.assessEntity(f.ids.subject, f.anchors, {
						...options,
						offline: true,
						mode: "resolver",
					})
				).ok,
			);
			const anonymous = new CorePublic.FederationResolverService({
				entityId: f.ids.anchor,
				crypto: fixtureCryptoFromRead(async () => ({
					jwks: { keys: [f.keys.anchor.publicKey] },
					signer: new SigningEntryFixture(f.keys.anchor.privateKey),
				})),
				trustAnchors: f.anchors,
				options: { ...f.options },
			});
			const request = new Request(
				`${f.ids.anchor}/resolve?sub=${encodeURIComponent(f.ids.subject)}&trust_anchor=${encodeURIComponent(f.ids.anchor)}`,
			);
			t.notEqual(
				(await anonymous.handleRequest(request)).status,
				200,
				"anonymous requests cannot trigger discovery by default",
			);
			t.strictEqual((await anonymous.resolve(request)).status, 200);
			t.strictEqual(
				(await anonymous.handleRequest(request)).status,
				200,
				"local resolution populates reusable cache",
			);
		});
		test("refresh, peer paths and issuer evidence honor selection without changing fresh caches", async (t) => {
			const f = await paths();
			let selections = 0;
			const options = {
				...f.options,
				chainSelection: (chains: ValidatedTrustChain[]) => {
					selections++;
					return chains.find(
						(chain) => chain.resolvedMetadata.example?.route === "b",
					) as ValidatedTrustChain;
				},
			};
			const discovery = await CorePublic.discoverEntityFromChain(f.ids.subject, f.a, f.anchors, {
				...f.options,
			});
			if (!discovery.ok) throw new Error(discovery.error.description);
			const fresh = await CorePublic.refreshTrustChain(discovery.value.trustChain, f.anchors, {
				...options,
			});
			t.true(fresh.ok);
			t.strictEqual(selections, 0);
			const refreshed = await CorePublic.refreshTrustChain(discovery.value.trustChain, f.anchors, {
				...options,
				forceRefresh: true,
			});
			t.true(refreshed.ok, JSON.stringify(refreshed));
			if (refreshed.ok) t.strictEqual(refreshed.value.resolvedMetadata.example?.route, "b");
			const peer = await CorePublic.resolveTrustChainForAnchor(
				f.ids.subject,
				f.ids.anchor,
				f.anchors,
				{ ...options },
			);
			t.true(peer.ok);
			if (peer.ok) t.strictEqual(peer.value[1], f.b[1]);
			const type = "https://example.org/accreditation";
			const root = await f.sign("anchor", "anchor", {
				trust_mark_issuers: { [type]: [f.ids.subject] },
			});
			const issuer = await CorePublic.establishTrustMarkIssuerTrust({
				issuer: f.ids.subject,
				trustMarkType: type,
				trustAnchors: f.anchors,
				options: {
					...options,
					httpClient: async (input, init) =>
						String(input) === `${f.ids.anchor}/.well-known/openid-federation`
							? new Response(root, { headers: { "content-type": MediaType.EntityStatement } })
							: f.options.httpClient(input, init),
				},
			});
			t.true(issuer.ok, JSON.stringify(issuer));
			if (issuer.ok) t.strictEqual(issuer.value.statements[1], f.b[1]);
			let fetches = 0;
			const offline = await CorePublic.discoverEntityFromChain(f.ids.subject, f.a, f.anchors, {
				engine: testEngine,
				clock: f.options.clock,
				offline: true,
				httpClient: async () => {
					fetches++;
					throw new Error("must not fetch");
				},
			});
			t.false(offline.ok, "missing intermediate EC cannot trigger offline network access");
			t.strictEqual(fetches, 0);
		});
		test("resolver trust is independent, recipient bound, and never falls back after authentication failure", async (t) => {
			const f = await paths();
			const responder = f.ids.a;
			const payload = {
				iss: responder,
				sub: f.ids.subject,
				iat: 1400,
				exp: 4000,
				trust_chain: f.b,
				metadata: { example: { route: "b" } },
				aud: f.ids.subject,
			};
			const response = await CorePublic.signEntityStatement(
				payload,
				new SigningEntryFixture(f.keys.a.privateKey),
				{ typ: JwtTyp.ResolveResponse },
			);
			let calls = 0;
			const resolution: CorePublic.TrustResolutionSource = {
				kind: "resolver",
				resolver: {
					entityId: responder,
					endpoint: `${responder}/resolve`,
					trust: { kind: "federation", trustAnchors: f.anchors },
					requester: f.ids.subject,
				},
			};
			const options: CorePublic.EntityAssessmentOptions = {
				...f.options,
				mode: "resolver",
				trustResolution: resolution,
				getEndpointAuthentication: (context) => {
					if (context.responder !== responder) return undefined;
					return {
						method: "example_auth",
						audience: responder,
						prepare: () => ({ parameters: { credential: "test" } }),
					};
				},
				httpClient: async (input, init) => {
					if (new URL(String(input)).pathname !== "/resolve")
						return f.options.httpClient(input, init);
					calls++;
					t.strictEqual(init?.method, "POST");
					return new Response(response, { headers: { "content-type": MediaType.ResolveResponse } });
				},
			};
			const accepted = await CorePublic.assessEntity(f.ids.subject, f.anchors, options);
			t.true(accepted.ok, JSON.stringify(accepted));
			t.strictEqual(calls, 1);
			const mismatched = await CorePublic.assessEntity(f.ids.subject, f.anchors, {
				...options,
				trustResolution: {
					kind: "resolver",
					resolver: {
						...resolution.resolver,
						trust: { kind: "pinned", jwks: { keys: [f.keys.a.publicKey] } },
					},
				},
				getEndpointAuthentication: () => ({
					method: "example_auth",
					audience: f.ids.b,
					prepare: () => ({}),
				}),
			});
			t.false(mismatched.ok);
			t.strictEqual(calls, 1, "mismatched credentials never reach transport");
			const forged = await CorePublic.assessEntity(f.ids.subject, f.anchors, {
				...options,
				trustResolution: {
					kind: "resolver",
					resolver: {
						...resolution.resolver,
						trust: { kind: "pinned", jwks: { keys: [f.keys.b.publicKey] } },
					},
				},
			});
			t.false(forged.ok);
		});
		test("delegation remains an assertion and never becomes a locally validated chain", async (t) => {
			const f = await paths();
			const decoded = CorePublic.decodeEntityStatement(f.a[1] as string);
			if (!decoded.ok) throw new Error(decoded.error.description);
			const wrongSignature = await CorePublic.signEntityStatement(
				decoded.value.payload,
				new SigningEntryFixture(f.keys.b.privateKey),
			);
			let chain = [f.a[0] as string, wrongSignature, ...f.a.slice(2)];
			let marks: { trust_mark_type: string; trust_mark: string }[] = [];
			const options: CorePublic.EntityAssessmentOptions = {
				...f.options,
				mode: "resolver",
				trustResolution: {
					kind: "resolver",
					resolver: {
						entityId: f.ids.anchor,
						endpoint: `${f.ids.anchor}/resolve`,
						trust: { kind: "pinned", jwks: { keys: [f.keys.anchor.publicKey] } },
					},
				},
				httpClient: async () =>
					new Response(
						await CorePublic.signEntityStatement(
							{
								iss: f.ids.anchor,
								sub: f.ids.subject,
								iat: 1400,
								exp: 4000,
								trust_chain: chain,
								metadata: { example: {} },
								trust_marks: marks,
							},
							new SigningEntryFixture(f.keys.anchor.privateKey),
							{ typ: JwtTyp.ResolveResponse },
						),
						{ headers: { "content-type": MediaType.ResolveResponse } },
					),
			};
			t.true(
				(await CorePublic.assessEntity(f.ids.subject, f.anchors, options)).ok,
				"an explicitly trusted resolver attests the subject chain",
			);
			t.false(
				(await CorePublic.assessEntity(f.ids.subject, f.anchors, { ...options, mode: "local" })).ok,
				"local mode independently rejects the invalid subject signature",
			);
			chain = f.a;
			const type = "https://example.org/accreditation";
			const delegation = await CorePublic.signEntityStatement(
				{ iss: f.ids.anchor, sub: f.ids.a, trust_mark_type: type, iat: 1000, exp: 1600 },
				new SigningEntryFixture(f.keys.anchor.privateKey),
				{ typ: JwtTyp.TrustMarkDelegation },
			);
			const mark = await CorePublic.signEntityStatement(
				{
					iss: f.ids.a,
					sub: f.ids.subject,
					trust_mark_type: type,
					iat: 1000,
					exp: 4500,
					delegation,
				},
				new SigningEntryFixture(f.keys.a.privateKey),
				{ typ: JwtTyp.TrustMark },
			);
			marks = [{ trust_mark_type: type, trust_mark: mark }];
			const assessed = await CorePublic.assessEntity(f.ids.subject, f.anchors, options);
			t.true(assessed.ok, JSON.stringify(assessed));
			if (assessed.ok) {
				t.strictEqual(assessed.value.expiresAt, 1600, "included delegation caps assessment reuse");
				t.strictEqual(assessed.value.kind, "resolver");
			}
		});
		test("resolver assessment binds response identity, anchors, audience and lifetime", async (t) => {
			const f = await paths();
			const base = {
				iss: f.ids.anchor,
				sub: f.ids.subject,
				iat: 1400.5,
				exp: 4000.5,
				trust_chain: f.a,
				metadata: { example: {} },
			};
			let response = await CorePublic.signEntityStatement(
				base,
				new SigningEntryFixture(f.keys.anchor.privateKey),
				{ typ: JwtTyp.ResolveResponse },
			);
			const options: CorePublic.EntityAssessmentOptions = {
				...f.options,
				mode: "resolver",
				trustResolution: {
					kind: "resolver",
					resolver: {
						entityId: f.ids.anchor,
						endpoint: `${f.ids.anchor}/resolve`,
						trust: { kind: "pinned", jwks: { keys: [f.keys.anchor.publicKey] } },
					},
				},
				httpClient: async () =>
					new Response(response, { headers: { "content-type": MediaType.ResolveResponse } }),
			};
			t.true(
				(await CorePublic.assessEntity(f.ids.subject, f.anchors, options)).ok,
				"fractional NumericDates are permitted",
			);
			for (const patch of [
				{ iss: f.ids.a },
				{ sub: f.ids.a },
				{ aud: f.ids.a },
				{ iat: 1600 },
				{ exp: 1400 },
				{ trust_chain: [] },
				{ trust_chain: [f.a[0]] },
				{ trust_chain: [f.a[0], f.a[2]] },
			]) {
				response = await CorePublic.signEntityStatement(
					{ ...base, ...patch },
					new SigningEntryFixture(f.keys.anchor.privateKey),
					{ typ: JwtTyp.ResolveResponse },
				);
				t.false(
					(await CorePublic.assessEntity(f.ids.subject, f.anchors, options)).ok,
					JSON.stringify(patch),
				);
			}
		});
	});
};
