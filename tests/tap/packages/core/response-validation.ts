import type QUnit from "qunit";
import { JwtTyp, MediaType } from "../../../../packages/core/src/constants.js";
import { ok } from "../../../../packages/core/src/errors.js";
import {
	selectHistoricalVerificationKey,
	verifyHistoricalKeysResponse,
} from "../../../../packages/core/src/federation-api/historical-keys.js";
import { verifyResolveResponse } from "../../../../packages/core/src/federation-api/resolve.js";
import { fetchListSubordinates } from "../../../../packages/core/src/federation-api/subordinate-listing.js";
import { verifyTrustMarkStatusResponse } from "../../../../packages/core/src/federation-api/trust-mark-status.js";
import { requireMethod, requireMethods } from "../../../../packages/core/src/http.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { decodeEntityStatement } from "../../../../packages/core/src/jose/verify.js";
import { resolveEntityKeys } from "../../../../packages/core/src/jwks/resolve.js";
import { verifySignedJwkSet } from "../../../../packages/core/src/jwks/signed-jwk-set.js";
import type { JWK } from "../../../../packages/core/src/schemas/jwk.js";
import {
	ecCacheKey,
	esCacheKey,
	MemoryCache,
} from "../../../../packages/core/src/storage/cache.js";
import { compareTrustAnchorKeys } from "../../../../packages/core/src/trust-chain/anchor-keys.js";
import {
	fetchEntityConfiguration,
	fetchSubordinateStatement,
} from "../../../../packages/core/src/trust-chain/fetch.js";
import { validateTrustChain } from "../../../../packages/core/src/trust-chain/validate.js";
import { fetchTrustMarkStatus } from "../../../../packages/core/src/trust-marks/index.js";
import { validateTrustMark } from "../../../../packages/core/src/trust-marks/validate.js";
import type { HttpClient } from "../../../../packages/core/src/types.js";
import { entityId } from "../../../../packages/core/src/types.js";
import { cacheStorage } from "../../../storage-fixtures.js";
import { createMockFederation } from "../../fixtures/index.js";
import { signProtocolFixture } from "../../fixtures/protocol-jwt.js";
import {
	FixtureCrypto,
	fixtureSigner,
	generateSigningKey,
	SigningEntryFixture,
	signingKeyFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("core / contextual response validation and received keys", () => {
		const issuer = "https://issuer.example";
		const subject = "https://subject.example";
		async function signed(payload: Record<string, unknown>, typ: string) {
			const pair = await generateSigningKey();
			const jwt = await signEntityStatement(payload, new SigningEntryFixture(pair.privateKey), {
				typ,
			});
			return { jwt, keys: { keys: [pair.publicKey] }, pair };
		}
		test("status responses bind issuer and exact submitted token while permitting extension statuses and NumericDates", async (t) => {
			for (const iat of [-0.5, 1500.5]) {
				const f = await signed(
					{ iss: issuer, iat, trust_mark: "submitted.jwt.bytes", status: "suspended" },
					JwtTyp.TrustMarkStatusResponse,
				);
				const options = { expectedIssuer: issuer, expectedTrustMark: "submitted.jwt.bytes" };
				t.true(
					(await verifyTrustMarkStatusResponse(f.jwt, f.keys, { ...options, engine: testEngine }))
						.ok,
				);
				for (const wrong of [
					{ ...options, expectedIssuer: subject },
					{ ...options, expectedTrustMark: "other.jwt.bytes" },
				]) {
					const result = await verifyTrustMarkStatusResponse(f.jwt, f.keys, {
						...wrong,
						engine: testEngine,
					});
					t.false(result.ok);
					if (!result.ok) t.true(result.error.description.includes("does not match"));
				}
			}
			for (const payload of [
				{ iss: issuer, iat: 1, status: "active" },
				{ iss: issuer, iat: "1", status: "active", trust_mark: "submitted.jwt.bytes" },
			]) {
				const f = await signed(payload, JwtTyp.TrustMarkStatusResponse);
				t.false(
					(
						await verifyTrustMarkStatusResponse(f.jwt, f.keys, {
							engine: testEngine,
							expectedIssuer: issuer,
							expectedTrustMark: "submitted.jwt.bytes",
						})
					).ok,
				);
			}
		});
		test("signed key and Resolve responses reject a different identity even with the same trusted signing key", async (t) => {
			const now = Math.floor(Date.now() / 1000);
			const pair = await generateSigningKey();
			const keys = { keys: [pair.publicKey] };
			const signer = new SigningEntryFixture(pair.privateKey);
			const jwksJwt = await signEntityStatement(
				{ iss: issuer, sub: subject, keys: keys.keys },
				signer,
				{ typ: JwtTyp.JwkSet },
			);
			for (const [expectedIssuer, expectedOwner, valid] of [
				[issuer, subject, true],
				[subject, subject, false],
				[issuer, issuer, false],
			] as const) {
				t.equal(
					(
						await verifySignedJwkSet(jwksJwt, keys, {
							engine: testEngine,
							expectedIssuer,
							expectedOwner,
						})
					).ok,
					valid,
				);
			}
			const history = await signEntityStatement(
				{ iss: issuer, iat: now, keys: [{ ...pair.publicKey, exp: now - 1 }] },
				signer,
				{ typ: JwtTyp.JwkSet },
			);
			t.true(
				(
					await verifyHistoricalKeysResponse(history, keys, {
						engine: testEngine,
						expectedIssuer: issuer,
					})
				).ok,
			);
			t.false(
				(
					await verifyHistoricalKeysResponse(history, keys, {
						engine: testEngine,
						expectedIssuer: subject,
					})
				).ok,
			);
			const resolve = await signEntityStatement(
				{
					iss: issuer,
					sub: subject,
					iat: now,
					exp: now + 300,
					metadata: { federation_entity: {} },
					trust_chain: ["evidence"],
				},
				signer,
				{ typ: JwtTyp.ResolveResponse },
			);
			t.true(
				(
					await verifyResolveResponse(resolve, keys, {
						engine: testEngine,
						expectedIssuer: issuer,
						expectedSubject: subject,
					})
				).ok,
			);
			t.false(
				(
					await verifyResolveResponse(resolve, keys, {
						engine: testEngine,
						expectedIssuer: subject,
						expectedSubject: subject,
					})
				).ok,
			);
			t.false(
				(
					await verifyResolveResponse(resolve, keys, {
						engine: testEngine,
						expectedIssuer: issuer,
						expectedSubject: issuer,
					})
				).ok,
			);
		});
		test("missing runtime expectations fail without throwing or performing HTTP requests", async (t) => {
			const options = undefined as unknown as Parameters<typeof verifyResolveResponse>[2];
			t.false((await verifyResolveResponse("bad", { keys: [] }, options)).ok);
			t.false(
				(
					await validateTrustMark(
						"bad",
						{},
						{ keys: [] },
						undefined as unknown as Parameters<typeof validateTrustMark>[3],
					)
				).ok,
			);
			let calls = 0;
			t.false(
				(
					await fetchTrustMarkStatus(
						"https://issuer.example/status",
						"mark",
						{ keys: [] },
						{
							engine: testEngine,
							expectedIssuer: "",
							httpClient: async () => {
								calls++;
								throw new Error("unexpected");
							},
						},
					)
				).ok,
			);
			t.equal(calls, 0);
		});
		test("Trust Mark validation requires the independently expected subject", async (t) => {
			const f = await signed(
				{ iss: issuer, sub: subject, iat: 1, trust_mark_type: "urn:example:mark" },
				JwtTyp.TrustMark,
			);
			t.true(
				(
					await validateTrustMark(f.jwt, { "urn:example:mark": [issuer] }, f.keys, {
						engine: testEngine,
						expectedSubject: subject,
					})
				).ok,
			);
			t.false(
				(
					await validateTrustMark(f.jwt, { "urn:example:mark": [issuer] }, f.keys, {
						engine: testEngine,
						expectedSubject: issuer,
					})
				).ok,
			);
		});
		test("unsupported received key types do not poison valid verification or relax the published kid rule", async (t) => {
			const f = await signed({ iss: issuer, sub: subject, iat: 1 }, JwtTyp.EntityStatement);
			const unknown = { kty: "FutureKey", kid: "future", future_public: "opaque" };
			const mixed = { keys: [unknown, ...f.keys.keys] };
			t.true(CorePublic.JWKSetSchema.safeParse(mixed).success);
			t.true((await CorePublic.verifyEntityStatement(f.jwt, mixed, { engine: testEngine })).ok);
			t.false(
				(await CorePublic.verifyEntityStatement(f.jwt, { keys: [unknown] }, { engine: testEngine }))
					.ok,
			);
			t.false(CorePublic.preparePublicJwkSet(mixed).ok);
			t.throws(
				() =>
					CorePublic.buildEntityConfigurationPayload({
						entityId: issuer,
						jwks: f.keys,
						metadata: { federation_entity: {} },
						trustMarkOwners: { "urn:example:mark": { sub: subject, jwks: mixed } },
					}),
				/supported public JWKs/,
			);

			t.false(
				CorePublic.JWKSetSchema.safeParse({
					keys: [{ ...unknown, kid: f.pair.publicKey.kid }, ...f.keys.keys],
				}).success,
			);
			t.false(
				CorePublic.JWKSetSchema.safeParse({ keys: [{ ...unknown, d: "secret" }, ...f.keys.keys] })
					.success,
			);
			const noKid = await signProtocolFixture(
				{ iss: issuer },
				new SigningEntryFixture(f.pair.privateKey),
				{
					typ: "oauth-authz-req+jwt",
					extraHeaders: { kid: undefined },
				},
			);
			t.true(
				(
					await CorePublic.verifyProtocolJwt(noKid, f.keys, {
						engine: testEngine,
						expectedTyp: "oauth-authz-req+jwt",
						keyIdPolicy: "single-key",
					})
				).ok,
			);
			t.false(
				(
					await CorePublic.verifyProtocolJwt(noKid, mixed, {
						engine: testEngine,
						expectedTyp: "oauth-authz-req+jwt",
						keyIdPolicy: "single-key",
					})
				).ok,
			);
			for (const source of ["jwks", "jwks_uri", "signed_jwks_uri"] as const) {
				const jwt = await signEntityStatement(
					{ iss: issuer, sub: subject, keys: mixed.keys },
					new SigningEntryFixture(f.pair.privateKey),
					{ typ: JwtTyp.JwkSet },
				);
				const resolved = await resolveEntityKeys(
					{ [source]: source === "jwks" ? mixed : `${issuer}/keys` },
					f.keys,
					{
						engine: testEngine,
						expectedIssuer: issuer,
						expectedOwner: subject,
						httpClient: async () =>
							new Response(source === "signed_jwks_uri" ? jwt : JSON.stringify(mixed), {
								headers: {
									"Content-Type": source === "signed_jwks_uri" ? MediaType.JwkSet : MediaType.Json,
								},
							}),
					},
				);
				t.true(resolved.ok, source);
				if (resolved.ok) t.deepEqual(resolved.value.keys, mixed.keys);
			}
		});
		test("unknown keys survive received chain parsing while supported signatures still validate", async (t) => {
			const fed = await createMockFederation();
			const chain: string[] = [];
			for (const [jwt, privateKey] of [
				[fed.leafEcJwt, fed.leafSigningKey],
				[fed.taSubStatementForLeaf, fed.taSigningKey],
				[fed.taEcJwt, fed.taSigningKey],
			] as const) {
				const decoded = decodeEntityStatement(jwt);
				if (!decoded.ok) throw new Error(decoded.error.description);
				const jwks = decoded.value.payload.jwks!;
				chain.push(
					await signEntityStatement(
						{
							...decoded.value.payload,
							jwks: { keys: [...jwks.keys, { kty: "FutureKey", kid: "future-key" }] },
						},
						new SigningEntryFixture(privateKey),
					),
				);
			}
			const checked = await validateTrustChain(chain, fed.trustAnchors, { engine: testEngine });
			t.true(checked.valid, JSON.stringify(checked.errors));
			if (checked.valid) t.equal(checked.chain.statements[0]?.payload.jwks?.keys.length, 2);
		});

		test("List validates identifiers while retaining exact valid values and JSON media-type parameters", async (t) => {
			for (const body of [
				[],
				["https://host.example:8443/path", "https://host.example:8443/path"],
				["garbage"],
				["http://host.example"],
				["https://host.example?q=1"],
				[issuer, 12],
			]) {
				const result = await fetchListSubordinates(`${issuer}/list`, undefined, {
					engine: testEngine,
					httpClient: async () =>
						new Response(JSON.stringify(body), {
							headers: { "Content-Type": "Application/JSON; charset=utf-8" },
						}),
				});
				const valid = body.every(
					(value) => typeof value === "string" && CorePublic.isValidEntityId(value),
				);
				t.equal(result.ok, valid, JSON.stringify(body));
				if (result.ok) t.deepEqual(result.value, body);
			}
		});
		test("status HTTP requests honor network policy, cancellation, limits, and redirect rejection", async (t) => {
			const f = await signed(
				{ iss: issuer, iat: 1, trust_mark: "mark", status: "active" },
				JwtTyp.TrustMarkStatusResponse,
			);
			let calls = 0;
			const httpClient: HttpClient = async (_input, init) => {
				calls++;
				t.equal(init?.redirect, "manual");
				t.equal(init?.body, "trust_mark=mark");
				return new Response(f.jwt, {
					headers: { "Content-Type": MediaType.TrustMarkStatusResponse },
				});
			};
			const base = { expectedIssuer: issuer, httpClient };
			for (const [url, extra] of [
				["https://127.0.0.1/status", {}],
				[`${issuer}/status`, { allowedHosts: ["other.example"] }],
				["https://8.8.8.8/status", { blockedCIDRs: ["8.8.8.0/24"] }],
				[`${issuer}/status`, { signal: AbortSignal.abort() }],
			] satisfies Array<[string, Partial<CorePublic.FederationOptions>]>) {
				t.false(
					(
						await fetchTrustMarkStatus(url, "mark", f.keys, {
							engine: testEngine,
							...base,
							...extra,
						})
					).ok,
				);
			}
			t.equal(calls, 0);
			t.true(
				(
					await fetchTrustMarkStatus(`${issuer}/status`, "mark", f.keys, {
						...base,
						engine: testEngine,
					})
				).ok,
			);
			t.false(
				(
					await fetchTrustMarkStatus(`${issuer}/status`, "mark", f.keys, {
						engine: testEngine,
						...base,
						maxResponseBytes: 10,
					})
				).ok,
			);
			t.equal(calls, 2);
			t.false(
				(
					await fetchTrustMarkStatus(`${issuer}/status`, "mark", f.keys, {
						engine: testEngine,
						expectedIssuer: issuer,
						httpClient: async () => {
							throw new Error("network unavailable");
						},
					})
				).ok,
			);
			for (const status of [301, 302, 303, 307, 308]) {
				let redirects = 0;
				t.false(
					(
						await fetchTrustMarkStatus(`${issuer}/status`, "mark", f.keys, {
							engine: testEngine,
							expectedIssuer: issuer,
							httpClient: async (_input, init) => {
								redirects++;
								t.equal(init?.redirect, "manual");
								return new Response(null, {
									status,
									headers: { Location: "https://other.example/status" },
								});
							},
						})
					).ok,
				);
				t.equal(redirects, 1);
			}
		});
	});
	module("core / fetch and key lifecycle safeguards", () => {
		test("malformed subordinate endpoints return errors without fetching", async (t) => {
			let calls = 0;
			const result = await fetchSubordinateStatement("not a URL", entityId("https://rp.example"), {
				engine: testEngine,
				httpClient: async () => {
					calls++;
					return new Response();
				},
			});
			t.false(result.ok);
			t.equal(calls, 0);
			let requested = "";
			const conflict = await fetchSubordinateStatement(
				"https://ta.example/fetch?issuer=one&sub=old",
				entityId("https://rp.example"),
				{
					engine: testEngine,
					httpClient: async (input) => {
						requested = String(input);
						return new Response("jwt", { headers: { "Content-Type": MediaType.EntityStatement } });
					},
				},
			);
			t.false(conflict.ok);
			t.equal(requested, "", "a fixed subject cannot be overwritten");
		});
		test("method errors describe the failure and preserve Allow", async (t) => {
			for (const response of [
				requireMethod(new Request("https://a.example", { method: "DELETE" }), "GET"),
				requireMethods(new Request("https://a.example", { method: "DELETE" }), ["GET", "POST"]),
			]) {
				t.equal(response?.status, 405);
				t.ok(response?.headers.get("Allow")?.includes("GET"));
				const body = (await response?.json()) as Record<string, unknown>;
				t.equal(body.error, "method_not_allowed");
				t.equal(typeof body.error_description, "string");
				t.ok(body.error_description);
			}
			t.strictEqual(requireMethod(new Request("https://a.example"), "GET"), null);
			t.strictEqual(requireMethods(new Request("https://a.example"), ["POST", "GET"]), null);
		});
		test("statement caches refetch at expiry and honor shorter TTLs", async (t) => {
			const firstKey = await generateSigningKey("ES256");
			const nextKey = await generateSigningKey("ES256");
			for (const subordinate of [false, true])
				for (const ttl of [3600, 2]) {
					let now = 1000;
					const clock = { now: () => now };
					const cache = new MemoryCache({ clock });
					let calls = 0;
					const first = await signEntityStatement(
						{
							iss: "https://ta.example",
							sub: "https://ta.example",
							iat: now,
							exp: 1010.25,
							jwks: { keys: [firstKey.publicKey] },
						},
						new SigningEntryFixture(firstKey.privateKey),
						{ typ: JwtTyp.EntityStatement },
					);
					const next = await signEntityStatement(
						{
							iss: "https://ta.example",
							sub: "https://ta.example",
							iat: now,
							exp: 2000,
							jwks: { keys: [nextKey.publicKey] },
						},
						new SigningEntryFixture(nextKey.privateKey),
						{ typ: JwtTyp.EntityStatement },
					);
					const options = {
						clock,
						storage: cacheStorage(cache),
						cacheMaxTtlSeconds: ttl,
						httpClient: async () =>
							new Response(++calls === 1 ? first : next, {
								headers: { "Content-Type": MediaType.EntityStatement },
							}),
					};
					const get = () =>
						subordinate
							? fetchSubordinateStatement(
									"https://ta.example/fetch",
									entityId("https://rp.example"),
									{ ...options, engine: testEngine },
								)
							: fetchEntityConfiguration(entityId("https://ta.example"), {
									...options,
									engine: testEngine,
								});
					t.deepEqual(await get(), ok(first));
					now = 1000 + Math.min(ttl, 10.25) - 0.001;
					t.deepEqual(await get(), ok(first));
					t.equal(calls, 1);
					now += 0.001;
					t.deepEqual(await get(), ok(next));
					t.equal(calls, 2);
				}
		});
		test("invalid cached expiries are discarded without changing raw fetch results", async (t) => {
			const key = await generateSigningKey("ES256");
			for (const subordinate of [false, true])
				for (const expiry of [undefined, "2000", 1000, -0.5]) {
					const clock = { now: () => 1000 };
					const cache = new MemoryCache({ clock });
					const token = await signEntityStatement(
						{
							iss: "https://ta.example",
							sub: "https://ta.example",
							...(expiry !== undefined ? { exp: expiry } : {}),
						} as Record<string, unknown>,
						new SigningEntryFixture(key.privateKey),
						{ typ: JwtTyp.EntityStatement },
					);
					const cacheKey = subordinate
						? await esCacheKey(
								entityId("https://ta.example"),
								entityId("https://rp.example"),
								testEngine,
							)
						: await ecCacheKey(entityId("https://ta.example"), testEngine);
					await cache.set(cacheKey, "malformed.cached.jwt", 3600);
					let calls = 0;
					const options = {
						clock,
						storage: cacheStorage(cache),
						httpClient: async () => {
							calls++;
							return new Response(token, {
								headers: { "Content-Type": MediaType.EntityStatement },
							});
						},
					};
					const get = () =>
						subordinate
							? fetchSubordinateStatement(
									"https://ta.example/fetch",
									entityId("https://rp.example"),
									{ ...options, engine: testEngine },
								)
							: fetchEntityConfiguration(entityId("https://ta.example"), {
									...options,
									engine: testEngine,
								});
					t.deepEqual(await get(), ok(token));
					t.deepEqual(await get(), ok(token));
					t.equal(calls, 2);
					t.strictEqual(await cache.get(cacheKey), undefined);
				}
		});
		test("stale custom-cache entries are refetched at the exact expiry", async (t) => {
			const key = await generateSigningKey("ES256");
			for (const subordinate of [false, true]) {
				const clock = { now: () => -0.5 };
				const cache = new MemoryCache({ clock });
				const old = await signEntityStatement(
					{ exp: -0.5 },
					new SigningEntryFixture(key.privateKey),
					{
						typ: JwtTyp.EntityStatement,
					},
				);
				const fresh = await signEntityStatement(
					{ exp: -0.25 },
					new SigningEntryFixture(key.privateKey),
					{
						typ: JwtTyp.EntityStatement,
					},
				);
				const cacheKey = subordinate
					? await esCacheKey(
							entityId("https://ta.example"),
							entityId("https://rp.example"),
							testEngine,
						)
					: await ecCacheKey(entityId("https://ta.example"), testEngine);
				await cache.set(cacheKey, old, 3600);
				let calls = 0;
				const options = {
					storage: cacheStorage(cache),
					clock,
					httpClient: async () => {
						calls++;
						return new Response(fresh, { headers: { "Content-Type": MediaType.EntityStatement } });
					},
				};
				const get = () =>
					subordinate
						? fetchSubordinateStatement(
								"https://ta.example/fetch",
								entityId("https://rp.example"),
								{ ...options, engine: testEngine },
							)
						: fetchEntityConfiguration(entityId("https://ta.example"), {
								...options,
								engine: testEngine,
							});
				t.deepEqual(await get(), ok(fresh));
				t.deepEqual(await get(), ok(fresh));
				t.equal(calls, 1, "future negative NumericDates remain cacheable");
			}
		});
		test("a published replacement can recover after the last active key is revoked", async (t) => {
			for (const publishFirst of [false, true]) {
				const old = await generateSigningKey("ES256"),
					next = await generateSigningKey("ES256");
				const provider = FixtureCrypto.fromJWK(old.privateKey, {
					nowMs: () => 1000250,
				});
				if (publishFirst)
					await provider.keyring.publish(
						"federation",
						fixtureSigner(signingKeyFixture(next.privateKey)),
					);
				await provider.keyring.revoke("federation", old.privateKey.kid!, "compromised");
				const before = await provider.history.getHistoricalKeys();
				await t.rejects(provider.keyring.entry("federation"), /No active/);
				if (!publishFirst)
					await provider.keyring.publish(
						"federation",
						fixtureSigner(signingKeyFixture(next.privateKey)),
					);
				await provider.keyring.activate("federation", next.privateKey.kid!);
				t.equal(
					(await provider.keyring.entry("federation")).signer.publicJwk.kid,
					next.privateKey.kid,
				);
				t.deepEqual(await provider.history.getHistoricalKeys(), before);
				await t.rejects(provider.keyring.activate("federation", old.privateKey.kid!), /published/);
			}
		});
		test("comparison cannot report agreement after dropping ambiguous keys", async (t) => {
			const a = await generateSigningKey("ES256"),
				b = await generateSigningKey("ES256");
			const noKid = (key: JWK) => {
				const result = { ...key };
				delete result.kid;
				return result;
			};
			for (const [left, right] of [
				[{ keys: [noKid(a.publicKey)] }, { keys: [noKid(b.publicKey)] }],
				[
					{ keys: [{ ...b.publicKey, kid: a.publicKey.kid }, a.publicKey] },
					{ keys: [a.publicKey] },
				],
				[{ keys: [] }, { keys: [] }],
				[{ keys: [{ kty: "future", kid: "x" }] }, { keys: [{ kty: "future", kid: "x" }] }],
				[{ keys: [{ kty: "RSA", kid: "x" }] }, { keys: [{ kty: "RSA", kid: "x" }] }],
			] as const) {
				const result = await compareTrustAnchorKeys(
					{ keys: [...left.keys] },
					{ keys: [...right.keys] },
					entityId("https://ta.example"),
					testEngine,
				);
				t.false(result.match);
				t.ok(
					"inputErrors" in result &&
						Array.isArray(result.inputErrors) &&
						result.inputErrors.length > 0,
				);
			}
		});
		test("custom security reasons add to built-in revocation protection", async (t) => {
			const key = await generateSigningKey("ES256");
			for (const reason of [
				"compromised",
				"keyCompromise",
				"key_compromise",
				"incident",
				"superseded",
			]) {
				const keys = [
					{
						...key.publicKey,
						kid: key.publicKey.kid!,
						iat: 1000,
						exp: 2000,
						revoked: { revoked_at: 1500, reason },
					},
				];
				const options = {
					kid: key.publicKey.kid!,
					validAt: 1200,
					securityRevocationReasons: ["incident"],
					allowedRevocationReasons: ["incident", "superseded"],
				};
				t.equal(selectHistoricalVerificationKey(keys, options).ok, reason === "superseded");
				t.equal(
					selectHistoricalVerificationKey(keys, { ...options, securityRevocationReasons: [] }).ok,
					["incident", "superseded"].includes(reason),
				);
				t.false(selectHistoricalVerificationKey(keys, { ...options, validAt: 1500 }).ok);
			}
		});
	});
};
