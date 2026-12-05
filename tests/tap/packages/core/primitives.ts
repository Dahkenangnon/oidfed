import type QUnit from "qunit";
import {
	CachePrefix,
	DEFAULT_ALLOWED_ALGORITHMS,
	DEFAULT_CACHE_MAX_TTL_SECONDS,
	DEFAULT_CACHE_TTL_SECONDS,
	DEFAULT_CLOCK_SKEW_SECONDS,
	DEFAULT_HTTP_TIMEOUT_MS,
	DEFAULT_MAX_AUTHORITY_HINTS,
	DEFAULT_MAX_CHAIN_DEPTH,
	EntityType,
	FederationEndpoint,
	FederationErrorCode,
	INTEROP_RECOMMENDED_ALGORITHMS,
	InternalErrorCode,
	JwtTyp,
	MediaType,
	PolicyOperator,
	TrustMarkStatus,
	WELL_KNOWN_OPENID_FEDERATION,
} from "../../../../packages/core/src/constants.js";
import {
	err,
	federationError,
	flatMap,
	isErr,
	isOk,
	map,
	mapErr,
	ok,
	type Result,
	unwrapOr,
} from "../../../../packages/core/src/errors.js";
import {
	chainCacheKey,
	ecCacheKey,
	esCacheKey,
	MemoryCache,
} from "../../../../packages/core/src/storage/cache.js";
import {
	MemoryReplayStore,
	ReplayStoreCapacityError,
} from "../../../../packages/core/src/storage/replay-memory.js";
import type { Clock, EntityId } from "../../../../packages/core/src/types.js";
import { testEngine } from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── errors ────────────────────────────────────────────────────────
	module("core / federationError", () => {
		test("creates an error with code and description", (t) => {
			const e = federationError("invalid_request", "bad input");
			t.equal(e.code, "invalid_request");
			t.equal(e.description, "bad input");
			t.equal(e.cause, undefined);
		});

		test("includes cause when provided", (t) => {
			const cause = new Error("root");
			const e = federationError("server_error", "something broke", cause);
			t.equal(e.cause, cause);
		});
	});

	module("core / Result pattern", () => {
		test("ok() creates a successful result", (t) => {
			const result = ok(42);
			t.true(result.ok, "result.ok is true");
			if (result.ok) {
				t.equal(result.value, 42);
			}
		});

		test("err() creates a failure result", (t) => {
			const result = err("failure");
			t.false(result.ok, "result.ok is false");
			if (!result.ok) {
				t.equal(result.error, "failure");
			}
		});

		test("isOk() type guard works", (t) => {
			const success: Result<number, string> = ok(1);
			const failure: Result<number, string> = err("fail");
			t.true(isOk(success));
			t.false(isOk(failure));
		});

		test("isErr() type guard works", (t) => {
			const success: Result<number, string> = ok(1);
			const failure: Result<number, string> = err("fail");
			t.false(isErr(success));
			t.true(isErr(failure));
		});

		test("map() transforms value on success", (t) => {
			const result: Result<number, string> = ok(2);
			const mapped = map(result, (v) => v * 3);
			t.true(isOk(mapped) && mapped.value === 6);
		});

		test("map() passes through error on failure", (t) => {
			const result: Result<number, string> = err("fail");
			const mapped = map(result, (v) => v * 3);
			t.true(isErr(mapped) && mapped.error === "fail");
		});

		test("flatMap() chains successful results", (t) => {
			const result: Result<number, string> = ok(5);
			const chained = flatMap(result, (v) => (v > 0 ? ok(v.toString()) : err("negative")));
			t.true(isOk(chained) && chained.value === "5");
		});

		test("flatMap() short-circuits on error", (t) => {
			const result: Result<number, string> = err("initial");
			const chained = flatMap(result, (v) => ok(v.toString()));
			t.true(isErr(chained) && chained.error === "initial");
		});

		test("flatMap() can produce error from ok value", (t) => {
			const result: Result<number, string> = ok(-1);
			const chained = flatMap(result, (v) => (v > 0 ? ok(v.toString()) : err("negative")));
			t.true(isErr(chained) && chained.error === "negative");
		});

		test("mapErr() transforms error on failure", (t) => {
			const result: Result<number, string> = err("fail");
			const mapped = mapErr(result, (e) => e.toUpperCase());
			t.true(isErr(mapped) && mapped.error === "FAIL");
		});

		test("mapErr() passes through value on success", (t) => {
			const result: Result<number, string> = ok(42);
			const mapped = mapErr(result, (e) => e.toUpperCase());
			t.true(isOk(mapped) && mapped.value === 42);
		});

		test("unwrapOr() returns value on success", (t) => {
			const result: Result<number, string> = ok(42);
			t.equal(unwrapOr(result, 0), 42);
		});

		test("unwrapOr() returns fallback on failure", (t) => {
			const result: Result<number, string> = err("fail");
			t.equal(unwrapOr(result, 0), 0);
		});
	});

	// ── cache ─────────────────────────────────────────────────────────
	module("core / MemoryCache", () => {
		test("stores and retrieves a value", async (t) => {
			const cache = new MemoryCache();
			await cache.set("key1", { data: "test" }, 60);
			const result = await cache.get<{ data: string }>("key1");
			t.deepEqual(result, { data: "test" });
		});

		test("returns undefined for missing key", async (t) => {
			const cache = new MemoryCache();
			const result = await cache.get("nonexistent");
			t.equal(result, undefined);
		});

		test("expires entries after TTL", async (t) => {
			let now = 1_700_000_000;
			const clock: Clock = { now: () => now };
			const cache = new MemoryCache({ clock });
			await cache.set("key1", "value", 1);
			t.equal(await cache.get("key1"), "value");
			now += 1;
			t.equal(await cache.get("key1"), undefined);
		});

		test("deletes a key", async (t) => {
			const cache = new MemoryCache();
			await cache.set("key1", "value", 60);
			await cache.delete("key1");
			t.equal(await cache.get("key1"), undefined);
		});

		test("clears all entries", async (t) => {
			const cache = new MemoryCache();
			await cache.set("a", 1, 60);
			await cache.set("b", 2, 60);
			await cache.clear();
			t.equal(await cache.get("a"), undefined);
			t.equal(await cache.get("b"), undefined);
		});

		test("evicts oldest entry when maxEntries reached", async (t) => {
			const cache = new MemoryCache({ maxEntries: 2 });
			await cache.set("a", 1, 60);
			await cache.set("b", 2, 60);
			await cache.set("c", 3, 60);
			t.equal(await cache.get("a"), undefined);
			t.equal(await cache.get("b"), 2);
			t.equal(await cache.get("c"), 3);
		});

		test("LRU: accessing a key moves it to the end", async (t) => {
			const cache = new MemoryCache({ maxEntries: 2 });
			await cache.set("a", 1, 60);
			await cache.set("b", 2, 60);
			await cache.get("a");
			await cache.set("c", 3, 60);
			t.equal(await cache.get("a"), 1);
			t.equal(await cache.get("b"), undefined);
			t.equal(await cache.get("c"), 3);
		});
	});

	module("core / cache key generation", () => {
		const entityId =
			"https://example.com" as import("../../../../packages/core/src/types.js").EntityId;
		const entityId2 =
			"https://other.example.com" as import("../../../../packages/core/src/types.js").EntityId;

		test("ecCacheKey produces prefixed key", async (t) => {
			const key = await ecCacheKey(entityId, testEngine);
			t.true(/^ec:[0-9a-f]{32}$/.test(key));
		});

		test("esCacheKey produces prefixed key", async (t) => {
			const key = await esCacheKey(entityId, entityId2, testEngine);
			t.true(/^es:[0-9a-f]{32}$/.test(key));
		});

		test("chainCacheKey produces prefixed key", async (t) => {
			const key = await chainCacheKey(entityId, entityId2, testEngine);
			t.true(/^chain:[0-9a-f]{32}$/.test(key));
		});

		test("different inputs produce different keys", async (t) => {
			const key1 = await ecCacheKey(entityId, testEngine);
			const key2 = await ecCacheKey(entityId2, testEngine);
			t.notEqual(key1, key2);
		});

		test("port and path components affect cache keys", async (t) => {
			const base = "https://example.com" as EntityId;
			const withPort = "https://example.com:8443" as EntityId;
			const withPath = "https://example.com/tenant" as EntityId;
			const ta = "https://ta.example.com" as EntityId;

			t.notEqual(await ecCacheKey(base, testEngine), await ecCacheKey(withPort, testEngine));
			t.notEqual(await ecCacheKey(base, testEngine), await ecCacheKey(withPath, testEngine));
			t.notEqual(
				await esCacheKey(ta, base, testEngine),
				await esCacheKey(ta, withPath, testEngine),
			);
			t.notEqual(
				await chainCacheKey(base, ta, testEngine),
				await chainCacheKey(withPort, ta, testEngine),
			);
		});

		test("same inputs produce same keys", async (t) => {
			const key1 = await ecCacheKey(entityId, testEngine);
			const key2 = await ecCacheKey(entityId, testEngine);
			t.equal(key1, key2);
		});
	});

	// ── constants ─────────────────────────────────────────────────────
	module("core / constants", () => {
		test("has correct well-known path", (t) => {
			t.equal(WELL_KNOWN_OPENID_FEDERATION, "/.well-known/openid-federation");
		});

		test("FederationEndpoint has all 10 paths", (t) => {
			t.equal(Object.keys(FederationEndpoint).length, 10);
			t.equal(FederationEndpoint.Collection, "/federation_collection");
			t.equal(FederationEndpoint.Fetch, "/federation_fetch");
			t.equal(FederationEndpoint.List, "/federation_list");
			t.equal(FederationEndpoint.ExtendedList, "/federation_extended_list");
			t.equal(FederationEndpoint.Resolve, "/federation_resolve");
			t.equal(FederationEndpoint.Registration, "/federation_registration");
			t.equal(FederationEndpoint.TrustMarkStatus, "/federation_trust_mark_status");
			t.equal(FederationEndpoint.TrustMarkList, "/federation_trust_mark_list");
			t.equal(FederationEndpoint.TrustMark, "/federation_trust_mark");
			t.equal(FederationEndpoint.HistoricalKeys, "/federation_historical_keys");
		});

		test("MediaType has all 11 types", (t) => {
			t.equal(Object.keys(MediaType).length, 11);
			t.equal(MediaType.EntityStatement, "application/entity-statement+jwt");
			t.equal(MediaType.TrustMark, "application/trust-mark+jwt");
			t.equal(MediaType.Json, "application/json");
		});

		test("JwtTyp has all 7 values", (t) => {
			t.equal(Object.keys(JwtTyp).length, 7);
			t.equal(JwtTyp.EntityStatement, "entity-statement+jwt");
			t.equal(JwtTyp.TrustMark, "trust-mark+jwt");
		});

		test("EntityType includes protocol roles and wallet roles", (t) => {
			t.equal(Object.keys(EntityType).length, 10);
			t.equal(EntityType.FederationEntity, "federation_entity");
			t.equal(EntityType.OpenIDRelyingParty, "openid_relying_party");
			t.equal(EntityType.OpenIDProvider, "openid_provider");
			t.equal(EntityType.OAuthAuthorizationServer, "oauth_authorization_server");
			t.equal(EntityType.OAuthClient, "oauth_client");
			t.equal(EntityType.OAuthResource, "oauth_resource");
			t.equal(EntityType.OpenIDWalletProvider, "openid_wallet_provider");
			t.equal(EntityType.OpenIDCredentialIssuer, "openid_credential_issuer");
			t.equal(EntityType.OpenIDCredentialVerifierProvider, "openid_credential_verifier_provider");
			t.equal(EntityType.OpenIDCredentialVerifier, "openid_credential_verifier");
		});

		test("PolicyOperator has all 7 operators", (t) => {
			t.equal(Object.keys(PolicyOperator).length, 7);
			t.equal(PolicyOperator.Value, "value");
			t.equal(PolicyOperator.Essential, "essential");
		});

		test("FederationErrorCode has 14 codes", (t) => {
			t.equal(Object.keys(FederationErrorCode).length, 14);
			t.equal(FederationErrorCode.UnsupportedClaim, "unsupported_claim");
			t.equal(FederationErrorCode.InvalidRequest, "invalid_request");
			t.equal(FederationErrorCode.NotFound, "not_found");
			t.equal(FederationErrorCode.EntityIdNotFound, "entity_id_not_found");
			t.equal(FederationErrorCode.PageNotFound, "page_not_found");
		});

		test("InternalErrorCode has 16 codes", (t) => {
			t.equal(Object.keys(InternalErrorCode).length, 16);
			t.equal(InternalErrorCode.TrustChainInvalid, "ERR_TRUST_CHAIN_INVALID");
			t.equal(InternalErrorCode.LoopDetected, "ERR_LOOP_DETECTED");
		});

		test("CachePrefix has 3 prefixes", (t) => {
			t.equal(Object.keys(CachePrefix).length, 3);
			t.equal(CachePrefix.EntityConfiguration, "ec:");
			t.equal(CachePrefix.EntityStatement, "es:");
			t.equal(CachePrefix.TrustChain, "chain:");
		});

		test("TrustMarkStatus has 4 values", (t) => {
			t.equal(Object.keys(TrustMarkStatus).length, 4);
			t.equal(TrustMarkStatus.Active, "active");
			t.equal(TrustMarkStatus.Revoked, "revoked");
		});

		test("has correct numeric defaults", (t) => {
			t.equal(DEFAULT_HTTP_TIMEOUT_MS, 10_000);
			t.equal(DEFAULT_CLOCK_SKEW_SECONDS, 60);
			t.equal(DEFAULT_MAX_CHAIN_DEPTH, 8);
			t.equal(DEFAULT_MAX_AUTHORITY_HINTS, 10);
			t.equal(DEFAULT_CACHE_TTL_SECONDS, 3600);
			t.equal(DEFAULT_CACHE_MAX_TTL_SECONDS, 86400);
		});

		test("INTEROP_RECOMMENDED_ALGORITHMS recommends RS256", (t) => {
			t.deepEqual(INTEROP_RECOMMENDED_ALGORITHMS, ["RS256"]);
		});

		test("DEFAULT_ALLOWED_ALGORITHMS contains all expected algorithms", (t) => {
			t.true(DEFAULT_ALLOWED_ALGORITHMS.includes("ES256"));
			t.true(DEFAULT_ALLOWED_ALGORITHMS.includes("ES384"));
			t.true(DEFAULT_ALLOWED_ALGORITHMS.includes("ES512"));
			t.true(DEFAULT_ALLOWED_ALGORITHMS.includes("PS256"));
			t.true(DEFAULT_ALLOWED_ALGORITHMS.includes("PS384"));
			t.true(DEFAULT_ALLOWED_ALGORITHMS.includes("PS512"));
			t.true(DEFAULT_ALLOWED_ALGORITHMS.includes("RS256"));
			t.equal(DEFAULT_ALLOWED_ALGORITHMS.length, 7);
		});
	});

	// ── replay-store ──────────────────────────────────────────────────
	module("core / MemoryReplayStore", () => {
		const claim = (overrides?: Partial<Parameters<MemoryReplayStore["useJti"]>[0]>) => ({
			issuer: "https://rp.example.com",
			audience: "https://op.example.com",
			jti: "jti-1",
			expiresAt: 2_000,
			...overrides,
		});

		test("accepts a new claim and rejects its replay", async (t) => {
			const store = new MemoryReplayStore({ engine: testEngine, clock: { now: () => 1_000 } });
			t.true(await store.useJti(claim()));
			t.false(await store.useJti(claim()));
		});

		test("atomically admits one concurrent claimant", async (t) => {
			const store = new MemoryReplayStore({ engine: testEngine, clock: { now: () => 1_000 } });
			const results = await Promise.all(Array.from({ length: 10 }, () => store.useJti(claim())));
			t.equal(results.filter(Boolean).length, 1);
		});

		test("rejects concurrent claims crossing expiry during hashing", async (t) => {
			let now = 1_000;
			const store = new MemoryReplayStore({
				engine: testEngine,
				clock: { now: () => now },
				maxEntries: 1,
			});
			const pending = [
				store.useJti(claim({ expiresAt: 1_001 })),
				store.useJti(claim({ expiresAt: 1_001 })),
			];
			// Both calls have started hashing; neither has reached its atomic claim yet.
			now = 1_001;
			t.deepEqual(await Promise.all(pending), [false, false]);
			t.true(await store.useJti(claim({ jti: "live", expiresAt: 2_000 })));
		});

		test("namespaces the same JTI by issuer and audience", async (t) => {
			const store = new MemoryReplayStore({ engine: testEngine, clock: { now: () => 1_000 } });
			t.true(await store.useJti(claim()));
			t.true(await store.useJti(claim({ issuer: "https://other-rp.example.com" })));
			t.true(await store.useJti(claim({ audience: "https://other-op.example.com" })));
		});

		test("allows a claim to be reused after its expiry boundary", async (t) => {
			let now = 1_000;
			const store = new MemoryReplayStore({ engine: testEngine, clock: { now: () => now } });
			t.true(await store.useJti(claim({ expiresAt: 1_001 })));
			now = 1_001;
			t.true(await store.useJti(claim({ expiresAt: 2_000 })));
		});

		test("fails closed when capacity contains only unexpired claims", async (t) => {
			const store = new MemoryReplayStore({
				engine: testEngine,
				clock: { now: () => 1_000 },
				maxEntries: 1,
			});
			await store.useJti(claim());
			await t.rejects(store.useJti(claim({ jti: "jti-2" })), ReplayStoreCapacityError);
		});
	});
};
