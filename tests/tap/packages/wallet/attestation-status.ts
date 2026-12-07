import { encodeBase64url } from "@oidfed/crypto";
import type QUnit from "qunit";
import {
	type AttestationStatusCache,
	AttestationStatusClaimSchema,
	createAttestationStatusValidator,
} from "../../../../packages/wallet/src/index.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

import { atomicCache } from "../../fixtures/status-cache.js";

const uri = "https://lists.example/status/1";
const attesterId = "https://provider.example";
function deferred() {
	let resolve!: () => void;
	const promise = new Promise<void>((done) => {
		resolve = done;
	});
	return { resolve, promise };
}

const mediaType = "application/statuslist+jwt";
const reference = (idx: number, listUri = uri) => ({ status_list: { uri: listUri, idx } });
function response(jwt: string, type = mediaType) {
	return new Response(jwt, { headers: { "content-type": type } });
}

async function fixture() {
	const keys = await generateSigningKey();
	const signing = new SigningEntryFixture(keys.privateKey);
	const jwt = (claims: Record<string, unknown> = {}, typ = "statuslist+jwt") =>
		signing.signJwt(
			new TextEncoder().encode(
				JSON.stringify({
					sub: uri,
					iat: 90,
					exp: 200,
					ttl: 20,
					status_list: { bits: 1, lst: "eNrbuRgAAhcBXQ" },
					...claims,
				}),
			),
			{ typ, alg: "ES256", kid: keys.publicKey.kid },
		);
	return { jwt, keys: { keys: [keys.publicKey] } };
}

export default function walletStatusTests(QUnit: QUnit) {
	QUnit.module("Wallet attestation status", () => {
		QUnit.test("schema and draft bit order", async (assert) => {
			const { jwt, keys } = await fixture();
			let token = await jwt();
			const checker = createAttestationStatusValidator({
				engine: testEngine,
				clock: { now: () => 100 },
				resolveSignerKeys: () => keys,
				httpClient: async () => response(token),
			});
			assert.true(
				AttestationStatusClaimSchema.safeParse({ ...reference(0), extension: {} }).success,
			);
			for (const value of [
				reference(-1),
				reference(1.5),
				reference(Number.MAX_SAFE_INTEGER + 1),
				reference(0, "http://lists.example"),
			])
				assert.false(AttestationStatusClaimSchema.safeParse(value).success);
			// Draft 21 §4.1 packs the low bits first (0xb9, 0xa3).
			assert.deepEqual(await checker.check({ status: reference(0), attesterId }), {
				kind: "checked",
				value: 1,
				accepted: false,
				source: "network",
				expiresAt: 200,
			});
			assert.deepEqual(await checker.check({ status: reference(1), attesterId }), {
				kind: "checked",
				value: 0,
				accepted: true,
				source: "network",
				expiresAt: 200,
			});
			assert.deepEqual(await checker.check({ status: reference(15), attesterId }), {
				kind: "checked",
				value: 1,
				accepted: false,
				source: "network",
				expiresAt: 200,
			});
			assert.deepEqual(await checker.check({ status: reference(16), attesterId }), {
				kind: "invalid",
				reason: "index",
			});
			for (const [bits, expected] of [
				[2, 2],
				[4, 11],
				[8, 185],
			] as const) {
				token = await jwt({ status_list: { bits, lst: "eNrbuRgAAhcBXQ" } });
				assert.deepEqual(
					await checker.check({ status: reference(bits === 8 ? 0 : 1), attesterId }),
					{ kind: "checked", value: expected, accepted: false, source: "network", expiresAt: 200 },
				);
			}
			token = await jwt({ exp: undefined });
			const result = await checker.check({ status: reference(1), attesterId });
			assert.deepEqual(result, { kind: "checked", value: 0, accepted: true, source: "network" });
		});

		QUnit.test("authenticates every cache hit and scopes it to the attester", async (assert) => {
			const f = await fixture();
			const token = await f.jwt({ iss: "https://status-issuer.example" });
			let now = 100;
			let count = 0;
			let authorized = true;
			const clock = { now: () => now };
			const checker = createAttestationStatusValidator({
				engine: testEngine,
				clock,
				cache: { store: atomicCache().store, scope: "test" },
				resolveSignerKeys: (context) => {
					assert.strictEqual(context.statusIssuer, "https://status-issuer.example");
					assert.strictEqual(context.listUri, uri);
					return authorized ? f.keys : undefined;
				},
				httpClient: async (_input, init) => {
					count++;
					assert.strictEqual(init?.credentials, "omit");
					assert.strictEqual(new Headers(init?.headers).get("accept"), mediaType);
					return response(token, `${mediaType};charset=UTF-8`);
				},
			});
			const input = { status: reference(1), attesterId };
			assert.propContains(await checker.check(input), { kind: "checked", source: "network" });
			assert.propContains(await checker.check({ ...input, offline: true }), {
				kind: "checked",
				source: "cache",
			});
			assert.strictEqual(
				(await checker.check({ ...input, offline: true, attesterId: "https://other.example" }))
					.kind,
				"unavailable",
			);
			authorized = false;
			assert.strictEqual((await checker.check({ ...input, offline: true })).kind, "invalid");
			authorized = true;
			now = 121;
			assert.strictEqual((await checker.check({ ...input, offline: true })).kind, "unavailable");
			assert.strictEqual(count, 1);
			assert.propContains(await checker.check(input), { kind: "checked", source: "network" });
			assert.strictEqual(count, 2);
		});

		QUnit.test(
			"invalid tokens, verification keys, and decompression fail closed",
			async (assert) => {
				const f = await fixture();
				let token = await f.jwt();
				let keys = f.keys;
				const checker = createAttestationStatusValidator({
					engine: testEngine,
					clock: { now: () => 100 },
					resolveSignerKeys: () => keys,
					httpClient: async () => response(token),
				});
				const check = () => checker.check({ status: reference(0), attesterId });
				for (const overrides of [
					{ sub: "https://other.example" },
					{ exp: 99 },
					{ iat: null },
					{ ttl: 0 },
					{ status_list: { bits: 3, lst: "test" } },
					{ status_list: { bits: 1, lst: encodeBase64url(new Uint8Array([0, 0])) } },
				]) {
					token = await f.jwt(overrides);
					assert.strictEqual((await check()).kind, "invalid");
				}
				token = await f.jwt({}, "application/entity-statement+jwt");
				assert.strictEqual((await check()).kind, "invalid");
				token = await f.jwt();
				keys = { keys: [(await generateSigningKey()).publicKey] };
				assert.strictEqual((await check()).kind, "invalid");
				for (const limits of [{ maxDecompressedBytes: 1 }, { maxResponseBytes: 64 }]) {
					const bounded = createAttestationStatusValidator({
						engine: testEngine,
						clock: { now: () => 100 },
						resolveSignerKeys: () => f.keys,
						httpClient: async () => response(token),
						...limits,
					});
					assert.strictEqual(
						(await bounded.check({ status: reference(0), attesterId })).kind,
						"invalid",
					);
				}
			},
		);

		QUnit.test("checks audience, freshness, expiry and application status", async (assert) => {
			const f = await fixture();
			const input = { status: reference(1), attesterId };
			const audience = "https://recipient.example";
			let jwt = await f.jwt();
			const options = {
				engine: testEngine,
				clock: { now: () => 100 },
				clockSkewSeconds: 5,
				resolveSignerKeys: () => f.keys,
				httpClient: async () => response(jwt),
			};
			const checker = createAttestationStatusValidator({
				...options,
				expectedAudience: audience,
				maxListAgeSeconds: 20,
				acceptApplicationStatus: () => true,
			});
			for (const aud of [undefined, audience, [audience, "other"]]) {
				jwt = await f.jwt({ aud });
				assert.propContains(await checker.check(input), { kind: "checked", accepted: true });
			}
			assert.propContains(await createAttestationStatusValidator(options).check(input), {
				kind: "invalid",
				reason: "audience",
			});
			for (const aud of ["other", [audience, 10], null]) {
				jwt = await f.jwt({ aud });
				assert.propContains(await checker.check(input), { kind: "invalid", reason: "audience" });
			}
			for (const [overrides, reason] of [
				[{ iat: 106 }, "freshness"],
				[{ iat: 79 }, "freshness"],
				[{ exp: 99 }, "expired"],
			] as const) {
				jwt = await f.jwt(overrides);
				assert.propContains(await checker.check(input), { kind: "invalid", reason });
			}
			jwt = await f.jwt({ status_list: { bits: 2, lst: "eNrbuRgAAhcBXQ" } });
			assert.propContains(await checker.check(input), {
				kind: "checked",
				value: 2,
				accepted: false,
			});
			const application = { ...input, status: reference(2) };
			assert.propContains(await checker.check(application), {
				kind: "checked",
				value: 3,
				accepted: true,
			});
			assert.propContains(await createAttestationStatusValidator(options).check(application), {
				kind: "checked",
				value: 3,
				accepted: false,
			});
		});

		QUnit.test(
			"distinguishes missing transport, retrieval timeout and signer timeout",
			async (assert) => {
				const f = await fixture();
				const input = { status: reference(1), attesterId };
				const options = { engine: testEngine, resolveSignerKeys: () => f.keys };
				assert.throws(
					() => createAttestationStatusValidator(options as never),
					/protected status transport/,
				);
				const local = createAttestationStatusValidator({ ...options, mode: "cache-only" });
				assert.propContains(await local.check(input), {
					kind: "unavailable",
					reason: "cache_miss",
				});
				assert.propContains(await local.check({ ...input, offline: false }), {
					kind: "invalid",
					reason: "configuration",
				});
				assert.propContains(await local.check({ ...input, offline: true }), {
					kind: "unavailable",
					reason: "cache_miss",
				});
				const jwt = await f.jwt();
				const slow = createAttestationStatusValidator({
					...options,
					httpTimeoutMs: 100,
					httpClient: async () => response(jwt),
					resolveSignerKeys: () => new Promise(() => {}),
				});
				assert.propContains(await slow.check(input), {
					kind: "invalid",
					reason: "verification_timeout",
				});
				const cwt = createAttestationStatusValidator({
					...options,
					httpClient: async () => response(jwt, "application/statuslist+cwt"),
				});
				assert.propContains(await cwt.check(input), {
					kind: "invalid",
					reason: "unsupported_format",
				});
			},
		);

		QUnit.test(
			"refreshes unusable cache after key rotation and rejects unverified fallback",
			async (assert) => {
				const f = await fixture();
				const rotated = await fixture();
				const { entries, store } = atomicCache();
				const input = { status: reference(1), attesterId };
				let jwt = await f.jwt();
				let keys = f.keys;
				let requests = 0;
				let failed = false;
				const checker = createAttestationStatusValidator({
					engine: testEngine,
					clock: { now: () => 100 },
					cache: { store, scope: "rotation" },
					resolveSignerKeys: () => keys,
					httpClient: async () => {
						requests++;
						if (failed) throw new Error("offline");
						return response(jwt);
					},
				});
				await checker.check(input);
				const [key] = entries.keys();
				if (!key) throw new Error("Missing cache entry");
				keys = rotated.keys;
				failed = true;
				assert.propContains(await checker.check(input), { kind: "invalid", reason: "signature" });
				failed = false;
				jwt = await rotated.jwt({ iat: 92 });
				assert.propContains(await checker.check(input), { kind: "checked", source: "network" });
				assert.propContains(await checker.check({ ...input, offline: true }), {
					kind: "checked",
					source: "cache",
				});
				const stored = entries.get(key);
				if (!stored) throw new Error("Missing version record");
				entries.set(key, { ...stored, snapshot: { jwt: "", usableUntil: 120 } });
				assert.propContains(await checker.check(input), { kind: "checked", source: "network" });
				assert.strictEqual(requests, 4);
			},
		);

		QUnit.test("an overlapping transaction cannot return an older decision", async (assert) => {
			const f = await fixture();
			const cache = atomicCache();
			const gate = deferred();
			const started = deferred();
			const input = { status: reference(1), attesterId };
			const make = (jwt: string) =>
				createAttestationStatusValidator({
					engine: testEngine,
					clock: { now: () => 100 },
					cache: { store: cache.store, scope: "shared" },
					resolveSignerKeys: () => f.keys,
					httpClient: async () => response(jwt),
				});
			const older = make(await f.jwt());
			const newer = make(await f.jwt({ iat: 91, status_list: { bits: 1, lst: "eNpjAgAAAwAD" } }));
			cache.onCommit(async () => {
				started.resolve();
				await gate.promise;
			});
			const pending = older.check(input);
			await started.promise;
			cache.onCommit(undefined);
			assert.propContains(await newer.check(input), { kind: "checked", accepted: false });
			gate.resolve();
			assert.propContains(await pending, { kind: "invalid", reason: "list_rollback" });
			assert.strictEqual(cache.retries(), 1);
		});

		QUnit.test(
			"a cache hit overtaken during verification cannot return stale status",
			async (assert) => {
				const f = await fixture();
				const { store } = atomicCache();
				const gate = deferred();
				const started = deferred();
				const input = { status: reference(1), attesterId };
				const opts = {
					engine: testEngine,
					clock: { now: () => 100 },
					cache: { store, scope: "hit" },
					resolveSignerKeys: () => f.keys,
				};
				const current = createAttestationStatusValidator({
					...opts,
					httpClient: async () => response(await f.jwt()),
				});
				await current.check(input);
				const reader = createAttestationStatusValidator({
					...opts,
					mode: "cache-only",
					resolveSignerKeys: async () => {
						started.resolve();
						await gate.promise;
						return f.keys;
					},
				});
				const pending = reader.check({ ...input, offline: true });
				await started.promise;
				const newer = createAttestationStatusValidator({
					...opts,
					cache: { ...opts.cache, store: { ...store, get: async () => undefined } },
					httpClient: async () =>
						response(await f.jwt({ iat: 91, status_list: { bits: 1, lst: "eNpjAgAAAwAD" } })),
				});
				assert.propContains(await newer.check(input), { kind: "checked", accepted: false });
				gate.resolve();
				assert.propContains(await pending, { kind: "invalid", reason: "ordering_unavailable" });
			},
		);

		QUnit.test(
			"newer list evidence survives an invalid index, expiry and key rotation",
			async (assert) => {
				const f = await fixture();
				const rotated = await fixture();
				let now = 100;
				const clock = { now: () => now };
				const { store } = atomicCache(clock);
				let jwt = await f.jwt({ iat: 95, ttl: 1, exp: 101 });
				let keys = f.keys;
				const input = { status: reference(1), attesterId };
				const checker = createAttestationStatusValidator({
					engine: testEngine,
					clock,
					cache: { store, scope: "index" },
					resolveSignerKeys: () => keys,
					httpClient: async () => response(jwt),
				});
				assert.propContains(await checker.check({ ...input, status: reference(99) }), {
					kind: "invalid",
					reason: "index",
				});
				now = 101;
				keys = rotated.keys;
				jwt = await rotated.jwt({ iat: 94 });
				assert.propContains(await checker.check(input), {
					kind: "invalid",
					reason: "list_rollback",
				});
				jwt = await rotated.jwt({ iat: 96 });
				assert.propContains(await checker.check(input), { kind: "checked", accepted: true });
			},
		);

		QUnit.test(
			"equal issuance quarantines both versions and repairs bad snapshots safely",
			async (assert) => {
				const f = await fixture();
				const { entries, store, onCommit } = atomicCache();
				const input = { status: reference(1), attesterId };
				let jwt = await f.jwt();
				const opts = {
					engine: testEngine,
					clock: { now: () => 100 },
					resolveSignerKeys: () => f.keys,
					httpClient: async () => response(jwt),
				};
				const make = (adapter: AttestationStatusCache) =>
					createAttestationStatusValidator({
						...opts,
						cache: { store: adapter, scope: "conflict" },
					});
				const ordinary = make(store);
				await ordinary.check(input);
				const [key] = entries.keys();
				if (!key) throw new Error("Expected cache key");
				const entry = entries.get(key);
				if (!entry) throw new Error("Expected cache entry");
				entries.set(key, {
					...entry,
					snapshot: { jwt: await f.jwt({ iat: 89 }), usableUntil: 120 },
				});
				assert.propContains(await ordinary.check(input), { kind: "checked", source: "network" });
				assert.propContains(await ordinary.check({ ...input, offline: true }), {
					kind: "checked",
					source: "cache",
				});
				jwt = await f.jwt({ status_list: { bits: 1, lst: "eNpjAgAAAwAD" } });
				assert.propContains(await make({ ...store, get: async () => undefined }).check(input), {
					kind: "invalid",
					reason: "cache_conflict",
				});
				assert.propContains(await ordinary.check({ ...input, offline: true }), {
					kind: "invalid",
					reason: "cache_conflict",
				});
				jwt = await f.jwt({ iat: 91 });
				assert.propContains(await ordinary.check(input), { kind: "checked", accepted: true });
				const repaired = entries.get(key);
				if (!repaired) throw new Error("Expected repaired cache entry");
				entries.set(key, { ...repaired, snapshot: { jwt: "", usableUntil: 120 } });
				const gate = deferred();
				const reached = deferred();
				onCommit(async () => {
					reached.resolve();
					await gate.promise;
				});
				jwt = await f.jwt({ iat: 92 });
				const pending = ordinary.check(input);
				await reached.promise;
				onCommit(undefined);
				jwt = await f.jwt({ iat: 93, status_list: { bits: 1, lst: "eNpjAgAAAwAD" } });
				assert.propContains(await make(store).check(input), { kind: "checked", accepted: false });
				gate.resolve();
				assert.propContains(await pending, { kind: "invalid", reason: "list_rollback" });
				assert.propContains(await ordinary.check({ ...input, offline: true }), {
					kind: "checked",
					accepted: false,
				});
			},
		);

		QUnit.test("slow reads can fetch but cannot bypass ordering", async (assert) => {
			const f = await fixture();

			const clock = { now: () => 100 };
			const { store } = atomicCache(clock);
			const jwt = await f.jwt();
			const input = { status: reference(1), attesterId };
			let fetches = 0;
			const options = {
				engine: testEngine,
				clock,
				httpTimeoutMs: 120,
				resolveSignerKeys: () => f.keys,
				httpClient: async () => {
					fetches++;
					return response(jwt);
				},
			};
			const make = (adapter: AttestationStatusCache) =>
				createAttestationStatusValidator({
					...options,
					cache: { store: adapter, scope: "slow" },
				});
			assert.propContains(await make({ ...store, get: () => new Promise(() => {}) }).check(input), {
				kind: "checked",
				source: "network",
			});
			assert.strictEqual(fetches, 1);
			const slow = make({
				get: () => new Promise(() => {}),
				transact: () => new Promise(() => {}),
			});
			assert.propContains(await slow.check(input), {
				kind: "invalid",
				reason: "ordering_unavailable",
			});
			assert.strictEqual(fetches, 2);
		});

		QUnit.test("an ordering transaction cannot commit past its deadline", async (assert) => {
			const f = await fixture();
			let now = 100;
			const clock = { now: () => now };
			const { entries, store, onCommit } = atomicCache(clock);
			const jwt = await f.jwt();
			const input = { status: reference(1), attesterId };
			const gate = deferred();
			const started = deferred();
			onCommit(async () => {
				started.resolve();
				await gate.promise;
			});
			const checker = createAttestationStatusValidator({
				engine: testEngine,
				clock,
				httpTimeoutMs: 2000,
				resolveSignerKeys: () => f.keys,
				httpClient: async () => response(jwt),
				cache: { store, scope: "commit-deadline" },
			});
			const checking = checker.check(input);
			try {
				const early = await Promise.race([started.promise.then(() => undefined), checking]);
				if (early !== undefined) {
					assert.ok(false, `Check finished before commit hook: ${JSON.stringify(early)}`);
					return;
				}
				now = 103;
			} finally {
				gate.resolve();
			}
			assert.propContains(await checking, { kind: "invalid", reason: "ordering_unavailable" });
			assert.strictEqual(entries.size, 0);
		});

		QUnit.test("offline cancellation aborts the final ordering transaction", async (assert) => {
			const f = await fixture();
			const { store, onCommit } = atomicCache();
			const input = { status: reference(1), attesterId };
			const gate = deferred();
			const reached = deferred();
			const checkedAbort = deferred();
			const controller = new AbortController();
			const jwt = await f.jwt();
			const options = {
				engine: testEngine,
				clock: { now: () => 100 },
				resolveSignerKeys: () => f.keys,
			};
			const checker = createAttestationStatusValidator({
				...options,
				cache: { store, scope: "abort" },
				httpClient: async () => response(jwt),
			});
			await checker.check(input);
			onCommit(async () => {
				reached.resolve();
				await gate.promise;
			});
			const reader = createAttestationStatusValidator({
				...options,
				mode: "cache-only",
				cache: {
					scope: "abort",
					store: {
						...store,
						async transact(key, options, select) {
							try {
								return await store.transact(key, options, select);
							} finally {
								if (options.signal.aborted) checkedAbort.resolve();
							}
						},
					},
				},
			});
			const pending = reader.check({ ...input, offline: true, signal: controller.signal });
			await reached.promise;
			controller.abort();
			assert.deepEqual(await pending, { kind: "cancelled" });
			gate.resolve();
			await checkedAbort.promise;
		});

		QUnit.test(
			"coalesces list resolution without sharing index or cancellation",
			async (assert) => {
				const f = await fixture();
				const jwt = await f.jwt();
				const gate = deferred();
				const started = deferred();
				let fetches = 0;
				let verifications = 0;
				const checker = createAttestationStatusValidator({
					engine: testEngine,
					clock: { now: () => 100 },
					resolveSignerKeys: () => {
						verifications++;
						return f.keys;
					},
					httpClient: async () => {
						fetches++;
						started.resolve();
						await gate.promise;
						return response(jwt);
					},
				});
				const controller = new AbortController();
				const cancelled = checker.check({
					status: reference(1),
					attesterId,
					signal: controller.signal,
				});
				await started.promise;
				const valid = checker.check({ status: reference(1), attesterId });
				const revoked = checker.check({ status: reference(0), attesterId });
				controller.abort();
				assert.deepEqual(await cancelled, { kind: "cancelled" });
				gate.resolve();
				assert.propContains(await valid, { kind: "checked", accepted: true });
				assert.propContains(await revoked, { kind: "checked", accepted: false });
				assert.strictEqual(fetches, 1);
				assert.strictEqual(verifications, 1);
			},
		);

		QUnit.test("signed ttl revalidates a longer-lived HTTP representation", async (assert) => {
			const f = await fixture();
			let now = 100;
			const clock = { now: () => now };
			const cache = { store: atomicCache(clock).store, scope: "http" };
			let origin = await f.jwt({ ttl: 5 });
			let httpSnapshot: string | undefined;
			let requests = 0;
			const options = { engine: testEngine, clock, cache, resolveSignerKeys: () => f.keys };
			const checker = createAttestationStatusValidator({
				...options,
				httpClient: async (_url, init) => {
					if (!httpSnapshot || (init && "cache" in init && init.cache === "no-cache")) {
						requests++;
						httpSnapshot = origin;
					}
					return new Response(httpSnapshot, {
						headers: { "content-type": mediaType, "cache-control": "max-age=600" },
					});
				},
			});
			const input = { status: reference(1), attesterId };
			assert.propContains(await checker.check(input), { accepted: true });
			now = 104;
			assert.propContains(
				await createAttestationStatusValidator({ ...options, mode: "cache-only" }).check(input),
				{ source: "cache" },
			);
			assert.strictEqual(requests, 1);
			now = 105;
			assert.propContains(await checker.check(input), { accepted: true });
			assert.strictEqual(requests, 2, "unchanged representation is revalidated");
			origin = await f.jwt({ iat: 106, ttl: 5, status_list: { bits: 1, lst: "eNpjAgAAAwAD" } });
			now = 110;
			assert.propContains(await checker.check(input), { accepted: false });
			assert.strictEqual(requests, 3);
		});

		QUnit.test("concurrent refreshes preserve the longest ordering deadline", async (assert) => {
			const f = await fixture();
			let now = 100;
			const clock = { now: () => now };
			const { store, entries } = atomicCache(clock);
			const options = {
				engine: testEngine,
				clock,
				cache: { store, scope: "race" },
				resolveSignerKeys: () => f.keys,
			};
			const older = await f.jwt({ iat: 95, ttl: 200, exp: 1000 });
			const newer = await f.jwt({ iat: 96, ttl: 1, exp: 1000 });
			const started = deferred(),
				release = deferred();
			const fast = createAttestationStatusValidator({
				...options,
				httpClient: async () => response(older),
			});
			const slow = createAttestationStatusValidator({
				...options,
				httpClient: async () => {
					started.resolve();
					await release.promise;
					return response(newer);
				},
			});
			const input = { status: reference(1), attesterId };
			const pending = slow.check(input);
			await started.promise;
			assert.propContains(await fast.check(input), { kind: "checked" });
			release.resolve();
			assert.propContains(await pending, { kind: "checked" });
			const [entry] = entries.values();
			assert.strictEqual(entry?.snapshot?.usableUntil, 101);
			assert.strictEqual(entry?.version.retainUntil, 600);
			now = 402;
			assert.propContains(await fast.check(input), { kind: "invalid", reason: "list_rollback" });
		});

		QUnit.test("keeps ordering evidence after a full cache reuse window", async (assert) => {
			const f = await fixture();
			let now = 100;
			const clock = { now: () => now };
			const { entries, store } = atomicCache(clock);
			const input = { status: reference(1), attesterId };
			let jwt = await f.jwt({
				iat: 95,
				ttl: 300,
				exp: 1000,
				status_list: { bits: 1, lst: "eNpjAgAAAwAD" },
			});
			const checker = createAttestationStatusValidator({
				engine: testEngine,
				clock,
				cache: { store, scope: "ordering-retention" },
				resolveSignerKeys: () => f.keys,
				httpClient: async () => response(jwt),
			});
			assert.propContains(await checker.check(input), { kind: "checked", accepted: false });
			const [entry] = entries.values();
			assert.strictEqual(entry?.snapshot?.usableUntil, 400);
			assert.strictEqual(entry?.version.retainUntil, 700);
			now = 400;
			assert.propContains(await checker.check({ ...input, offline: true }), {
				kind: "unavailable",
				reason: "cache_miss",
			});
			jwt = await f.jwt({ iat: 94, ttl: 300, exp: 1000 });
			assert.propContains(await checker.check(input), { kind: "invalid", reason: "list_rollback" });
		});

		QUnit.test(
			"default NumericDates preserve fractional expiry and short commit budgets",
			async (assert) => {
				const f = await fixture();
				const expires = await f.jwt({ exp: 100.5 });
				const fresh = await f.jwt();
				const input = { status: reference(1), attesterId };
				const readTime = Date.now;
				const options = { engine: testEngine, resolveSignerKeys: () => f.keys };
				try {
					Date.now = () => 100_800;
					const expired = createAttestationStatusValidator({
						...options,
						httpClient: async () => response(expires),
					});
					assert.propContains(await expired.check(input), { kind: "invalid", reason: "expired" });
					Date.now = () => 100_950;
					const cache = atomicCache({ now: () => Date.now() / 1000 });
					const short = createAttestationStatusValidator({
						...options,
						httpTimeoutMs: 120,
						cache: { scope: "fractional", store: cache.store },
						httpClient: async () => response(fresh),
					});
					assert.propContains(await short.check(input), { kind: "checked", accepted: true });
				} finally {
					Date.now = readTime;
				}
			},
		);

		QUnit.test("HTTP cache fallback preserves signed bounds and no-store", async (assert) => {
			const f = await fixture();
			const input = { status: reference(1), attesterId };
			for (const [headers, signed, reusable] of [
				[
					{
						"cache-control": 'note="example, max-age=600, end"',
						expires: new Date(99_000).toUTCString(),
					},
					false,
					false,
				],
				[
					{ "cache-control": "max-age-policy=600", expires: new Date(120_000).toUTCString() },
					false,
					true,
				],
				[{ "cache-control": 'note="comma, \\"quote\\"", MAX-AGE="10"' }, false, true],
				[{ "cache-control": 'note="no-store, no-cache, end", max-age=10' }, false, true],
				[{ "cache-control": 'note="unclosed, max-age=600' }, false, false],
				[{ "cache-control": 'max-age="10,20"' }, false, false],
				[{ "cache-control": "max-age=10, max-age=20" }, false, false],
				[{ "cache-control": "max-age=0" }, false, false],
				[{ "cache-control": "max-age=10", age: "10" }, false, false],
				[{ "cache-control": "no-cache" }, false, false],
				[{ expires: new Date(100_000).toUTCString() }, false, false],
				[{ "cache-control": "max-age=10", age: "2" }, false, true],
				[{ "cache-control": "max-age=0" }, true, true],
				[{ "cache-control": "no-store" }, true, false],
			] as const) {
				const jwt = await f.jwt(signed ? {} : { ttl: undefined, exp: undefined });
				const { entries, store } = atomicCache();
				const checker = createAttestationStatusValidator({
					engine: testEngine,
					clock: { now: () => 100 },
					cache: { scope: "http", store },
					resolveSignerKeys: () => f.keys,
					httpClient: async () =>
						new Response(jwt, { headers: { "content-type": mediaType, ...headers } }),
				});
				await checker.check(input);
				if ("cache-control" in headers && headers["cache-control"] === "no-store") {
					const [entry] = entries.values();
					assert.true(Boolean(entry));
					assert.strictEqual(entry?.snapshot, undefined);
				}
				assert.strictEqual(
					(await checker.check({ ...input, offline: true })).kind,
					reusable ? "checked" : "unavailable",
					JSON.stringify(headers),
				);
			}
		});

		QUnit.test("HTTP age includes final-hop response delay", async (assert) => {
			const f = await fixture();
			const jwt = await f.jwt({ ttl: undefined, exp: undefined });
			const { entries, store } = atomicCache();
			const checker = createAttestationStatusValidator({
				engine: testEngine,
				clock: { now: () => 100 },
				cache: { scope: "age", store },
				resolveSignerKeys: () => f.keys,
				httpClient: async () => {
					await new Promise<void>((resolve) => setTimeout(resolve, 1100));
					return new Response(jwt, {
						headers: { "content-type": mediaType, "cache-control": "max-age=10", age: "9" },
					});
				},
			});
			assert.propContains(await checker.check({ status: reference(1), attesterId }), {
				kind: "checked",
			});
			const [entry] = entries.values();
			assert.true(Boolean(entry));
			assert.strictEqual(entry?.snapshot, undefined);
		});

		QUnit.test(
			"bounded transport, redirects, failures, and cancellation remain distinct",
			async (assert) => {
				const f = await fixture();
				const token = await f.jwt();
				let calls = 0;
				let mode = "redirect";
				const checker = createAttestationStatusValidator({
					engine: testEngine,
					clock: { now: () => 100 },
					resolveSignerKeys: () => f.keys,
					allowedHosts: ["lists.example"],
					httpTimeoutMs: 500,
					httpClient: async (input, init) => {
						calls++;
						assert.strictEqual(init?.redirect, "manual");
						if (mode === "blocked")
							return new Response(null, {
								status: 302,
								headers: { location: "https://elsewhere.example/" },
							});
						if (mode === "error") throw new TypeError("network error");
						if (mode === "type") return response(token, "text/html");
						if (mode === "loop" || String(input) === uri)
							return new Response(null, { status: 302, headers: { location: "/copy" } });
						return response(token);
					},
				});
				const input = { status: reference(0), attesterId };
				assert.strictEqual(
					(await checker.check({ ...input, status: reference(0, "https://elsewhere.example/") }))
						.kind,
					"invalid",
				);
				assert.strictEqual(calls, 0);
				assert.strictEqual((await checker.check(input)).kind, "checked");
				assert.strictEqual(calls, 2);
				mode = "blocked";
				assert.strictEqual((await checker.check(input)).kind, "invalid");
				assert.strictEqual(calls, 3);
				mode = "loop";
				assert.strictEqual((await checker.check(input)).kind, "invalid");
				assert.strictEqual(calls, 7);
				mode = "type";
				assert.strictEqual((await checker.check(input)).kind, "invalid");
				mode = "error";
				assert.strictEqual((await checker.check(input)).kind, "unavailable");
				const stopped = createAttestationStatusValidator({
					engine: testEngine,
					resolveSignerKeys: () => f.keys,
					httpTimeoutMs: 15,
					httpClient: () => new Promise(() => {}),
				});
				assert.propContains(await stopped.check(input), {
					kind: "unavailable",
					reason: "retrieval_timeout",
				});
				const controller = new AbortController();
				const pending = stopped.check({ ...input, signal: controller.signal });
				controller.abort();
				assert.strictEqual((await pending).kind, "cancelled");
			},
		);
	});
}
