import {
	assertStorageView,
	bindFederationOptions,
	cloneData,
	decodeEntityConfiguration,
	entityId,
	fetchEntityConfiguration,
	JwsService,
	signEntityConfiguration,
	validateJwkSetUseRequirement,
	validateTrustChain,
	verifyClientAssertion,
} from "@oidfed/core";
import { type CryptoEngine, CryptoError, StaticKeyring, utf8Decode } from "@oidfed/crypto";
import { createWebCryptoEngine } from "@oidfed/crypto/web";
import type QUnit from "qunit";
import { MemoryCache } from "../../../../packages/core/src/storage/cache.js";
import { cacheStorage, memoryStorage, replayStorage } from "../../../storage-fixtures.js";
import { cryptoFixture } from "../../fixtures/crypto.js";
import { signProtocolFixture } from "../../fixtures/protocol-jwt.js";
import { generateSigningKey } from "../../fixtures/software-crypto.js";

export default async function register(qunit: QUnit) {
	const engine = createWebCryptoEngine();
	const f = await cryptoFixture();
	const entry = await new StaticKeyring({ signers: { federation: f.signer } }).entry("federation");
	const service = new JwsService({ engine, clock: { now: () => 1500 } });
	const payload = { iss: "https://issuer.example", iat: 1000, exp: 2000 };
	qunit.module("core / injected JWT service", () => {
		qunit.test("client assertion identifiers apply to the complete published JWKS", async (a) => {
			const claims = {
				iss: "client",
				sub: "client",
				aud: "receiver",
				iat: 1400,
				exp: 2000,
				jti: "assertion",
			};
			const options = { engine, clock: { now: () => 1500 } };
			const anonymous = await signProtocolFixture(claims, entry, {
				typ: "JWT",
				extraHeaders: { kid: undefined },
			});
			const keyed = await service.signJwt(entry, claims, { typ: "JWT" });
			const unlabeled = { ...f.publicJwk };
			delete unlabeled.kid;
			a.true(
				(await verifyClientAssertion(anonymous, { keys: [unlabeled] }, "receiver", options)).ok,
			);
			a.false(
				(
					await verifyClientAssertion(
						anonymous,
						{ keys: [unlabeled, { kty: "RSA", use: "enc" }] },
						"receiver",
						options,
					)
				).ok,
			);
			a.false((await verifyClientAssertion(keyed, { keys: [unlabeled] }, "receiver", options)).ok);
			a.true((await verifyClientAssertion(keyed, entry.publishedJwks, "receiver", options)).ok);
		});
		qunit.test("Ed25519 counts as a signing algorithm in mixed-use JWKS", (a) => {
			const signing = { kty: "OKP", crv: "Ed25519", alg: "Ed25519" };
			const encryption = { kty: "RSA", use: "enc" };
			a.true(validateJwkSetUseRequirement([signing]).ok);
			a.false(validateJwkSetUseRequirement([signing, encryption]).ok);
			a.true(validateJwkSetUseRequirement([{ ...signing, use: "sig" }, encryption]).ok);
		});
		qunit.test(
			"a configured compact limit survives signing, inspection and chain validation",
			async (a) => {
				const id = entityId("https://anchor.example");
				const options = {
					engine,
					clock: { now: () => 1500 },
					maxCompactBytes: 650000,
					verboseErrors: true,
				};
				const config = {
					entityId: id,
					signer: entry,
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${id}/fetch`,
							federation_list_endpoint: `${id}/list`,
						},
					},
					additionalClaims: { example: "x".repeat(400000) },
					...options,
				};
				const token = await signEntityConfiguration(config);
				const anchors = new Map([[id, { jwks: entry.publishedJwks }]]);
				a.false(decodeEntityConfiguration(token).ok);
				a.true(decodeEntityConfiguration(token, { maxCompactBytes: token.length }).ok);
				a.false(decodeEntityConfiguration(token, { maxCompactBytes: token.length - 1 }).ok);
				await a.rejects(
					signEntityConfiguration({ ...config, maxCompactBytes: token.length - 1 }),
					CryptoError,
				);
				let fetches = 0;
				const fetchOptions = {
					...options,
					maxResponseBytes: token.length,
					storage: cacheStorage(new MemoryCache({ clock: options.clock })),
					httpClient: async () => {
						fetches++;
						return new Response(token, {
							headers: { "content-type": "application/entity-statement+jwt" },
						});
					},
				};
				a.true((await fetchEntityConfiguration(id, fetchOptions)).ok);
				a.true((await fetchEntityConfiguration(id, fetchOptions)).ok);
				a.equal(fetches, 1, "the cache can inspect a token above its default limit");
				a.false(
					(
						await fetchEntityConfiguration(id, {
							...fetchOptions,
							storage: cacheStorage(new MemoryCache()),
							maxResponseBytes: token.length - 1,
						})
					).ok,
				);
				const chain = await validateTrustChain([token], anchors, options);
				a.true(chain.valid, chain.valid ? "validated" : JSON.stringify(chain.errors));
				a.false(
					(
						await validateTrustChain([token], anchors, {
							...options,
							maxCompactBytes: token.length - 1,
						})
					).valid,
				);
			},
		);
		qunit.test(
			"memory storage uses its compact limit for Trust Mark reads and revocation",
			async (a) => {
				const subject = entityId("https://holder.example");
				const type = "https://marks.example/accredited";
				const jwt = await new JwsService({ engine, maxCompactBytes: 650000 }).signJwt(
					entry,
					{ ...payload, sub: subject, trust_mark_type: type, example: "x".repeat(400000) },
					{ typ: "trust-mark+jwt" },
				);
				const store = memoryStorage({ trustMarks: true, ...{ maxCompactBytes: jwt.length } });
				await store.transaction((tx) => {
					assertStorageView(tx, ["trustMark:write"], "Test issue");
					return tx.trustMark.issue({
						jwt,
						issuedAt: 1000,
						expiresAt: 2000,
						active: true,
						subject,
						trustMarkType: type,
					});
				});
				a.equal(
					(await store.readSnapshot((tx) => tx.trustMark!.candidates({ issuer: payload.iss })))
						.length,
					1,
				);
				a.true(await store.trustMark!.hasAny(subject, 1500));
				await store.transaction((tx) => {
					assertStorageView(tx, ["trustMark:write"], "Test revoke");
					return tx.trustMark.revoke(type, subject, 1500, payload.iss);
				});
				a.false(await store.trustMark!.hasAny(subject, 1500));
			},
		);
		qunit.test("a clock failure after replay storage returns a typed failure", async (a) => {
			let now = 1500;
			const token = await service.signJwt(
				entry,
				{ iss: "client", sub: "client", aud: "receiver", iat: 1400, exp: 2000, jti: "one" },
				{ typ: "JWT" },
			);
			const checked = await verifyClientAssertion(token, entry.publishedJwks, "receiver", {
				engine,
				clock: { now: () => now },
				storage: replayStorage({
					useJti: async () => {
						now = NaN;
						return true;
					},
				}),
			});
			a.false(checked.ok);
			if (!checked.ok) a.equal(checked.error.code, "ERR_INVALID_CLOCK");
		});
		qunit.test("bound options retain the host engine and narrow cryptographic policy", (a) => {
			const other = { ...engine };
			const options = bindFederationOptions(
				{ engine },
				{
					allowedAlgorithms: ["ES256", "RS256"],
					maxCompactBytes: 4096,
					maxVerificationCandidates: 4,
				},
				{
					allowedAlgorithms: ["ES256", "PS256"],
					maxCompactBytes: 8192,
					maxVerificationCandidates: 2,
					...{ engine: other },
				},
			);
			a.strictEqual(options.engine, engine);
			a.deepEqual(options.allowedAlgorithms, ["ES256"]);
			a.equal(options.maxCompactBytes, 4096);
			a.equal(options.maxVerificationCandidates, 2);
		});

		qunit.test("token types and key omission use explicit profiles", async (a) => {
			const noKid = { ...f.publicJwk };
			delete noKid.kid;
			const token = await signProtocolFixture(payload, entry, {
				extraHeaders: { kid: undefined, typ: undefined },
			});
			const profile = { typ: "absent", keyId: "allow-single-key" } as const;
			a.true((await service.verifyJwt(token, { keys: [noKid] }, profile)).ok);
			a.false(
				(await service.verifyJwt(token, { keys: [noKid, { kty: "unsupported" }] }, profile)).ok,
				"count the complete published set",
			);
			a.false(
				(await service.verifyJwt(token, { keys: [noKid] }, { typ: "absent", keyId: "required" }))
					.ok,
			);
			a.false(
				(
					await service.verifyJwt(
						token,
						{ keys: [noKid] },
						{ typ: { expected: "JWT" }, keyId: "allow-single-key" },
					)
				).ok,
			);
		});
		qunit.test(
			"named verification keys precede unlabelled fallback under a single budget",
			async (a) => {
				const token = await service.signJwt(entry, payload, { typ: "JWT" });
				const other = await generateSigningKey();
				const { kid: _otherKid, ...otherMaterial } = other.publicKey;
				const { kid, ...signerMaterial } = f.publicJwk;
				const limited = new JwsService({
					engine,
					clock: { now: () => 1500 },
					maxVerificationCandidates: 1,
				});
				const profile = { typ: "any", keyId: "allow-unidentified-keys" } as const;
				for (const keys of [
					[otherMaterial, f.publicJwk],
					[f.publicJwk, otherMaterial],
				]) {
					a.true((await limited.verifyJwt(token, { keys }, profile)).ok);
				}
				const keys = [signerMaterial, { ...otherMaterial, kid }];
				a.false(
					(await limited.verifyJwt(token, { keys }, profile)).ok,
					"an attempted named key consumes the shared budget",
				);
				a.true(
					(await service.verifyJwt(token, { keys }, profile)).ok,
					"the unlabelled signing key can still verify",
				);
			},
		);
		qunit.test(
			"duplicate identifiers try eligible candidates within a resource budget",
			async (a) => {
				const wrong = { ...f.publicJwk, x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" };
				const token = await service.signJwt(entry, payload, { typ: "JWT" });
				const profile = { typ: { expected: "JWT" }, keyId: "required" } as const;
				a.true((await service.verifyJwt(token, { keys: [wrong, f.publicJwk] }, profile)).ok);
				const limited = new JwsService({
					engine,
					clock: { now: () => 1500 },
					maxVerificationCandidates: 1,
				});
				a.false((await limited.verifyJwt(token, { keys: [wrong, f.publicJwk] }, profile)).ok);
			},
		);
		qunit.test(
			"a backend's truthy result and operational rejection never authenticate a token",
			async (a) => {
				const token = await service.signJwt(entry, payload, { typ: "JWT" });
				const profile = { typ: "any", keyId: "required" } as const;
				for (const verify of [
					async () => ({ valid: true }),
					async () => {
						throw new Error("backend unavailable");
					},
				]) {
					const faulty = new JwsService({
						engine: {
							...engine,
							verify: verify as unknown as CryptoEngine["verify"],
						},
					});
					const result = await faulty.verifyJwt(token, entry.publishedJwks, profile);
					a.false(result.ok);
					if (!result.ok) a.equal(result.error.code, "ERR_CRYPTO_OPERATION_FAILED");
				}
			},
		);
		qunit.test("finite clocks, dates, audience and deployment policy are enforced", async (a) => {
			const token = await service.signJwt(
				entry,
				{ ...payload, aud: ["receiver", "other"] },
				{ typ: "JWT" },
			);
			a.true(
				(
					await service.verifyJwt(token, entry.publishedJwks, {
						typ: "any",
						keyId: "required",
						audience: { expected: "receiver", mode: "contains" },
					})
				).ok,
			);
			a.false(
				(
					await service.verifyJwt(token, entry.publishedJwks, {
						typ: "any",
						keyId: "required",
						audience: { expected: "receiver", mode: "only" },
					})
				).ok,
			);
			a.false(
				(
					await service.verifyJwt(
						token,
						entry.publishedJwks,
						{ typ: "any", keyId: "required" },
						{ allowedAlgorithms: ["RS256"] },
					)
				).ok,
			);
			const result = await new JwsService({ engine, clock: { now: () => NaN } }).verifyJwt(
				token,
				entry.publishedJwks,
				{ typ: "any", keyId: "required" },
			);
			a.false(result.ok);
			if (!result.ok) a.equal(result.error.code, "ERR_INVALID_CLOCK");
			const malformed = await signProtocolFixture({ ...payload, exp: "2000" }, entry);
			a.false(
				(await service.verifyJwt(malformed, entry.publishedJwks, { typ: "any", keyId: "required" }))
					.ok,
			);
		});
		qunit.test(
			"portable data copies preserve graph identity, binary views and safe member names",
			(a) => {
				const shared = { value: 1 };
				const bytes = new Uint8Array([1, 2, 3]);
				const graph = {
					shared,
					alias: shared,
					map: new Map([[shared, shared]]),
					set: new Set([shared]),
					bytes,
					view: new DataView(bytes.buffer, 1, 2),
					cycle: {} as unknown,
				};
				graph.cycle = graph;
				Object.defineProperty(shared, "__proto__", { value: { polluted: true }, enumerable: true });
				const copy = cloneData(graph);
				a.notStrictEqual(copy, graph);
				a.strictEqual(copy.shared, copy.alias);
				a.strictEqual(copy.map.get(copy.shared), copy.shared);
				a.true(copy.set.has(copy.shared));
				a.strictEqual(copy.cycle, copy);
				a.strictEqual(copy.bytes.buffer, copy.view.buffer);
				a.notStrictEqual(copy.bytes.buffer, bytes.buffer);
				a.strictEqual(Object.getPrototypeOf(copy.shared), Object.prototype);
				a.true(Object.hasOwn(copy.shared, "__proto__"));
				a.throws(() => cloneData({ callback() {} }), TypeError);
				a.equal(utf8Decode(new Uint8Array([0xe2, 0x82, 0x41]), { fatal: false }), "\ufffdA");
			},
		);
	});
}
