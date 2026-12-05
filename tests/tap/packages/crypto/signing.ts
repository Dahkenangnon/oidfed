import {
	assertVerificationKey,
	type BuiltinJwsAlgorithm,
	CompactJwsSizeError,
	CryptoError,
	CryptoUnsupportedError,
	DEFAULT_MAX_COMPACT_JWS_BYTES,
	derToJws,
	encodeBase64url,
	JWS_ALGORITHMS,
	type Jwk,
	jwkThumbprint,
	jwsToDer,
	ML_DSA_ALGORITHMS,
	parseCompactJws,
	type Signer,
	signatureByteLength,
	signCompactJws,
	toPublicJwk,
	utf8Encode,
} from "@oidfed/crypto";
import { createJoseEngine } from "@oidfed/crypto/jose";
import { createWebCryptoEngine, SoftwareSigner, type WebCryptoLike } from "@oidfed/crypto/web";
import { CompactSign, calculateJwkThumbprint, compactVerify, exportJWK } from "jose";
import type QUnit from "qunit";
import { cryptoFixture, cryptoInput } from "../../fixtures/crypto.js";
import { engine, errorCode, header, payload } from "./fixtures.js";

export default async (qunit: QUnit) => {
	const { module, test } = qunit;

	let edwards = true;
	try {
		await cryptoFixture("Ed25519");
	} catch (cause) {
		if (!(cause instanceof Error) || cause.name !== "NotSupportedError") throw cause;
		edwards = false;
	}
	const unsupported = new Set<string>();
	for (const algorithm of ML_DSA_ALGORITHMS) {
		try {
			await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
		} catch (cause) {
			if (!(cause instanceof Error) || cause.name !== "NotSupportedError") throw cause;
			unsupported.add(algorithm);
		}
	}
	module("crypto / engines and signing", () => {
		for (const algorithm of JWS_ALGORITHMS) {
			const register =
				(algorithm.startsWith("Ed") && !edwards) || unsupported.has(algorithm) ? test.skip : test;
			register(`interoperates with JOSE using ${algorithm}`, async (a) => {
				const f = await cryptoFixture(algorithm);
				const backend = createWebCryptoEngine(undefined, { algorithms: [algorithm] });
				const jose = createJoseEngine(undefined, { algorithms: [algorithm] });
				const token = await signCompactJws(payload, header(f.signer), f.signer);
				a.equal(
					(await compactVerify(token, f.pair.publicKey, { algorithms: [algorithm] }))
						.protectedHeader.alg,
					algorithm,
				);
				const reference = await new CompactSign(utf8Encode(JSON.stringify(payload)))
					.setProtectedHeader(header(f.signer))
					.sign(f.pair.privateKey);
				for (const adapter of [backend, jose]) {
					for (const jwt of [token, reference])
						a.true(await adapter.verify(cryptoInput(jwt, f.publicJwk)));
					const parsed = parseCompactJws(token);
					const corrupted = `${encodeBase64url(utf8Encode(JSON.stringify(parsed.header)))}.${encodeBase64url(utf8Encode(JSON.stringify({ ...payload, sub: "tampered" })))}.${encodeBase64url(parsed.signature)}`;
					a.false(await adapter.verify(cryptoInput(corrupted, f.publicJwk)));
				}
				a.equal(
					encodeBase64url(await jwkThumbprint(backend, f.publicJwk)),
					await calculateJwkThumbprint(f.pair.publicKey),
				);
				a.equal(
					signatureByteLength(f.publicJwk, algorithm),
					parseCompactJws(token).signature.length,
				);
				if (algorithm.startsWith("ES")) {
					const sig = parseCompactJws(token).signature;
					a.deepEqual(derToJws(jwsToDer(sig, algorithm), algorithm), sig);
				}
			});
		}
		(edwards ? test : test.skip)(
			"imports Ed25519 signing keys with an explicit JOSE use",
			async (a) => {
				const f = await cryptoFixture("Ed25519");
				const signer = new SoftwareSigner({ ...f.privateJwk, use: "sig", key_ops: ["sign"] });
				const compact = await signCompactJws(payload, header(signer), signer);
				const engine = createWebCryptoEngine(undefined, { algorithms: ["Ed25519"] });
				const input = cryptoInput(compact, signer.publicJwk);
				a.equal(signer.publicJwk.use, "sig");
				a.true(await engine.verify(input));
				a.throws(() => new SoftwareSigner({ ...f.privateJwk, use: "enc" }), CryptoError);
				await a.rejects(
					engine.verify({ ...input, key: { ...input.key, key_ops: ["encrypt"] } }),
					CryptoError,
				);
			},
		);

		test("verifies authoritative bytes consistently across adapters", async (a) => {
			const f = await cryptoFixture();
			const compact = await signCompactJws(payload, header(f.signer), f.signer);
			const input = cryptoInput(compact, f.publicJwk);
			const signature = input.signature.slice();
			signature[0] = (signature[0] ?? 0) ^ 255;
			const changedPayload = utf8Encode(
				`${compact.split(".")[0]}.${encodeBase64url(utf8Encode(JSON.stringify({ ...payload, sub: "changed" })))}`,
			);
			for (const adapter of [engine, createJoseEngine()]) {
				a.true(await adapter.verify(input));
				// A stale field supplied by an older JavaScript caller must never override the bytes.
				const stale = { ...input, signature, compact };
				a.false(await adapter.verify(stale));
				a.false(await adapter.verify({ ...input, signingInput: changedPayload }));
			}
			await a.rejects(
				createJoseEngine().verify({ ...input, signingInput: new Uint8Array([255]) }),
				errorCode("MALFORMED_JWS"),
			);
			await a.rejects(
				createJoseEngine().verify({ ...input, signature: null as unknown as Uint8Array }),
				errorCode("MALFORMED_JWS"),
			);
		});
		test("accepts a protocol public key and protected header without kid", async (a) => {
			const f = await cryptoFixture();
			const key = { ...(await exportJWK(f.pair.publicKey)) } as Jwk;
			const compact = await new CompactSign(utf8Encode(JSON.stringify(payload)))
				.setProtectedHeader({ alg: "ES256" })
				.sign(f.pair.privateKey);
			a.equal(parseCompactJws(compact).header.kid, undefined);
			a.true(await engine.verify(cryptoInput(compact, key)));
			a.strictEqual(assertVerificationKey(key, "ES256"), key);
		});
		test("signs through a nonextractable host key without private-key export", async (a) => {
			const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
				"sign",
				"verify",
			]);
			const publicJwk = {
				...toPublicJwk({ ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kty: "EC" }),
				kid: "opaque",
				alg: "ES256" as const,
			};
			const signer: Signer = {
				publicJwk,
				async sign(data) {
					return new Uint8Array(
						await crypto.subtle.sign(
							{ name: "ECDSA", hash: "SHA-256" },
							pair.privateKey,
							new Uint8Array(data).buffer,
						),
					);
				},
			};
			a.false(pair.privateKey.extractable);
			a.true(
				await engine.verify(
					cryptoInput(await signCompactJws(payload, header(signer), signer), publicJwk),
				),
			);
		});
		test("imports using explicit backend algorithms after enforcing JWK agreement", async (a) => {
			const f = await cryptoFixture();
			let imports = 0;
			const implementation: WebCryptoLike<Awaited<ReturnType<typeof crypto.subtle.importKey>>> = {
				subtle: {
					async importKey(format, key, algorithm, extractable, usages) {
						imports++;
						a.false(Object.hasOwn(key, "alg"), "Do not forward JOSE labels to native JWK parsers");
						return crypto.subtle.importKey(format, key, algorithm, extractable, usages);
					},
					verify: crypto.subtle.verify.bind(crypto.subtle),
					sign: crypto.subtle.sign.bind(crypto.subtle),
					digest: crypto.subtle.digest.bind(crypto.subtle),
				},
				getRandomValues: crypto.getRandomValues.bind(crypto),
			};
			const signer = new SoftwareSigner(f.privateJwk, implementation);
			const backend = createWebCryptoEngine(implementation);
			const input = cryptoInput(await signCompactJws({}, header(signer), signer), signer.publicJwk);
			a.true(await backend.verify(input));
			a.equal(signer.publicJwk.alg, "ES256", "Keep algorithm metadata on the public identity");
			const before = imports;
			await a.rejects(
				backend.verify({ ...input, key: { ...input.key, alg: "ES384" } }),
				errorCode("MALFORMED_KEY"),
			);
			a.equal(imports, before, "Reject conflicting algorithms before reaching the backend");
		});
		test("detaches supported private import fields without retaining unknown metadata", async (a) => {
			const f = await cryptoFixture();
			const cyclic: Record<string, unknown> = {};
			cyclic.self = cyclic;
			const original = {
				...f.privateJwk,
				d: f.privateJwk.d as string,
				key_ops: ["sign"],
				x5c: ["certificate"],
				ext: false,
				oth: [{ r: "AQ", d: "Ag", t: "Aw" }],
				ignoredMetadata: cyclic,
			};
			let imported: Record<string, unknown> | undefined;
			const backend: WebCryptoLike = {
				subtle: {
					importKey: async (_format, key) => {
						imported = key as Record<string, unknown>;
						return {};
					},
					sign: async () => new ArrayBuffer(64),
					verify: async () => true,
					digest: async () => new ArrayBuffer(32),
				},
				getRandomValues: (value) => value,
			};
			const signer = new SoftwareSigner(original, backend);
			original.d = "changed";
			original.key_ops[0] = "decrypt";
			original.x5c[0] = "changed";
			original.oth[0]!.r = "changed";
			await signer.sign(new Uint8Array([97]));
			a.equal(imported?.d, f.privateJwk.d);
			a.deepEqual(imported?.key_ops, ["sign"]);
			a.deepEqual(imported?.x5c, ["certificate"]);
			a.deepEqual(imported?.oth, [{ r: "AQ", d: "Ag", t: "Aw" }]);
			a.strictEqual(imported?.ext, false);
			a.false(Object.hasOwn(imported!, "ignoredMetadata"));
			a.deepEqual(signer.publicJwk.key_ops, ["verify"]);
			for (const changes of [
				{ p: 1 },
				{ ext: "false" },
				{ oth: {} },
				{ oth: [null] },
				{ oth: [[1]] },
				{ oth: [{ r: 1, d: "Ag", t: "Aw" }] },
			])
				a.throws(
					() => new SoftwareSigner({ ...f.privateJwk, ...changes }, backend),
					errorCode("MALFORMED_KEY"),
				);
		});
		test("captures serialized input before an asynchronous signer mutates caller objects", async (a) => {
			const f = await cryptoFixture();
			const claims = { ...payload };
			const h = header(f.signer);
			const signer: Signer = {
				publicJwk: f.signer.publicJwk,
				async sign(data) {
					claims.sub = "changed";
					h.typ = "changed";
					return f.signer.sign(data);
				},
			};
			const token = await signCompactJws(claims, h, signer);
			a.equal(parseCompactJws(token).payload.sub, payload.sub);
			a.equal(parseCompactJws(token).header.typ, "entity-statement+jwt");
			a.true(await engine.verify(cryptoInput(token, f.publicJwk)));
		});
		test("rejects invalid signer output and serialized header drift", async (a) => {
			const f = await cryptoFixture();
			for (const output of [new Uint8Array(0), new Uint8Array(63), "JWT"]) {
				await a.rejects(
					signCompactJws(payload, header(f.signer), {
						publicJwk: f.signer.publicJwk,
						sign: async () => output as Uint8Array,
					}),
					errorCode("SIGNER_CONTRACT_VIOLATION"),
				);
			}
			await a.rejects(
				signCompactJws(
					payload,
					{ ...header(f.signer), toJSON: () => ({ alg: "ES256", kid: "other" }) },
					f.signer,
				),
				errorCode("SIGNER_CONTRACT_VIOLATION"),
			);
			await a.rejects(
				signCompactJws(payload, { ...header(f.signer), alg: "PS256" }, f.signer),
				errorCode("SIGNER_CONTRACT_VIOLATION"),
			);
		});
		test("bounds compact tokens before calling a signer and rejects invalid JSON shapes", async (a) => {
			const f = await cryptoFixture();
			let calls = 0;
			const signer: Signer = {
				publicJwk: f.signer.publicJwk,
				sign: async () => {
					calls++;
					return new Uint8Array(64);
				},
			};
			await a.rejects(
				signCompactJws({ x: "x".repeat(DEFAULT_MAX_COMPACT_JWS_BYTES) }, header(signer), signer),
				errorCode("MALFORMED_JWS"),
			);
			await a.rejects(
				signCompactJws({}, header(signer), signer, { maxBytes: 1 }),
				(error: unknown) => error instanceof CompactJwsSizeError && error.code === "MALFORMED_JWS",
			);
			a.equal(calls, 0);
			for (const maxBytes of [0, -1, Infinity, 1.5]) {
				a.throws(
					() => parseCompactJws("a.b.c", { maxBytes }),
					(error: unknown) =>
						errorCode("MALFORMED_JWS")(error) && !(error instanceof CompactJwsSizeError),
				);
			}
			await a.rejects(
				signCompactJws({ x: 1n }, header(signer), signer),
				errorCode("MALFORMED_JWS"),
			);
			await a.rejects(
				signCompactJws([] as unknown as Record<string, unknown>, header(signer), signer),
				errorCode("MALFORMED_JWS"),
			);
			const token = await signCompactJws({}, header(f.signer), f.signer);
			a.equal(parseCompactJws(token, { maxBytes: token.length }).compact, token);
			a.throws(
				() => parseCompactJws(token, { maxBytes: token.length - 1 }),
				errorCode("MALFORMED_JWS"),
			);
		});
		test("keeps capabilities immutable, validates operations, and preserves backend failures", async (a) => {
			const algorithms: BuiltinJwsAlgorithm[] = ["ES256"];
			const adapter = createWebCryptoEngine(undefined, { algorithms });
			algorithms.push("PS256");
			a.deepEqual(adapter.algorithms, ["ES256"]);
			a.true(Object.isFrozen(adapter.algorithms));
			for (const invalid of [["none"], ["ES256", "ES256"]])
				a.throws(
					() => createWebCryptoEngine(undefined, { algorithms: invalid as BuiltinJwsAlgorithm[] }),
					CryptoUnsupportedError,
				);
			const f = await cryptoFixture();
			const input = cryptoInput(await signCompactJws({}, header(f.signer), f.signer), f.publicJwk);
			await a.rejects(
				createWebCryptoEngine(undefined, { algorithms: [] }).verify(input),
				CryptoUnsupportedError,
			);
			await a.rejects(
				createJoseEngine(undefined, { algorithms: [] }).verify(input),
				CryptoUnsupportedError,
			);
			await a.rejects(engine.digest("MD5" as "SHA-256", new Uint8Array()), CryptoUnsupportedError);
			a.throws(() => createWebCryptoEngine({} as WebCryptoLike), errorCode("UNSUPPORTED_RUNTIME"));
			const cause = new Error("backend unavailable");
			const faulty = createWebCryptoEngine({
				subtle: {
					importKey: async () => {
						throw cause;
					},
					sign: crypto.subtle.sign.bind(crypto.subtle),
					verify: crypto.subtle.verify.bind(crypto.subtle),
					digest: crypto.subtle.digest.bind(crypto.subtle),
				},
				getRandomValues: crypto.getRandomValues.bind(crypto),
			});
			await a.rejects(
				faulty.verify(input),
				(error: unknown) =>
					error instanceof CryptoError &&
					error.code === "CRYPTO_OPERATION_FAILED" &&
					error.cause === cause,
			);
		});
		test("hashes and obtains secure random bytes including requests larger than 64 KiB", async (a) => {
			for (const [alg, size] of [
				["SHA-256", 32],
				["SHA-384", 48],
				["SHA-512", 64],
			] as const)
				a.equal((await engine.digest(alg, utf8Encode("abc"))).length, size);
			a.equal(
				encodeBase64url(await engine.digest("SHA-256", utf8Encode("abc"))),
				"ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0",
			);
			a.equal((await engine.random(70000)).length, 70000);
			a.equal((await engine.random(0)).length, 0);
			for (const count of [-1, NaN, Infinity, 0.5])
				await a.rejects(engine.random(count), errorCode("ENGINE_CONTRACT_VIOLATION"));
		});
		test("rejects malformed private material and injected backend contract violations", async (a) => {
			const f = await cryptoFixture();
			for (const d of ["", "x", "AA=", 42, undefined])
				a.throws(() => new SoftwareSigner({ ...f.privateJwk, d }), errorCode("MALFORMED_KEY"));
			a.throws(
				() => new SoftwareSigner({ ...f.privateJwk, key_ops: ["verify"] }),
				errorCode("MALFORMED_KEY"),
			);
			const implementation: WebCryptoLike = {
				subtle: {
					importKey: async () => ({}),
					verify: async () => "truthy" as unknown as boolean,
					sign: async () => new ArrayBuffer(64),
					digest: async () => new ArrayBuffer(1),
				},
				getRandomValues: () => new Uint8Array(1),
			};
			const backend = createWebCryptoEngine(implementation);
			const input = cryptoInput(await signCompactJws({}, header(f.signer), f.signer), f.publicJwk);
			await a.rejects(backend.verify(input), errorCode("ENGINE_CONTRACT_VIOLATION"));
			await a.rejects(
				backend.digest("SHA-256", new Uint8Array()),
				errorCode("ENGINE_CONTRACT_VIOLATION"),
			);
			await a.rejects(backend.random(1), errorCode("ENGINE_CONTRACT_VIOLATION"));
			for (const [name, code] of [
				["NotSupportedError", "UNSUPPORTED_ALGORITHM"],
				["DataError", "MALFORMED_KEY"],
				["SyntaxError", "MALFORMED_KEY"],
			]) {
				const cause = new Error("backend failure");
				cause.name = name!;
				const failed = createWebCryptoEngine({
					...implementation,
					subtle: {
						...implementation.subtle,
						importKey: async () => {
							throw cause;
						},
					},
				});
				await a.rejects(
					failed.verify(input),
					(error: unknown) =>
						error instanceof CryptoError && error.code === code && error.cause === cause,
				);
			}
		});
	});
};
