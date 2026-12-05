import type QUnit from "qunit";
import { FederationErrorCode, InternalErrorCode } from "../../../../packages/core/src/constants.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { validateJwkSetUseRequirement } from "../../../../packages/core/src/jwks/use-requirement.js";
import {
	NamingConstraintsSchema,
	TrustChainConstraintsSchema,
} from "../../../../packages/core/src/schemas/constraints.js";
import { EntityIdSchema } from "../../../../packages/core/src/schemas/entity-id.js";
import type { JWK, JWKSet } from "../../../../packages/core/src/schemas/jwk.js";
import { JWKSchema, JWKSetSchema } from "../../../../packages/core/src/schemas/jwk.js";
import {
	FederationEntityMetadataSchema,
	FederationMetadataSchema,
} from "../../../../packages/core/src/schemas/metadata.js";
import {
	EntityTypeMetadataPolicySchema,
	FederationMetadataPolicySchema,
	MetadataParameterPolicySchema,
} from "../../../../packages/core/src/schemas/metadata-policy.js";
import {
	TrustMarkDelegationPayloadSchema,
	TrustMarkOwnerSchema,
	TrustMarkPayloadSchema,
	TrustMarkRefSchema,
} from "../../../../packages/core/src/schemas/trust-mark.js";
import { validateTrustChain } from "../../../../packages/core/src/trust-chain/validate.js";
import { entityId } from "../../../../packages/core/src/types.js";
import { createMockFederation } from "../../fixtures/index.js";
import {
	FixedCryptoFixture,
	FixtureCrypto,
	fixtureSigner,
	generateSigningKey,
	SigningEntryFixture,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── schemas/entity-id ─────────────────────────────────────────────
	module("core / schemas/entity-id", () => {
		test("the constructor and both schemas preserve valid identifiers exactly", (t) => {
			const prefix = "https://entity.example/";
			for (const value of [
				"https://entity.example/",
				"HTTPS://Entity.Example:443/tenant%2fpath/%23%3F/",
				"https://entity.example/δοκιμή/資料/😀",
				prefix + "界".repeat(2048 - prefix.length),
			]) {
				t.true(CorePublic.isValidEntityId(value));
				t.strictEqual(entityId(value), value);
				t.strictEqual(EntityIdSchema.parse(value), value);
				t.strictEqual(CorePublic.StorageEntityIdSchema.parse(value), value);
			}
		});

		test("all identifier validators reject inputs that would require URL repair", (t) => {
			for (const value of [
				" https://entity.example/",
				"https://entity.example/ ",
				"https://entity.example/a\tb",
				"https://entity.example/a\nb",
				"https://entity.example/a b",
				"https://entity.example/a\0b",
				"https://entity.example/a\uD800b",
				"https://entity.example/a\\b",
				"https:entity.example/",
				"https:///entity.example/",
				"https://@entity.example/",
				"https://:443/",
				"https://entity.example/?",
				"https://entity.example/#",
				`https://entity.example/${"界".repeat(2048)}`,
			]) {
				t.false(CorePublic.isValidEntityId(value));
				t.false(EntityIdSchema.safeParse(value).success);
				t.false(CorePublic.StorageEntityIdSchema.safeParse(value).success);
				t.throws(() => entityId(value), TypeError);
			}
		});

		test("accepts valid HTTPS entity ID", (t) => {
			t.true(EntityIdSchema.safeParse("https://example.com").success);
		});

		test("accepts HTTPS entity ID with path", (t) => {
			t.true(EntityIdSchema.safeParse("https://example.com/oidc").success);
		});

		test("accepts HTTPS entity ID with port", (t) => {
			t.true(EntityIdSchema.safeParse("https://example.com:8443").success);
		});

		test("rejects HTTP URLs", (t) => {
			t.false(EntityIdSchema.safeParse("http://example.com").success);
		});

		test("rejects non-URL strings", (t) => {
			t.false(EntityIdSchema.safeParse("not-a-url").success);
		});

		test("rejects URLs exceeding 2048 characters", (t) => {
			t.false(EntityIdSchema.safeParse(`https://example.com/${"a".repeat(2048)}`).success);
		});

		test("accepts URL at exactly 2048 characters", (t) => {
			const base = "https://example.com/";
			const url = base + "a".repeat(2048 - base.length);
			t.equal(url.length, 2048);
			t.true(EntityIdSchema.safeParse(url).success);
		});

		test("rejects URLs with credentials", (t) => {
			t.false(EntityIdSchema.safeParse("https://user:pass@example.com").success);
		});

		test("rejects URLs with query parameters", (t) => {
			t.false(EntityIdSchema.safeParse("https://example.com?foo=bar").success);
		});

		test("rejects URLs with fragments", (t) => {
			t.false(EntityIdSchema.safeParse("https://example.com#section").success);
		});

		test("rejects empty string", (t) => {
			t.false(EntityIdSchema.safeParse("").success);
		});

		test("rejects URL with no host component", (t) => {
			t.false(EntityIdSchema.safeParse("https://").success);
			t.false(EntityIdSchema.safeParse("https://:8080").success);
		});
	});

	// ── schemas/jwk ───────────────────────────────────────────────────
	module("core / schemas/JWK", () => {
		test("accepts a minimal EC key", (t) => {
			t.true(JWKSchema.safeParse({ kty: "EC", crv: "P-256", x: "abc", y: "def" }).success);
		});

		test("accepts a minimal RSA key", (t) => {
			t.true(JWKSchema.safeParse({ kty: "RSA", n: "modulus", e: "AQAB" }).success);
		});

		test("accepts OKP key type", (t) => {
			t.true(JWKSchema.safeParse({ kty: "OKP", crv: "Ed25519", x: "abc" }).success);
		});

		test("retains an unknown received kty for verification selection", (t) => {
			t.true(JWKSchema.safeParse({ kty: "oct" }).success);
		});

		test("rejects missing kty", (t) => {
			t.false(JWKSchema.safeParse({ kid: "test" }).success);
		});

		test("preserves unknown fields (looseObject)", (t) => {
			const result = JWKSchema.safeParse({
				kty: "EC",
				crv: "P-256",
				x: "abc",
				y: "def",
				customField: "custom",
			});
			t.true(result.success);
			if (result.success) {
				t.equal((result.data as Record<string, unknown>).customField, "custom");
			}
		});

		test("accepts valid use values", (t) => {
			t.true(JWKSchema.safeParse({ kty: "EC", use: "sig" }).success);
			t.true(JWKSchema.safeParse({ kty: "EC", use: "enc" }).success);
		});

		test("accepts extension use values", (t) => {
			t.true(JWKSchema.safeParse({ kty: "EC", use: "other" }).success);
		});

		test("rejects EC key with private key field 'd'", (t) => {
			t.false(
				JWKSchema.safeParse({ kty: "EC", crv: "P-256", x: "abc", y: "def", d: "private-value" })
					.success,
			);
		});

		test("rejects RSA key with private key fields", (t) => {
			t.false(
				JWKSchema.safeParse({
					kty: "RSA",
					n: "modulus",
					e: "AQAB",
					d: "pd",
					p: "pp",
					q: "pq",
					dp: "pdp",
					dq: "pdq",
					qi: "pqi",
				}).success,
			);
		});

		test("accepts public EC key without private fields", (t) => {
			t.true(JWKSchema.safeParse({ kty: "EC", crv: "P-256", x: "abc", y: "def" }).success);
		});
	});

	module("core / schemas/JWKSet", () => {
		test("accepts a set with one key", (t) => {
			t.true(
				JWKSetSchema.safeParse({
					keys: [{ kty: "EC", kid: "k1", crv: "P-256", x: "abc", y: "def" }],
				}).success,
			);
		});

		test("accepts a set with multiple keys with unique kids", (t) => {
			t.true(
				JWKSetSchema.safeParse({
					keys: [
						{ kty: "EC", kid: "k1", crv: "P-256", x: "abc", y: "def" },
						{ kty: "RSA", kid: "k2", n: "modulus", e: "AQAB" },
					],
				}).success,
			);
		});

		test("rejects an empty keys array", (t) => {
			t.false(JWKSetSchema.safeParse({ keys: [] }).success);
		});

		test("rejects missing keys", (t) => {
			t.false(JWKSetSchema.safeParse({}).success);
		});

		test("rejects keys without kid", (t) => {
			t.false(
				JWKSetSchema.safeParse({ keys: [{ kty: "EC", crv: "P-256", x: "abc", y: "def" }] }).success,
			);
		});

		test("rejects duplicate kids", (t) => {
			t.false(
				JWKSetSchema.safeParse({
					keys: [
						{ kty: "EC", kid: "same", crv: "P-256", x: "a", y: "b" },
						{ kty: "EC", kid: "same", crv: "P-256", x: "c", y: "d" },
					],
				}).success,
			);
		});
	});

	module("core / public JWK publication", () => {
		const bytes = (length: number) => btoa("\x01".repeat(length)).replace(/=+$/, "");

		test("prepares a detached public JWK snapshot through the package root", async (t) => {
			const { publicKey } = await generateSigningKey("ES256");
			const source = {
				keys: [{ ...publicKey, "example:key": "retained" }],
				"example:set": "retained",
			};
			const before = structuredClone(source);
			let reads = 0;
			const prepared = CorePublic.preparePublicJwkSet({
				toJSON() {
					reads++;
					return reads === 1 ? source : { keys: [{ ...publicKey, d: "private-value" }] };
				},
			});
			t.true(prepared.ok);
			if (!prepared.ok) return;
			source.keys[0]!.kid = "changed";
			t.deepEqual(prepared.value, before);
			t.deepEqual(JSON.parse(JSON.stringify(prepared.value)), before);
			t.equal(reads, 1);
		});

		test("public JWK preparation returns safe errors for serialization and private material", (t) => {
			for (const value of [
				{ keys: [{ kty: "RSA", kid: "key", n: "AQ", e: "AQAB", d: "private-value" }] },
				{
					toJSON() {
						throw new Error("private-value");
					},
				},
			]) {
				const prepared = CorePublic.preparePublicJwkSet(value);
				t.false(prepared.ok);
				if (!prepared.ok) {
					t.equal(prepared.error.code, FederationErrorCode.InvalidMetadata);
					t.false(JSON.stringify(prepared.error).includes("private-value"));
				}
			}
		});

		test("rejects required parameters omitted by JSON serialization", async (t) => {
			const pair = await generateSigningKey("ES256");
			const signer = new SigningEntryFixture(pair.privateKey);
			const material = { crv: pair.publicKey.crv, x: pair.publicKey.x, y: pair.publicKey.y };
			const inherited = Object.assign(Object.create(material), { kty: "EC", kid: signer.kid });
			const hidden = { ...pair.publicKey };
			Object.defineProperty(hidden, "x", { enumerable: false });
			for (const key of [inherited, hidden]) {
				const jwks = { keys: [key] };
				t.false(CorePublic.validatePublicJwkSet(jwks).ok);
				t.throws(
					() => CorePublic.validateFederationKeySet({ signer: signer.signer, publishedJwks: jwks }),
					/keys\[0\]/,
				);
				t.throws(() => new FixedCryptoFixture({ signer, jwks }), /keys\[0\]/);
				t.throws(() => new FixtureCrypto({ signer, publicJwk: key }), /keys\[0\]/);
				await t.rejects(
					CorePublic.signEntityConfiguration({
						entityId: "https://leaf.example",
						metadata: { federation_entity: {} },
						signer: { signer: signer.signer, publishedJwks: jwks },
					}),
					/keys\[0\]/,
				);
				await t.rejects(
					CorePublic.signSubordinateStatement({
						issuer: "https://anchor.example",
						subject: "https://leaf.example",
						jwks,
						signer,
					}),
					/keys\[0\]/,
				);
			}
			t.false(CorePublic.validatePublicJwkSet(Object.create({ keys: [pair.publicKey] })).ok);
		});

		test("validates the serialized key representation and controls serialization failures", async (t) => {
			const pair = await generateSigningKey("ES256");
			const exported = CorePublic.buildEntityConfigurationPayload({
				entityId: "https://leaf.example",
				metadata: { federation_entity: {} },
				jwks: { keys: [{ ...pair.publicKey, toJSON: () => pair.publicKey }] },
			});
			t.deepEqual(
				exported.jwks,
				{ keys: [pair.publicKey] },
				"valid custom JSON exports retain their public parameters",
			);
			for (const toJSON of [
				() => ({ kty: "EC", kid: pair.publicKey.kid }),
				() => ({ ...pair.publicKey, d: "sensitive-value" }),
			]) {
				const key = { ...pair.publicKey, toJSON };
				t.false(CorePublic.validatePublicJwkSet({ keys: [key] }).ok);
				t.throws(() =>
					CorePublic.buildEntityConfigurationPayload({
						entityId: "https://leaf.example",
						metadata: { federation_entity: {} },
						jwks: { keys: [key] },
					}),
				);
			}
			const cyclic: Record<string, unknown> = { keys: [pair.publicKey] };
			cyclic.self = cyclic;
			for (const value of [
				cyclic,
				{ keys: [pair.publicKey], extension: 1n },
				{
					get keys() {
						throw new Error("sensitive-value");
					},
				},
			]) {
				const result = CorePublic.validatePublicJwkSet(value);
				t.false(result.ok);
				if (!result.ok) {
					t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
					t.false(JSON.stringify(result.error).includes("sensitive-value"));
				}
			}
		});

		test("builders detach the validated set and preserve JSON extensions", async (t) => {
			const pair = await generateSigningKey("ES256");
			for (const kind of ["ec", "ss"]) {
				let reads = 0;
				const key = {
					...pair.publicKey,
					get x() {
						reads++;
						return reads === 1 ? pair.publicKey.x : "invalid";
					},
				};
				const jwks = { keys: [key], extension: { enabled: true } };
				const payload =
					kind === "ec"
						? CorePublic.buildEntityConfigurationPayload({
								entityId: "https://leaf.example",
								metadata: { federation_entity: {} },
								jwks,
							})
						: CorePublic.buildSubordinateStatementPayload({
								issuer: "https://anchor.example",
								subject: "https://leaf.example",
								jwks,
							});
				t.equal(reads, 1, "key accessors are read once at the publication boundary");
				jwks.keys.length = 0;
				jwks.extension.enabled = false;
				const expected = { keys: [pair.publicKey], extension: { enabled: true } };
				t.deepEqual(payload.jwks, expected);
				t.true(CorePublic.validatePublicJwkSet(JSON.parse(JSON.stringify(payload.jwks))).ok);
			}
		});

		test("providers retain the snapshot that passed validation", async (t) => {
			const pair = await generateSigningKey("ES256");
			const signer = new SigningEntryFixture(pair.privateKey);
			for (const kind of ["static", "memory", "publish"]) {
				let reads = 0;
				const key = {
					...pair.publicKey,
					get x() {
						reads++;
						return reads === 1 ? pair.publicKey.x : "invalid";
					},
				};
				const provider =
					kind === "static"
						? new FixedCryptoFixture({ signer, jwks: { keys: [key] } })
						: new FixtureCrypto({
								signer,
								publicJwk: kind === "publish" ? pair.publicKey : key,
							});
				if (kind === "publish" && provider instanceof FixtureCrypto) {
					key.kid = "next";
					const nextSigner = {
						signer: {
							publicJwk: key as import("@oidfed/crypto").SigningPublicJwk,
							sign: signer.signer.sign.bind(signer.signer),
						},
						publishedJwks: { keys: [key] },
					};
					await provider.keyring.publish(
						"federation",
						fixtureSigner({ signer: nextSigner, publicJwk: key }),
					);
				}
				t.equal(reads, 1, `${kind} reads the supplied key once`);
				const set = await provider.keyring.entry("federation");
				t.true(CorePublic.validatePublicJwkSet(set.publishedJwks).ok);
				t.equal(set.publishedJwks.keys.at(-1)?.x, pair.publicKey.x);
			}
		});

		test("checks required public material and preserves its input", async (t) => {
			for (const alg of ["ES256", "ES384", "ES512", "RS256"] as const) {
				const { publicKey } = await generateSigningKey(alg);
				const jwks = { keys: [publicKey] };
				const before = structuredClone(jwks);
				t.true(CorePublic.validatePublicJwkSet(jwks).ok, `${alg} public key`);
				t.deepEqual(jwks, before);
			}
			const valid: JWK[] = [
				{ kty: "RSA", kid: "rsa", n: "AQ", e: "AQAB" },
				{ kty: "EC", kid: "ec", crv: "P-256", x: bytes(32), y: bytes(32) },
				{ kty: "OKP", kid: "okp", crv: "Ed25519", x: bytes(32) },
			];
			for (const key of valid) {
				const fields =
					key.kty === "RSA" ? ["n", "e"] : key.kty === "EC" ? ["crv", "x", "y"] : ["crv", "x"];
				for (const field of fields) {
					for (const value of [undefined, "", 42, null]) {
						const result = CorePublic.validatePublicJwkSet({ keys: [{ ...key, [field]: value }] });
						t.false(result.ok, `${key.kty}.${field} rejects ${String(value)}`);
						if (!result.ok) {
							t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
							t.true(result.error.description.includes(`keys[0].${field}`));
						}
					}
				}
			}
		});

		test("checks base64url and minimum RSA unsigned encoding", (t) => {
			for (const value of ["A", "AB", "AAB", "AQ==", "+w", "/w", " AQ", "AAA\n", "AQ\r", "éA"]) {
				for (const field of ["n", "e", "x", "y"] as const) {
					const key =
						field === "n" || field === "e"
							? { kty: "RSA", kid: "key", n: "AQ", e: "AQAB", [field]: value }
							: { kty: "EC", kid: "key", crv: "extension-curve", x: "AQ", y: "AQ", [field]: value };
					const result = CorePublic.validatePublicJwkSet({ keys: [key] });
					t.false(result.ok, `${field} rejects malformed encoding ${JSON.stringify(value)}`);
					if (!result.ok)
						t.equal(
							result.error.description,
							`Invalid keys[0].${field}: expected nonempty base64url`,
						);
				}
			}
			for (const field of ["n", "e"]) {
				t.false(
					CorePublic.validatePublicJwkSet({
						keys: [{ kty: "RSA", kid: "key", n: "AQ", e: "AQAB", [field]: "AAE" }],
					}).ok,
					"reject leading zero octet",
				);
			}
			for (const value of ["AA", "AQ", "_w", "-w", "AQAB"]) {
				t.true(
					CorePublic.validatePublicJwkSet({
						keys: [{ kty: "RSA", kid: "key", n: value, e: "AQAB" }],
					}).ok,
					"structural unsigned encoding; arithmetic is checked by the backend",
				);
			}
		});

		test("checks known curve lengths while keeping curve identifiers extensible", (t) => {
			for (const [kty, crv, size] of [
				["EC", "P-256", 32],
				["EC", "P-384", 48],
				["EC", "P-521", 66],
				["OKP", "Ed25519", 32],
				["OKP", "Ed448", 57],
				["OKP", "X25519", 32],
				["OKP", "X448", 56],
			] as const) {
				for (const length of [size - 1, size, size + 1]) {
					const key = {
						kty,
						crv,
						kid: "key",
						x: bytes(length),
						...(kty === "EC" ? { y: bytes(size) } : {}),
					};
					t.equal(
						CorePublic.validatePublicJwkSet({ keys: [key] }).ok,
						length === size,
						`${crv}: ${length} octets`,
					);
					if (kty === "EC")
						t.equal(
							CorePublic.validatePublicJwkSet({
								keys: [{ ...key, x: bytes(size), y: bytes(length) }],
							}).ok,
							length === size,
							`${crv} y: ${length} octets`,
						);
				}
			}
			for (const kty of ["EC", "OKP"]) {
				for (const crv of ["extension-curve", "constructor", "__proto__"]) {
					t.true(CorePublic.validatePublicJwkSet({ keys: [{ kty, kid: "key", crv, x: "AQ" }] }).ok);
				}
			}
		});

		test("preserves federation structure and private-material restrictions", (t) => {
			const key = { kty: "RSA", kid: "key", n: "AQ", e: "AQAB" };
			for (const value of [
				null,
				{},
				{ keys: [] },
				{ keys: [key, key] },
				{ keys: [{ ...key, kid: "" }] },
				{ keys: [{ ...key, kid: undefined }] },
			]) {
				t.false(CorePublic.validatePublicJwkSet(value).ok);
			}
			for (const field of ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]) {
				const result = CorePublic.validatePublicJwkSet({
					keys: [{ ...key, [field]: "sensitive-value" }],
				});
				t.false(result.ok);
				if (!result.ok) t.false(JSON.stringify(result.error).includes("sensitive-value"));
			}
		});

		test("received sets keep valid signing keys alongside unused incomplete keys", async (t) => {
			const fed = await createMockFederation();
			const decoded = CorePublic.decodeEntityConfiguration(fed.leafEcJwt);
			if (!decoded.ok) throw new Error(decoded.error.description);
			const jwks: JWKSet = {
				keys: [...decoded.value.payload.jwks.keys, { kty: "RSA", kid: "unused" }],
			};
			const payload = { ...decoded.value.payload, jwks };
			const jwt = await signEntityStatement(payload, new SigningEntryFixture(fed.leafSigningKey));
			t.true(JWKSetSchema.safeParse(jwks).success);
			t.true(
				CorePublic.validateEntityStatementClaims(payload, { kind: "entity-configuration" }).ok,
			);
			t.true(CorePublic.decodeEntityConfiguration(jwt).ok);
			t.true((await CorePublic.verifyEntityStatement(jwt, jwks, fed.options)).ok);
			const chain = await validateTrustChain(
				[jwt, fed.taSubStatementForLeaf, fed.taEcJwt],
				fed.trustAnchors,
				fed.options,
			);
			t.true(chain.valid, "the incomplete unused key does not invalidate the chain");
			const selected = await CorePublic.verifyEntityStatement(
				jwt,
				{ keys: [{ kty: "EC", kid: fed.leafSigningKey.kid }] },
				fed.options,
			);
			t.false(selected.ok);
			if (!selected.ok) t.equal(selected.error.code, InternalErrorCode.SignatureInvalid);
		});

		test("rejects incomplete keys before building or signing statements", async (t) => {
			const key = await generateSigningKey("ES256");
			let signCalls = 0;
			const signer: import("@oidfed/crypto").KeyringEntry = {
				signer: {
					publicJwk: new SigningEntryFixture(key.privateKey).signer.publicJwk,
					async sign() {
						signCalls++;
						return new Uint8Array(64);
					},
				},
				publishedJwks: { keys: [{ kty: "EC", kid: key.publicKey.kid }] },
			};
			const jwks: JWKSet = { keys: [{ kty: "EC", kid: key.publicKey.kid }] };
			const ec = {
				entityId: "https://leaf.example",
				jwks,
				metadata: { federation_entity: {} },
				signer,
			};
			const ss = { issuer: "https://anchor.example", subject: ec.entityId, jwks, signer };
			t.throws(() => CorePublic.buildEntityConfigurationPayload(ec), /keys\[0\]\.crv/);
			t.throws(() => CorePublic.buildSubordinateStatementPayload(ss), /keys\[0\]\.crv/);
			await t.rejects(CorePublic.signEntityConfiguration(ec), /keys\[0\]\.crv/);
			await t.rejects(CorePublic.signSubordinateStatement(ss), /keys\[0\]\.crv/);
			t.equal(signCalls, 0, "invalid material never reaches the signer");
		});

		test("rejects incomplete active and next keys without changing lifecycle state", async (t) => {
			const key = await generateSigningKey("ES256");
			const signer = new SigningEntryFixture(key.privateKey);
			const incomplete: JWK = { kty: "EC", kid: signer.kid };
			t.throws(
				() => new FixedCryptoFixture({ signer, jwks: { keys: [incomplete] } }),
				/keys\[0\]\.crv/,
			);
			t.throws(() => new FixtureCrypto({ signer, publicJwk: incomplete }), /keys\[0\]\.crv/);
			t.throws(
				() =>
					CorePublic.validateFederationKeySet({
						signer: signer.signer,
						publishedJwks: { keys: [key.publicKey, { kty: "RSA", kid: "next" }] },
					}),
				/keys\[1\]\.n/,
				"every published key is checked, including unused keys",
			);
			const provider = new FixtureCrypto({
				signer,
				publicJwk: key.publicKey,
			});
			const before = await provider.keyring.entry("federation");
			const next = await generateSigningKey("ES256");
			await t.rejects(
				provider.keyring.publish("federation", {
					publicJwk: { kty: "EC", kid: next.publicKey.kid!, alg: "ES256" },
					sign: new SigningEntryFixture(next.privateKey).signer.sign,
				}),
				/key|curve|crv|P-256/i,
			);
			t.deepEqual((await provider.keyring.entry("federation")).publishedJwks, before.publishedJwks);
			t.equal(
				(await provider.keyring.entry("federation")).signer.publicJwk.kid,
				before.signer.publicJwk.kid,
			);
			t.deepEqual(await provider.history.getHistoricalKeys(), []);
		});
	});

	// ── schemas/metadata-policy ───────────────────────────────────────
	module("core / schemas/metadata-policy", () => {
		test("MetadataParameterPolicySchema accepts valid policy with all operators", (t) => {
			t.true(
				MetadataParameterPolicySchema.safeParse({
					value: "openid",
					add: ["profile"],
					default: "openid",
					one_of: ["openid", "profile"],
					subset_of: ["openid", "profile", "email"],
					superset_of: ["openid"],
					essential: true,
				}).success,
			);
		});

		test("MetadataParameterPolicySchema accepts policy with subset of operators", (t) => {
			t.true(
				MetadataParameterPolicySchema.safeParse({ subset_of: ["ES256", "PS256"], essential: true })
					.success,
			);
		});

		test("MetadataParameterPolicySchema accepts extra fields (looseObject)", (t) => {
			t.true(
				MetadataParameterPolicySchema.safeParse({ value: "test", custom_operator: ["x"] }).success,
			);
		});

		test("MetadataParameterPolicySchema rejects invalid standard operator value shapes", (t) => {
			const invalidCases: Array<{ name: string; policy: Record<string, unknown> }> = [
				{ name: "add scalar", policy: { add: "profile" } },
				{ name: "subset_of scalar", policy: { subset_of: "openid" } },
				{ name: "superset_of scalar", policy: { superset_of: "openid" } },
				{ name: "one_of scalar", policy: { one_of: "openid" } },
				{ name: "default null", policy: { default: null } },
				{ name: "essential string", policy: { essential: "true" } },
			];

			for (const invalidCase of invalidCases) {
				t.false(
					MetadataParameterPolicySchema.safeParse(invalidCase.policy).success,
					invalidCase.name,
				);
			}
		});

		test("EntityTypeMetadataPolicySchema accepts record of parameter policies", (t) => {
			t.true(
				EntityTypeMetadataPolicySchema.safeParse({
					id_token_signing_alg_values_supported: { subset_of: ["ES256", "PS256"] },
					scope: { superset_of: ["openid"], default: ["openid"] },
				}).success,
			);
		});

		test("FederationMetadataPolicySchema accepts nested record structure", (t) => {
			t.true(
				FederationMetadataPolicySchema.safeParse({
					openid_provider: { id_token_signing_alg_values_supported: { subset_of: ["ES256"] } },
					openid_relying_party: { scope: { superset_of: ["openid"] } },
				}).success,
			);
		});
	});

	// ── schemas/metadata ──────────────────────────────────────────────
	module("core / schemas/metadata", () => {
		test("FederationMetadataSchema accepts metadata with at least one entity type", (t) => {
			t.true(
				FederationMetadataSchema.safeParse({ federation_entity: { organization_name: "Test" } })
					.success,
			);
		});

		test("FederationMetadataSchema preserves language-tagged metadata names", (t) => {
			const result = FederationMetadataSchema.safeParse({
				federation_entity: {
					organization_name: "Example Org",
					"organization_name#de": "Beispiel Organisation",
					"organization_name#ja-Kana-JP": "エグザンプル",
				},
			});
			t.true(result.success);
			if (!result.success) return;
			const metadata = result.data.federation_entity as Record<string, unknown>;
			t.equal(metadata.organization_name, "Example Org");
			t.equal(metadata["organization_name#de"], "Beispiel Organisation");
			t.equal(metadata["organization_name#ja-Kana-JP"], "エグザンプル");
		});

		test("FederationMetadataSchema accepts metadata with multiple entity types", (t) => {
			t.true(
				FederationMetadataSchema.safeParse({
					federation_entity: { organization_name: "Test" },
					openid_provider: {
						issuer: "https://op.example.com",
						authorization_endpoint: "https://op.example.com/auth",
					},
				}).success,
			);
		});

		test("FederationMetadataSchema rejects empty metadata object", (t) => {
			t.false(FederationMetadataSchema.safeParse({}).success);
		});

		test("FederationMetadataSchema rejects metadata where all known keys are undefined", (t) => {
			t.false(
				FederationMetadataSchema.safeParse({
					federation_entity: undefined,
					openid_provider: undefined,
				}).success,
			);
		});

		test("FederationMetadataSchema accepts openid_relying_party as loose record", (t) => {
			t.true(
				FederationMetadataSchema.safeParse({
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/callback"],
						custom_field: "anything",
					},
				}).success,
			);
		});

		test("FederationMetadataSchema accepts openid_provider as loose record", (t) => {
			t.true(
				FederationMetadataSchema.safeParse({
					openid_provider: { issuer: "https://op.example.com", custom_field: 42 },
				}).success,
			);
		});

		{
			const endpoints = [
				"federation_fetch_endpoint",
				"federation_list_endpoint",
				"federation_resolve_endpoint",
				"federation_trust_mark_status_endpoint",
				"federation_trust_mark_list_endpoint",
				"federation_trust_mark_endpoint",
				"federation_historical_keys_endpoint",
			] as const;

			for (const field of endpoints) {
				test(`FederationEntityMetadataSchema rejects http:// URL for ${field}`, (t) => {
					t.false(
						FederationEntityMetadataSchema.safeParse({ [field]: "http://example.com/endpoint" })
							.success,
					);
				});
				test(`FederationEntityMetadataSchema rejects URL with fragment for ${field}`, (t) => {
					t.false(
						FederationEntityMetadataSchema.safeParse({
							[field]: "https://example.com/endpoint#frag",
						}).success,
					);
				});
				test(`FederationEntityMetadataSchema accepts valid https URL for ${field}`, (t) => {
					t.true(
						FederationEntityMetadataSchema.safeParse({
							[field]: "https://example.com/endpoint?param=value",
						}).success,
					);
				});
			}
		}

		test("FederationEntityMetadataSchema rejects 'none' in endpoint_auth_signing_alg_values_supported", (t) => {
			t.false(
				FederationEntityMetadataSchema.safeParse({
					endpoint_auth_signing_alg_values_supported: ["RS256", "none"],
				}).success,
			);
		});

		test("FederationEntityMetadataSchema accepts valid alg values", (t) => {
			t.true(
				FederationEntityMetadataSchema.safeParse({
					endpoint_auth_signing_alg_values_supported: ["RS256", "ES256"],
				}).success,
			);
		});

		test("FederationEntityMetadataSchema validates common informational fields", (t) => {
			const valid = FederationEntityMetadataSchema.safeParse({
				organization_name: "Example Org",
				display_name: "Example Federation",
				description: "Federation operations",
				keywords: ["federation", "identity"],
				contacts: ["Ops Desk", "+1 555 0100"],
				logo_uri: "https://example.com/logo.svg",
				policy_uri: "https://example.com/policy",
				information_uri: "https://example.com/info",
				organization_uri: "https://example.com",
			});
			t.true(valid.success);

			const invalidCases: Array<{ name: string; metadata: Record<string, unknown> }> = [
				{ name: "empty keywords", metadata: { keywords: [] } },
				{ name: "empty contacts", metadata: { contacts: [] } },
				{ name: "non-string display name", metadata: { display_name: 123 } },
				{ name: "invalid logo URL", metadata: { logo_uri: "not-a-url" } },
			];
			for (const invalidCase of invalidCases) {
				t.false(
					FederationEntityMetadataSchema.safeParse(invalidCase.metadata).success,
					invalidCase.name,
				);
			}
		});
	});

	// ── jwks/use-requirement ──────────────────────────────────────────
	module("core / validateJwkSetUseRequirement", () => {
		test("accepts a JWK Set of only signing-capable keys without 'use'", (t) => {
			const result = validateJwkSetUseRequirement([
				{ kty: "EC", kid: "k1", crv: "P-256", x: "x1", y: "y1", alg: "ES256" },
				{ kty: "RSA", kid: "k2", n: "n1", e: "AQAB", alg: "RS256" },
			]);
			t.true(result.ok);
		});

		test("rejects a JWK Set mixing signing and encryption keys without 'use'", (t) => {
			const result = validateJwkSetUseRequirement([
				{ kty: "EC", kid: "sig1", crv: "P-256", x: "x1", y: "y1", alg: "ES256" },
				{ kty: "RSA", kid: "enc1", n: "n1", e: "AQAB", alg: "RSA-OAEP-256" },
			]);
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
			t.ok(result.error.description.includes("'use'"));
		});

		test("accepts a mixed JWK Set when every key declares 'use'", (t) => {
			const result = validateJwkSetUseRequirement([
				{ kty: "EC", kid: "sig1", crv: "P-256", x: "x1", y: "y1", use: "sig" },
				{ kty: "RSA", kid: "enc1", n: "n1", e: "AQAB", use: "enc" },
			]);
			t.true(result.ok);
		});

		test("rejects a mixed JWK Set when only some keys declare 'use'", (t) => {
			const result = validateJwkSetUseRequirement([
				{ kty: "EC", kid: "sig1", crv: "P-256", x: "x1", y: "y1", use: "sig" },
				{ kty: "RSA", kid: "enc1", n: "n1", e: "AQAB", alg: "RSA-OAEP-256" },
			]);
			t.false(result.ok);
			if (result.ok) return;
			t.equal(result.error.code, FederationErrorCode.InvalidMetadata);
			t.ok(result.error.description.includes("enc1"));
		});

		test("accepts extension use values and rejects missing or empty use in mixed sets", (t) => {
			const sig = { kty: "EC", kid: "sig", use: "sig" };
			const enc = { kty: "EC", kid: "enc", use: "enc" };
			t.true(
				validateJwkSetUseRequirement([
					sig,
					enc,
					{ kty: "FUTURE", kid: "extra", use: "urn:example:other-use" },
				]).ok,
			);
			for (const use of [undefined, ""])
				t.false(
					validateJwkSetUseRequirement([
						sig,
						enc,
						{ kty: "EC", kid: "extra", ...(use !== undefined ? { use } : {}) },
					]).ok,
				);
		});
		test("accepts a JWK Set of only encryption-capable keys without 'use'", (t) => {
			const result = validateJwkSetUseRequirement([
				{ kty: "RSA", kid: "enc1", n: "n1", e: "AQAB", alg: "RSA-OAEP-256" },
				{ kty: "RSA", kid: "enc2", n: "n2", e: "AQAB", alg: "RSA1_5" },
			]);
			t.true(result.ok);
		});
	});

	// ── schemas/trust-mark ────────────────────────────────────────────
	module("core / schemas/trust-mark", () => {
		test("TrustMarkRefSchema accepts valid trust mark ref", (t) => {
			t.true(
				TrustMarkRefSchema.safeParse({
					trust_mark_type: "https://example.com/tm/type1",
					trust_mark: "eyJ...",
				}).success,
			);
		});
		test("TrustMarkRefSchema rejects missing trust_mark field", (t) => {
			t.false(
				TrustMarkRefSchema.safeParse({ trust_mark_type: "https://example.com/tm/type1" }).success,
			);
		});
		test("TrustMarkRefSchema rejects missing trust_mark_type", (t) => {
			t.false(TrustMarkRefSchema.safeParse({ trust_mark: "eyJ..." }).success);
		});

		test("TrustMarkOwnerSchema accepts valid trust mark owner with jwks", (t) => {
			t.true(
				TrustMarkOwnerSchema.safeParse({
					sub: "https://tm-owner.example.com",
					jwks: { keys: [{ kty: "EC", kid: "key-1", crv: "P-256", x: "abc", y: "def" }] },
				}).success,
			);
		});
		test("TrustMarkOwnerSchema rejects missing sub", (t) => {
			t.false(
				TrustMarkOwnerSchema.safeParse({
					jwks: { keys: [{ kty: "EC", kid: "key-1", crv: "P-256", x: "abc", y: "def" }] },
				}).success,
			);
		});

		{
			const validPayload = {
				iss: "https://issuer.example.com",
				sub: "https://subject.example.com",
				trust_mark_type: "https://example.com/tm/type1",
				iat: 1700000000,
			};
			test("TrustMarkPayloadSchema accepts valid payload", (t) => {
				t.true(TrustMarkPayloadSchema.safeParse(validPayload).success);
			});
			test("TrustMarkPayloadSchema accepts payload with optional fields", (t) => {
				t.true(
					TrustMarkPayloadSchema.safeParse({
						...validPayload,
						exp: 1700100000,
						logo_uri: "https://example.com/logo.png",
						ref: "https://example.com/policy",
						delegation: "eyJ...",
					}).success,
				);
			});
			test("TrustMarkPayloadSchema preserves language-tagged parameters", (t) => {
				const result = TrustMarkPayloadSchema.safeParse({
					...validPayload,
					ref: "https://example.com/policy",
					"ref#de": "https://example.com/richtlinie",
					"logo_uri#ja-Kana-JP": "https://example.com/logo-ja.svg",
				});
				t.true(result.success);
				if (!result.success) return;
				const payload = result.data as Record<string, unknown>;
				t.equal(payload.ref, "https://example.com/policy");
				t.equal(payload["ref#de"], "https://example.com/richtlinie");
				t.equal(payload["logo_uri#ja-Kana-JP"], "https://example.com/logo-ja.svg");
			});
			test("TrustMarkPayloadSchema rejects malformed reference and delegation values", (t) => {
				t.false(TrustMarkPayloadSchema.safeParse({ ...validPayload, ref: "not-a-url" }).success);
				t.false(
					TrustMarkPayloadSchema.safeParse({
						...validPayload,
						delegation: { jwt: "not-a-jwt" },
					}).success,
				);
			});
			test("TrustMarkPayloadSchema rejects non-HTTPS iss", (t) => {
				t.false(
					TrustMarkPayloadSchema.safeParse({ ...validPayload, iss: "http://issuer.example.com" })
						.success,
				);
			});
			test("TrustMarkPayloadSchema rejects missing iat", (t) => {
				const { iat: _, ...noIat } = validPayload;
				t.false(TrustMarkPayloadSchema.safeParse(noIat).success);
			});
			test("TrustMarkPayloadSchema rejects logo_uri that is not a syntactically valid URL", (t) => {
				t.false(
					TrustMarkPayloadSchema.safeParse({ ...validPayload, logo_uri: "not-a-url" }).success,
				);
			});
			test("TrustMarkPayloadSchema accepts http logo_uri (spec does not require https)", (t) => {
				t.true(
					TrustMarkPayloadSchema.safeParse({
						...validPayload,
						logo_uri: "http://example.com/logo.png",
					}).success,
				);
			});
			test("TrustMarkPayloadSchema accepts logo_uri with fragment (spec does not forbid)", (t) => {
				t.true(
					TrustMarkPayloadSchema.safeParse({
						...validPayload,
						logo_uri: "https://example.com/logo.svg#layer-1",
					}).success,
				);
			});
		}

		{
			const validDelegation = {
				iss: "https://owner.example.com",
				sub: "https://delegatee.example.com",
				trust_mark_type: "https://example.com/tm/type1",
				iat: 1700000000,
			};
			test("TrustMarkDelegationPayloadSchema accepts valid delegation payload", (t) => {
				t.true(TrustMarkDelegationPayloadSchema.safeParse(validDelegation).success);
			});
			test("TrustMarkDelegationPayloadSchema rejects missing required fields", (t) => {
				const { iss: _, ...noIss } = validDelegation;
				t.false(TrustMarkDelegationPayloadSchema.safeParse(noIss).success);
			});
			test("TrustMarkDelegationPayloadSchema accepts optional exp field", (t) => {
				t.true(
					TrustMarkDelegationPayloadSchema.safeParse({ ...validDelegation, exp: 1700100000 })
						.success,
				);
			});
			test("TrustMarkDelegationPayloadSchema rejects malformed reference values", (t) => {
				t.false(
					TrustMarkDelegationPayloadSchema.safeParse({
						...validDelegation,
						ref: "not-a-url",
					}).success,
				);
			});
		}
	});

	// ── schemas/constraints ───────────────────────────────────────────
	module("core / schemas/constraints", () => {
		test("NamingConstraintsSchema accepts valid constraints", (t) => {
			t.true(
				NamingConstraintsSchema.safeParse({
					permitted: [".example.com"],
					excluded: [".evil.example.com"],
				}).success,
			);
		});
		test("NamingConstraintsSchema rejects wildcards in patterns", (t) => {
			t.false(NamingConstraintsSchema.safeParse({ permitted: ["*.example.com"] }).success);
		});
		test("NamingConstraintsSchema rejects question marks in patterns", (t) => {
			t.false(NamingConstraintsSchema.safeParse({ permitted: ["?.example.com"] }).success);
		});
		test("NamingConstraintsSchema accepts empty object", (t) => {
			t.true(NamingConstraintsSchema.safeParse({}).success);
		});

		test("TrustChainConstraintsSchema accepts valid constraints", (t) => {
			t.true(
				TrustChainConstraintsSchema.safeParse({
					max_path_length: 2,
					naming_constraints: { permitted: [".example.com"] },
					allowed_entity_types: ["openid_relying_party"],
				}).success,
			);
		});
		test("TrustChainConstraintsSchema rejects negative max_path_length", (t) => {
			t.false(TrustChainConstraintsSchema.safeParse({ max_path_length: -1 }).success);
		});
		test("TrustChainConstraintsSchema accepts large max_path_length values and omission", (t) => {
			for (const value of [100, 101, 1000, Number.MAX_SAFE_INTEGER]) {
				const constraints = { max_path_length: value };
				const result = TrustChainConstraintsSchema.safeParse(constraints);
				t.true(result.success, String(value));
				if (result.success) t.deepEqual(result.data, constraints);
			}
			t.true(TrustChainConstraintsSchema.safeParse({}).success);
		});
		test("TrustChainConstraintsSchema rejects malformed max_path_length values", (t) => {
			for (const value of [1.5, Number.NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, "101", null]) {
				t.false(
					TrustChainConstraintsSchema.safeParse({ max_path_length: value }).success,
					`${String(value)} (${typeof value})`,
				);
			}
		});
		test("TrustChainConstraintsSchema accepts max_path_length of 0", (t) => {
			t.true(TrustChainConstraintsSchema.safeParse({ max_path_length: 0 }).success);
		});
		test("TrustChainConstraintsSchema ignores additional constraint parameters not defined by this spec", (t) => {
			t.true(
				TrustChainConstraintsSchema.safeParse({
					max_path_length: 1,
					custom_constraint: "some_value",
				}).success,
			);
		});
		test("TrustChainConstraintsSchema preserves custom entity types", (t) => {
			const constraints = {
				allowed_entity_types: ["openid_relying_party", "research_repository"],
			};
			const result = TrustChainConstraintsSchema.safeParse(constraints);
			t.true(result.success);
			if (result.success) t.deepEqual(result.data, constraints);
		});
		test("TrustChainConstraintsSchema accepts an empty allowed_entity_types array", (t) => {
			t.true(TrustChainConstraintsSchema.safeParse({ allowed_entity_types: [] }).success);
		});
		test("TrustChainConstraintsSchema rejects malformed allowed_entity_types", (t) => {
			for (const value of [null, "openid_provider", [""], [42], [null], [{}], [[]]]) {
				t.false(
					TrustChainConstraintsSchema.safeParse({ allowed_entity_types: value }).success,
					JSON.stringify(value),
				);
			}
		});
		test("TrustChainConstraintsSchema rejects federation_entity in allowed_entity_types constraint", (t) => {
			t.false(
				TrustChainConstraintsSchema.safeParse({ allowed_entity_types: ["federation_entity"] })
					.success,
			);
		});
	});
};
