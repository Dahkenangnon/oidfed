import type QUnit from "qunit";
import { JwtTyp, PolicyOperator } from "../../../../packages/core/src/constants.js";
import { isErr, isOk } from "../../../../packages/core/src/errors.js";
import type { SignEntityStatementOptions } from "../../../../packages/core/src/index.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	verifyEntityStatement,
} from "../../../../packages/core/src/jose/verify.js";
import type { JWK } from "../../../../packages/core/src/schemas/jwk.js";
import { entityId } from "../../../../packages/core/src/types.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("core / public root exports", () => {
		test("exports the backend-independent JWT and key history services", (t) => {
			t.equal(typeof CorePublic.JwsService, "function");
			t.equal(typeof CorePublic.federationEntry, "function");
			t.equal(typeof CorePublic.historicalKeysFromKeyring, "function");
			t.false("JwkSigner" in CorePublic);
			t.false("generateSigningKey" in CorePublic);
		});

		test("missing federation purposes reject without imposing a keyring-wide default", async (t) => {
			const keyring = new (await import("@oidfed/crypto")).MemoryRotatingKeyring();
			await t.rejects(CorePublic.federationEntry({ engine: testEngine, keyring }), /federation/);
		});

		test("exports exact Content-Type helpers", (t) => {
			t.equal(typeof CorePublic.parseContentTypeHeader, "function");
			t.equal(typeof CorePublic.isExactContentType, "function");
		});

		test("exports stable Entity Statement builder APIs", (t) => {
			t.equal(typeof CorePublic.decodeEntityConfiguration, "function");
			t.equal(typeof CorePublic.decodeSubordinateStatement, "function");
			t.equal(typeof CorePublic.buildEntityConfigurationPayload, "function");
			t.equal(typeof CorePublic.signEntityConfiguration, "function");
			t.equal(typeof CorePublic.buildSubordinateStatementPayload, "function");
			t.equal(typeof CorePublic.signSubordinateStatement, "function");
			t.equal(typeof CorePublic.validateEntityStatementClaims, "function");

			const rawSignOptions: SignEntityStatementOptions = { typ: JwtTyp.EntityStatement };
			t.equal(rawSignOptions.typ, JwtTyp.EntityStatement);
		});
	});

	module("core / statement builders", () => {
		test("critical extensions survive signing and require explicit consumer support", async (t) => {
			const c = CorePublic;
			const keys = await generateSigningKey("ES256");
			const jwks = { keys: [keys.publicKey] };
			const signer = new SigningEntryFixture(keys.privateKey);
			const anchor = entityId("https://anchor.example");
			const subject = entityId("https://leaf.example");
			const common = { jwks, signer, issuedAt: 1000, ttlSeconds: 600 };
			const ec = await c.signEntityConfiguration({
				...common,
				entityId: subject,
				metadata: { federation_entity: {} },
				authorityHints: [anchor],
				additionalClaims: { x_ec: { required: true } },
				crit: ["x_ec"],
			});
			const ss = await c.signSubordinateStatement({
				...common,
				issuer: anchor,
				subject,
				additionalClaims: { x_ss: false },
				crit: ["x_ss"],
			});
			const ta = await c.signEntityConfiguration({
				...common,
				entityId: anchor,
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${anchor}/fetch`,
						federation_list_endpoint: `${anchor}/list`,
					},
				},
			});
			const anchors = c.createTrustAnchorSet([{ entityId: anchor, jwks }]);
			const options = { clock: { now: () => 1100 }, clockSkewSeconds: 0 };
			for (const understood of [[], ["x_ec"], ["x_ss"], ["x_ec", "x_ss"]]) {
				const result = await c.validateTrustChain([ec, ss, ta], anchors, {
					engine: testEngine,
					...options,
					understoodCriticalClaims: new Set(understood),
				});
				t.equal(result.valid, understood.length === 2, JSON.stringify(result.errors));
			}
			for (const jwt of [ec, ss]) {
				const result = await verifyEntityStatement(jwt, jwks, { ...options, engine: testEngine });
				t.true(result.ok, "extensions are covered by the signature");
			}
			const decoded = decodeEntityStatement(ss);
			t.true(decoded.ok);
			if (decoded.ok) t.strictEqual(decoded.value.payload.x_ss, false);
		});

		test("publication extensions cannot override standard claims or disappear on serialization", async (t) => {
			const { publicKey } = await generateSigningKey("ES256");
			const build = (extensions: CorePublic.EntityStatementExtensions) => [
				() =>
					CorePublic.buildEntityConfigurationPayload({
						entityId: "https://a.example",
						jwks: { keys: [publicKey] },
						metadata: { federation_entity: {} },
						...extensions,
					}),
				() =>
					CorePublic.buildSubordinateStatementPayload({
						issuer: "https://a.example",
						subject: "https://b.example",
						jwks: { keys: [publicKey] },
						...extensions,
					}),
			];
			for (const name of CorePublic.STANDARD_ENTITY_STATEMENT_CLAIMS) {
				for (const fn of build({ additionalClaims: { [name]: "override" } }))
					t.throws(fn, /reserved/, name);
			}
			const circular: Record<string, unknown> = {};
			circular.self = circular;
			for (const value of [
				undefined,
				() => true,
				Symbol("x"),
				1n,
				NaN,
				Infinity,
				new Date(),
				circular,
				{ toJSON: () => undefined },
			]) {
				for (const fn of build({ additionalClaims: { x: value }, crit: ["x"] }))
					t.throws(fn, /JSON object data/);
			}
			for (const crit of [[], ["missing"], ["x", "x"], ["iss"], ["toString"]]) {
				for (const fn of build({ additionalClaims: { x: true }, crit })) t.throws(fn, /crit/);
			}
		});

		test("extension snapshots preserve unusual JSON names without aliases or prototype writes", async (t) => {
			const { publicKey } = await generateSigningKey("ES256");
			const before = Object.getOwnPropertyDescriptors(Object.prototype);
			const additionalClaims = JSON.parse(
				'{"__proto__":{"injected":[true]},"constructor":false,"toString":null,"toJSON":"data"}',
			) as Record<string, unknown>;
			const crit = Object.keys(additionalClaims);
			const payload = CorePublic.buildEntityConfigurationPayload({
				entityId: "https://a.example",
				jwks: { keys: [publicKey] },
				metadata: { federation_entity: {} },
				additionalClaims,
				crit,
			});
			const original = JSON.stringify(additionalClaims);
			(
				Object.getOwnPropertyDescriptor(additionalClaims, "__proto__")!.value as {
					injected: boolean[];
				}
			).injected.push(false);
			crit.push("missing");
			const wire = JSON.parse(JSON.stringify(payload));
			for (const [name, value] of Object.entries(JSON.parse(original))) {
				t.true(Object.hasOwn(wire, name));
				t.deepEqual(wire[name], value);
			}
			t.deepEqual(wire.crit, ["__proto__", "constructor", "toString", "toJSON"]);
			t.deepEqual(Object.getOwnPropertyNames(Object.prototype), Object.keys(before));
			for (const [name, saved] of Object.entries(before)) {
				const current = Object.getOwnPropertyDescriptor(Object.prototype, name);
				for (const attribute of [
					"value",
					"get",
					"set",
					"writable",
					"enumerable",
					"configurable",
				] as const)
					t.strictEqual(current?.[attribute], saved[attribute], `${name}.${attribute}`);
			}
		});
		test("builds Entity Configuration payloads with optional federation claims", async (t) => {
			const { publicKey } = await generateSigningKey("ES256");
			const payload = CorePublic.buildEntityConfigurationPayload({
				entityId: "https://leaf.example.com",
				jwks: { keys: [publicKey] },
				metadata: {
					federation_entity: { organization_name: "Leaf" },
					custom_entity_type: { enabled: true },
				},
				authorityHints: ["https://ta.example.org"],
				trustAnchorHints: ["https://hint.example.org"],
				trustMarks: [{ trust_mark_type: "https://trust.example.org/mark", trust_mark: "jwt" }],
				issuedAt: 1_000,
				ttlSeconds: 600,
			});

			t.equal(payload.iss, "https://leaf.example.com");
			t.equal(payload.sub, "https://leaf.example.com");
			t.equal(payload.iat, 1_000);
			t.equal(payload.exp, 1_600);
			t.deepEqual(payload.authority_hints, ["https://ta.example.org"]);
			t.deepEqual(payload.trust_anchor_hints, ["https://hint.example.org"]);
			t.deepEqual(payload.metadata?.custom_entity_type, { enabled: true });
			t.equal(payload.trust_marks?.[0]?.trust_mark_type, "https://trust.example.org/mark");
		});

		test("builds Subordinate Statement payloads with policy and constraints", async (t) => {
			const { publicKey } = await generateSigningKey("ES256");
			const payload = CorePublic.buildSubordinateStatementPayload({
				issuer: "https://ta.example.org",
				subject: "https://leaf.example.com",
				jwks: { keys: [publicKey] },
				metadata: {
					federation_entity: { organization_name: "Leaf" },
					custom_entity_type: { enabled: true },
				},
				metadataPolicy: {
					openid_relying_party: {
						contacts: { add: ["ops@example.org"] },
					},
				},
				constraints: {
					allowed_entity_types: ["openid_relying_party"],
				},
				sourceEndpoint: "https://ta.example.org/federation_fetch",
				metadataPolicyCrit: ["custom_operator"],
				issuedAt: 2_000,
				ttlSeconds: 900,
			});

			t.equal(payload.iss, "https://ta.example.org");
			t.equal(payload.sub, "https://leaf.example.com");
			t.equal(payload.iat, 2_000);
			t.equal(payload.exp, 2_900);
			t.deepEqual(payload.metadata?.custom_entity_type, { enabled: true });
			t.deepEqual(payload.metadata_policy_crit, ["custom_operator"]);
			t.deepEqual(payload.constraints?.allowed_entity_types, ["openid_relying_party"]);
		});

		test("sign helpers produce verifiable entity-statement JWTs", async (t) => {
			const issuerKeys = await generateSigningKey("ES256");
			const subjectKeys = await generateSigningKey("ES256");

			const ecJwt = await CorePublic.signEntityConfiguration({
				entityId: "https://ta.example.org",
				metadata: { federation_entity: { organization_name: "Trust Anchor" } },
				signer: new SigningEntryFixture(issuerKeys.privateKey),
				issuedAt: 1_000,
				ttlSeconds: 600,
			});
			const ecDecoded = decodeEntityStatement(ecJwt);
			t.true(isOk(ecDecoded));
			if (!isOk(ecDecoded)) return;
			t.equal(ecDecoded.value.header.typ, JwtTyp.EntityStatement);
			const ecVerify = await verifyEntityStatement(
				ecJwt,
				{ keys: [issuerKeys.publicKey] },
				{ engine: testEngine, clock: { now: () => 1_100 }, clockSkewSeconds: 0 },
			);
			t.true(isOk(ecVerify));

			const ssJwt = await CorePublic.signSubordinateStatement({
				issuer: "https://ta.example.org",
				subject: "https://leaf.example.com",
				jwks: { keys: [subjectKeys.publicKey] },
				metadata: { federation_entity: { organization_name: "Leaf" } },
				signer: new SigningEntryFixture(issuerKeys.privateKey),
				issuedAt: 1_000,
				ttlSeconds: 600,
			});
			const ssDecoded = decodeEntityStatement(ssJwt);
			t.true(isOk(ssDecoded));
			if (!isOk(ssDecoded)) return;
			t.equal(ssDecoded.value.header.typ, JwtTyp.EntityStatement);
			const ssVerify = await verifyEntityStatement(
				ssJwt,
				{ keys: [issuerKeys.publicKey] },
				{ engine: testEngine, clock: { now: () => 1_100 }, clockSkewSeconds: 0 },
			);
			t.true(isOk(ssVerify));
		});

		test("rejects misplaced normal Entity Statement claims", async (t) => {
			const { publicKey } = await generateSigningKey("ES256");
			const jwks = { keys: [publicKey] };
			const ecPayload = {
				iss: "https://leaf.example.com",
				sub: "https://leaf.example.com",
				iat: 1_000,
				exp: 1_600,
				jwks,
				metadata: { federation_entity: {} },
			};
			const ssPayload = {
				iss: "https://ta.example.org",
				sub: "https://leaf.example.com",
				iat: 1_000,
				exp: 1_600,
				jwks,
			};

			t.true(
				isErr(
					CorePublic.validateEntityStatementClaims(
						{ ...ecPayload, metadata_policy: { openid_relying_party: {} } },
						{ kind: "entity-configuration" },
					),
				),
			);
			t.true(
				isErr(
					CorePublic.validateEntityStatementClaims(
						{ ...ssPayload, authority_hints: ["https://ta.example.org"] },
						{ kind: "subordinate-statement" },
					),
				),
			);
			for (const claim of ["aud", "trust_anchor"] as const) {
				t.true(
					isErr(
						CorePublic.validateEntityStatementClaims(
							{ ...ecPayload, [claim]: "https://op.example.org" },
							{ kind: "entity-configuration" },
						),
					),
				);
				t.true(
					isErr(
						CorePublic.validateEntityStatementClaims(
							{ ...ssPayload, [claim]: "https://op.example.org" },
							{ kind: "subordinate-statement" },
						),
					),
				);
			}
		});

		test("rejects malformed critical claim declarations", async (t) => {
			const { publicKey } = await generateSigningKey("ES256");
			const base = {
				iss: "https://ta.example.org",
				sub: "https://leaf.example.com",
				iat: 1_000,
				exp: 1_600,
				jwks: { keys: [publicKey] },
			};

			t.true(
				isErr(
					CorePublic.validateEntityStatementClaims(
						{ ...base, crit: ["iss"] },
						{ kind: "subordinate-statement" },
					),
				),
			);
			t.true(
				isErr(
					CorePublic.validateEntityStatementClaims(
						{ ...base, crit: ["extension"] },
						{ kind: "subordinate-statement" },
					),
				),
			);
			t.true(
				isOk(
					CorePublic.validateEntityStatementClaims(
						{ ...base, crit: ["extension"], extension: true },
						{ kind: "subordinate-statement" },
					),
				),
			);
			t.true(
				isErr(
					CorePublic.validateEntityStatementClaims(
						{ ...base, metadata_policy_crit: [PolicyOperator.Value] },
						{ kind: "subordinate-statement" },
					),
				),
			);
			t.true(
				isErr(
					CorePublic.validateEntityStatementClaims(
						{ ...base, metadata_policy_crit: ["custom_operator", "custom_operator"] },
						{ kind: "subordinate-statement" },
					),
				),
			);
		});

		test("rejects malformed metadata, identifiers, keys, and time windows", async (t) => {
			const keys = await generateSigningKey("ES256");
			const jwks = { keys: [keys.publicKey] };
			const base = {
				iss: "https://leaf.example.com",
				sub: "https://leaf.example.com",
				iat: 1_000,
				exp: 1_600,
				jwks,
				metadata: { federation_entity: {} },
			};

			t.true(
				isErr(
					CorePublic.validateEntityStatementClaims(
						{
							...base,
							metadata: { federation_entity: { organization_name: null } },
						},
						{ kind: "entity-configuration" },
					),
				),
			);
			t.throws(() =>
				CorePublic.buildEntityConfigurationPayload({
					entityId: "http://leaf.example.com",
					jwks,
					metadata: { federation_entity: {} },
					issuedAt: 1_000,
					ttlSeconds: 600,
				}),
			);
			t.throws(() =>
				CorePublic.buildEntityConfigurationPayload({
					entityId: "https://leaf.example.com",
					jwks,
					metadata: { federation_entity: {} },
					issuedAt: 1_000,
					ttlSeconds: 0,
				}),
			);
			t.true(
				isErr(
					CorePublic.validateEntityStatementClaims(
						{ ...base, exp: 1_000 },
						{ kind: "entity-configuration" },
					),
				),
			);
			t.throws(() =>
				CorePublic.buildEntityConfigurationPayload({
					entityId: "https://leaf.example.com",
					jwks: { keys: [{ ...keys.publicKey, kid: undefined } as JWK] },
					metadata: { federation_entity: {} },
					issuedAt: 1_000,
					ttlSeconds: 600,
				}),
			);
			t.throws(() =>
				CorePublic.buildEntityConfigurationPayload({
					entityId: "https://leaf.example.com",
					jwks: { keys: [keys.publicKey, keys.publicKey] },
					metadata: { federation_entity: {} },
					issuedAt: 1_000,
					ttlSeconds: 600,
				}),
			);
		});
	});
};
