import type QUnit from "qunit";
import { compareTrustAnchorKeys } from "../../../../packages/core/src/trust-chain/anchor-keys.js";
import { resolveTrustChains } from "../../../../packages/core/src/trust-chain/resolve.js";
import { validateTrustChain } from "../../../../packages/core/src/trust-chain/validate.js";
import type { EntityId } from "../../../../packages/core/src/types.js";
import { MockFederationBuilder } from "../../fixtures/mock-federation.js";
import { generateSigningKey, testEngine } from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── trust-chain/anchor-keys ──────────────────────────────────────
	{
		const ak_entityId = "https://ta.example.com" as EntityId;
		module("core / compareTrustAnchorKeys", () => {
			test("returns match when both sources publish the same keys", async (t) => {
				const keyOne = await generateSigningKey("ES256");
				const keyTwo = await generateSigningKey("ES256");
				const ecJwks = {
					keys: [keyOne.publicKey, keyTwo.publicKey],
				};
				const independentJwks = {
					keys: [keyTwo.publicKey, keyOne.publicKey],
				};
				const result = await compareTrustAnchorKeys(
					ecJwks,
					independentJwks,
					ak_entityId,
					testEngine,
				);
				t.true(result.match);
				t.deepEqual(result.missingInEntityConfiguration, []);
				t.deepEqual(result.missingInIndependentSource, []);
				t.deepEqual(result.mismatchedKeyMaterial, []);
			});
			test("returns missing key details when kids differ", async (t) => {
				const keyOne = await generateSigningKey("ES256");
				const keyTwo = await generateSigningKey("ES256");
				const keyThree = await generateSigningKey("ES256");
				const ecKeyOne = { ...keyOne.publicKey, kid: "key-1" };
				const ecKeyTwo = { ...keyTwo.publicKey, kid: "key-2" };
				const independentKeyTwo = { ...keyTwo.publicKey, kid: "key-2" };
				const independentKeyThree = { ...keyThree.publicKey, kid: "key-3" };
				const ecJwks = {
					keys: [ecKeyOne, ecKeyTwo],
				};
				const independentJwks = {
					keys: [independentKeyTwo, independentKeyThree],
				};
				const result = await compareTrustAnchorKeys(
					ecJwks,
					independentJwks,
					ak_entityId,
					testEngine,
				);
				t.false(result.match);
				t.deepEqual(result.missingInEntityConfiguration, ["key-3"]);
				t.deepEqual(result.missingInIndependentSource, ["key-1"]);
				t.deepEqual(result.mismatchedKeyMaterial, []);
			});
			test("reports same kid with different key material", async (t) => {
				const ecKey = await generateSigningKey("ES256");
				const independentKey = await generateSigningKey("ES256");
				const ecJwks = { keys: [{ ...ecKey.publicKey, kid: "shared-key" }] };
				const independentJwks = {
					keys: [{ ...independentKey.publicKey, kid: "shared-key" }],
				};
				const result = await compareTrustAnchorKeys(
					ecJwks,
					independentJwks,
					ak_entityId,
					testEngine,
				);
				t.false(result.match);
				t.deepEqual(result.missingInEntityConfiguration, []);
				t.deepEqual(result.missingInIndependentSource, []);
				t.deepEqual(result.mismatchedKeyMaterial, ["shared-key"]);
			});
			test("handles empty JWK sets", async (t) => {
				const keyOne = await generateSigningKey("ES256");
				const nonEmptyKey = { ...keyOne.publicKey, kid: "key-1" };
				const emptyJwks = {
					keys: [] as Array<{ kty: "EC"; kid: string; crv: string; x: string; y: string }>,
				};
				const nonEmptyJwks = {
					keys: [nonEmptyKey],
				};
				const result = await compareTrustAnchorKeys(
					emptyJwks,
					nonEmptyJwks,
					ak_entityId,
					testEngine,
				);
				t.false(result.match);
				t.deepEqual(result.missingInEntityConfiguration, ["key-1"]);
				t.deepEqual(result.missingInIndependentSource, []);
				t.deepEqual(result.mismatchedKeyMaterial, []);
			});
		});
	}

	// ── integration ──────────────────────────────────────────────────
	module("core / integration", () => {
		test("resolves and validates a 2-entity chain (leaf → TA)", async (t) => {
			const builder = new MockFederationBuilder();
			await builder.addTrustAnchor("https://ta.example.com");
			await builder.addLeaf("https://leaf.example.com", "https://ta.example.com", {
				metadata: {
					openid_relying_party: { client_name: "Test RP" },
					federation_entity: { organization_name: "Test Org" },
				},
			});
			const { trustAnchors, httpClient } = builder.build();
			const resolveResult = await resolveTrustChains(
				"https://leaf.example.com" as EntityId,
				trustAnchors,
				{ engine: testEngine, httpClient },
			);
			t.equal(resolveResult.chains.length, 1);
			const chain = resolveResult.chains[0] as (typeof resolveResult.chains)[number];
			t.equal(chain.entityId, "https://leaf.example.com");
			t.equal(chain.trustAnchorId, "https://ta.example.com");
			t.equal(chain.statements.length, 3);
			const validateResult = await validateTrustChain(chain.statements as string[], trustAnchors, {
				engine: testEngine,
				entityConfigurations: chain.entityConfigurations,
			});
			t.true(validateResult.valid);
			if (validateResult.valid) {
				t.equal(validateResult.chain.entityId, "https://leaf.example.com");
				t.equal(validateResult.chain.trustAnchorId, "https://ta.example.com");
			}
		});
		test("resolves and validates a 3-entity chain (leaf → intermediate → TA)", async (t) => {
			const builder = new MockFederationBuilder();
			await builder.addTrustAnchor("https://ta.example.com");
			await builder.addIntermediate("https://int.example.com", "https://ta.example.com");
			await builder.addLeaf("https://leaf.example.com", "https://int.example.com", {
				metadata: { openid_relying_party: { client_name: "Leaf RP" } },
			});
			const { trustAnchors, httpClient } = builder.build();
			const resolveResult = await resolveTrustChains(
				"https://leaf.example.com" as EntityId,
				trustAnchors,
				{ engine: testEngine, httpClient },
			);
			t.equal(resolveResult.chains.length, 1);
			const chain = resolveResult.chains[0] as (typeof resolveResult.chains)[number];
			t.equal(chain.statements.length, 4);
			const validateResult = await validateTrustChain(chain.statements as string[], trustAnchors, {
				engine: testEngine,
				entityConfigurations: chain.entityConfigurations,
			});
			t.true(validateResult.valid);
		});
		test("resolves and validates a 4-entity chain (leaf → int1 → int2 → TA)", async (t) => {
			const builder = new MockFederationBuilder();
			await builder.addTrustAnchor("https://edugain.example.com");
			await builder.addIntermediate("https://swamid.example.com", "https://edugain.example.com");
			await builder.addIntermediate("https://umu.example.com", "https://swamid.example.com");
			await builder.addLeaf("https://op.umu.example.com", "https://umu.example.com", {
				metadata: {
					openid_provider: {
						issuer: "https://op.umu.example.com",
						authorization_endpoint: "https://op.umu.example.com/auth",
						token_endpoint: "https://op.umu.example.com/token",
						response_types_supported: ["code"],
						subject_types_supported: ["public"],
						id_token_signing_alg_values_supported: ["ES256"],
					},
				},
			});
			const { trustAnchors, httpClient } = builder.build();
			const resolveResult = await resolveTrustChains(
				"https://op.umu.example.com" as EntityId,
				trustAnchors,
				{ engine: testEngine, httpClient },
			);
			t.equal(resolveResult.chains.length, 1);
			const chain = resolveResult.chains[0] as (typeof resolveResult.chains)[number];
			t.equal(chain.statements.length, 5);
			const validateResult = await validateTrustChain(chain.statements as string[], trustAnchors, {
				engine: testEngine,
				entityConfigurations: chain.entityConfigurations,
			});
			t.true(validateResult.valid);
			if (validateResult.valid) {
				t.equal(validateResult.chain.entityId, "https://op.umu.example.com");
				t.equal(validateResult.chain.trustAnchorId, "https://edugain.example.com");
			}
		});
		test("applies metadata policy across intermediates during validation", async (t) => {
			const builder = new MockFederationBuilder();
			await builder.addTrustAnchor("https://ta.example.com");
			await builder.addIntermediate("https://int.example.com", "https://ta.example.com", {
				metadataPolicy: {
					openid_relying_party: {
						scope: { subset_of: ["openid", "profile", "email"] },
						token_endpoint_auth_method: { default: "private_key_jwt" },
					},
				},
			});
			await builder.addLeaf("https://leaf.example.com", "https://int.example.com", {
				metadata: {
					openid_relying_party: {
						client_name: "Policy Leaf",
						scope: "openid profile email address",
					},
				},
			});
			const { trustAnchors, httpClient } = builder.build();
			const resolveResult = await resolveTrustChains(
				"https://leaf.example.com" as EntityId,
				trustAnchors,
				{ engine: testEngine, httpClient },
			);
			t.equal(resolveResult.chains.length, 1);
			const validateResult = await validateTrustChain(
				resolveResult.chains[0]?.statements as string[],
				trustAnchors,
				{ engine: testEngine, entityConfigurations: resolveResult.chains[0]?.entityConfigurations },
			);
			t.true(validateResult.valid);
			if (validateResult.valid) {
				const rpMeta = validateResult.chain.resolvedMetadata.openid_relying_party;
				t.notEqual(rpMeta, undefined);
				t.equal(rpMeta?.scope, "openid profile email");
				t.equal(rpMeta?.token_endpoint_auth_method, "private_key_jwt");
			}
		});
		test("enforces constraints during validation", async (t) => {
			const builder = new MockFederationBuilder();
			await builder.addTrustAnchor("https://ta.example.com");
			await builder.addIntermediate("https://int.example.com", "https://ta.example.com", {
				constraints: { max_path_length: 1, naming_constraints: { permitted: [".example.com"] } },
			});
			await builder.addLeaf("https://leaf.example.com", "https://int.example.com", {
				metadata: { openid_relying_party: { client_name: "Constrained Leaf" } },
			});
			const { trustAnchors, httpClient } = builder.build();
			const resolveResult = await resolveTrustChains(
				"https://leaf.example.com" as EntityId,
				trustAnchors,
				{ engine: testEngine, httpClient },
			);
			t.equal(resolveResult.chains.length, 1);
			const validateResult = await validateTrustChain(
				resolveResult.chains[0]?.statements as string[],
				trustAnchors,
				{ engine: testEngine, entityConfigurations: resolveResult.chains[0]?.entityConfigurations },
			);
			t.true(validateResult.valid);
		});
		test("rejects chain when naming constraints violated", async (t) => {
			const builder = new MockFederationBuilder();
			await builder.addTrustAnchor("https://ta.example.com");
			await builder.addIntermediate("https://int.example.com", "https://ta.example.com", {
				constraints: { naming_constraints: { permitted: [".restricted.com"] } },
			});
			await builder.addLeaf("https://leaf.example.com", "https://int.example.com", {
				metadata: { openid_relying_party: { client_name: "Wrong Domain Leaf" } },
			});
			const { trustAnchors, httpClient } = builder.build();
			const resolveResult = await resolveTrustChains(
				"https://leaf.example.com" as EntityId,
				trustAnchors,
				{ engine: testEngine, httpClient },
			);
			t.equal(resolveResult.chains.length, 1);
			const validateResult = await validateTrustChain(
				resolveResult.chains[0]?.statements as string[],
				trustAnchors,
				{
					engine: testEngine,
					verboseErrors: true,
					entityConfigurations: resolveResult.chains[0]?.entityConfigurations,
				},
			);
			t.false(validateResult.valid);
			t.true(validateResult.errors.some((e) => e.code === "ERR_CONSTRAINT_VIOLATION"));
		});
	});
};
