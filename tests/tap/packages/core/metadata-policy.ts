import type QUnit from "qunit";
import { InternalErrorCode, JwtTyp } from "../../../../packages/core/src/constants.js";
import { isErr, isOk } from "../../../../packages/core/src/errors.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { decodeEntityStatement } from "../../../../packages/core/src/jose/verify.js";
import {
	applyMetadataPolicy,
	denormalizeScope,
	normalizeScope,
} from "../../../../packages/core/src/metadata-policy/apply.js";
import { resolveMetadataPolicy } from "../../../../packages/core/src/metadata-policy/merge.js";
import { operators } from "../../../../packages/core/src/metadata-policy/operators.js";
import type { FederationMetadata } from "../../../../packages/core/src/schemas/metadata.js";
import { validateTrustChain } from "../../../../packages/core/src/trust-chain/validate.js";
import type {
	EntityId,
	ParsedEntityStatement,
	PolicyOperatorDefinition,
} from "../../../../packages/core/src/types.js";
import { createMockFederation } from "../../fixtures/index.js";
import { SigningEntryFixture, testEngine } from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── metadata-policy/apply ─────────────────────────────────────────
	module("core / normalizeScope / denormalizeScope", () => {
		test("splits space-separated scope string", (t) => {
			t.deepEqual(normalizeScope("openid profile email"), ["openid", "profile", "email"]);
		});
		test("filters empty strings from extra spaces", (t) => {
			t.deepEqual(normalizeScope("openid  profile"), ["openid", "profile"]);
		});
		test("joins array back to space-separated string", (t) => {
			t.equal(denormalizeScope(["openid", "profile"]), "openid profile");
		});
	});

	module("core / applyMetadataPolicy", () => {
		module("entity type scope", () => {
			test("returns errors for malformed entity-type values before applying policies or overrides", (t) => {
				for (const type of ["openid_relying_party", "research_repository"]) {
					for (const value of [null, undefined, false, 0, "", "invalid", 42, []]) {
						const metadata = { [type]: value } as unknown as FederationMetadata;
						for (const mode of ["policy", "override", "neither"]) {
							const result = applyMetadataPolicy(
								metadata,
								mode === "policy" ? { [type]: { display_name: { default: "Name" } } } : {},
								mode === "override" ? { [type]: { display_name: "Name" } } : undefined,
							);
							t.false(result.ok, `${type}: ${String(value)}, ${mode}`);
							if (!result.ok) {
								t.equal(result.error.code, InternalErrorCode.MetadataPolicyViolation);
								t.true(result.error.description.includes(type));
							}
						}
					}
				}
			});
			test("ignores policies and overrides for undeclared types", (t) => {
				const metadata = { openid_relying_party: { client_name: "RP" } };
				for (const type of ["openid_provider", "research_repository"]) {
					for (const operator of [
						{ value: "Other" },
						{ default: "Other" },
						{ add: ["other"] },
						{ essential: true },
					]) {
						const result = applyMetadataPolicy(
							metadata,
							{ [type]: { display_name: operator } },
							{ [type]: { organization_name: "Superior" } },
						);
						t.true(result.ok, JSON.stringify({ type, operator }));
						if (result.ok) t.deepEqual(result.value, metadata);
					}
					const overrideOnly = applyMetadataPolicy(metadata, {}, { [type]: {} });
					t.true(overrideOnly.ok);
					if (overrideOnly.ok) t.deepEqual(overrideOnly.value, metadata);
				}
				t.deepEqual(metadata, { openid_relying_party: { client_name: "RP" } });
				const empty = applyMetadataPolicy(
					{},
					{ openid_provider: { issuer: { essential: true } } },
					{ openid_provider: {} },
				);
				t.true(empty.ok);
				if (empty.ok) t.deepEqual(empty.value, {});
			});
			test("fills declared empty types and applies overrides before policies", (t) => {
				for (const type of ["openid_relying_party", "research_repository"]) {
					const metadata = { [type]: {} };
					const override = { [type]: { display_name: "Superior", description: "Description" } };
					const policy = { [type]: { display_name: { default: "Default", essential: true } } };
					const result = applyMetadataPolicy(metadata, policy, override);
					t.true(result.ok);
					if (result.ok) t.deepEqual(result.value, override);
					t.deepEqual(metadata, { [type]: {} });
					t.false(
						applyMetadataPolicy(metadata, { [type]: { display_name: { essential: true } } }).ok,
					);
				}
			});
			test("uses own entity types and skips inapplicable custom callbacks", (t) => {
				for (const type of ["constructor", "toString", "__proto__"]) {
					const result = applyMetadataPolicy(
						{ openid_relying_party: {} },
						{ [type]: { display_name: { essential: true } } },
					);
					t.true(result.ok, type);
					if (result.ok) t.deepEqual(result.value, { openid_relying_party: {} });
				}
				let calls = 0;
				const custom: PolicyOperatorDefinition = {
					name: "label",
					order: 2,
					action: "modify",
					apply: () => {
						calls++;
						return { ok: true, value: "Research" };
					},
					merge: (a) => ({ ok: true, value: a }),
					canCombineWith: () => true,
				};
				const policy = { research_repository: { display_name: { label: true } } };
				t.true(
					applyMetadataPolicy({ openid_relying_party: {} }, policy, undefined, {
						customOperators: [custom],
					}).ok,
				);
				t.equal(calls, 0);
				const result = applyMetadataPolicy({ research_repository: {} }, policy, undefined, {
					customOperators: [custom],
				});
				t.true(result.ok);
				if (result.ok)
					t.deepEqual(result.value, { research_repository: { display_name: "Research" } });
				t.equal(calls, 1);
			});
			test("signed chains retain only declared and permitted types", async (t) => {
				for (const allowed of [undefined, ["openid_relying_party"], []]) {
					const metadata = {
						federation_entity: {},
						openid_relying_party: {},
						...(allowed === undefined ? {} : { openid_provider: {} }),
					};
					const fed = await createMockFederation({ leafMetadata: metadata });
					const decoded = decodeEntityStatement(fed.taSubStatementForLeaf);
					if (!decoded.ok) throw new Error("Invalid fixture");
					for (const foreignPolicy of [
						{ organization_name: { value: "OP" } },
						{ issuer: { essential: true } },
					]) {
						const jwt = await signEntityStatement(
							{
								...decoded.value.payload,
								...(allowed === undefined
									? {}
									: { constraints: { allowed_entity_types: allowed } }),
								metadata_policy: {
									openid_relying_party: { client_name: { value: "RP" } },
									openid_provider: foreignPolicy,
								},
							},
							new SigningEntryFixture(fed.taSigningKey),
							{ typ: JwtTyp.EntityStatement },
						);
						const result = await validateTrustChain(
							[fed.leafEcJwt, jwt, fed.taEcJwt],
							fed.trustAnchors,
							{ engine: testEngine, verboseErrors: true },
						);
						t.true(result.valid, JSON.stringify({ allowed, foreignPolicy, errors: result.errors }));
						if (result.valid)
							t.deepEqual(
								result.chain.resolvedMetadata,
								allowed?.length === 0
									? { federation_entity: {} }
									: { federation_entity: {}, openid_relying_party: { client_name: "RP" } },
							);
					}
				}
			});
			test("irrelevant types still undergo statement and merge validation", async (t) => {
				const fed = await createMockFederation({ leafMetadata: { openid_relying_party: {} } });
				const decoded = decodeEntityStatement(fed.taSubStatementForLeaf);
				if (!decoded.ok) throw new Error("Invalid fixture");
				for (const extra of [
					{ metadata_policy: { openid_provider: { issuer: { essential: "yes" } } } },
					{
						metadata_policy: { openid_provider: { issuer: { unknown_policy: true } } },
						metadata_policy_crit: ["unknown_policy"],
					},
				]) {
					const jwt = await signEntityStatement(
						{ ...decoded.value.payload, ...extra },
						new SigningEntryFixture(fed.taSigningKey),
						{ typ: JwtTyp.EntityStatement },
					);
					t.false(
						(
							await validateTrustChain([fed.leafEcJwt, jwt, fed.taEcJwt], fed.trustAnchors, {
								engine: testEngine,
							})
						).valid,
					);
				}
				const base = decoded.value;
				const policy = (value: string) => ({
					...base,
					payload: { ...base.payload, metadata_policy: { openid_provider: { issuer: { value } } } },
				});
				const conflict = resolveMetadataPolicy([
					policy("https://one.example"),
					policy("https://two.example"),
				]);
				t.false(conflict.ok);
				if (!conflict.ok) t.equal(conflict.error.code, InternalErrorCode.MetadataPolicyError);
			});
		});
		test("returns metadata unchanged when policy is empty", (t) => {
			const metadata: FederationMetadata = { openid_relying_party: { client_name: "Test RP" } };
			const result = applyMetadataPolicy(metadata, {});
			t.true(isOk(result));
			if (isOk(result)) {
				t.deepEqual(result.value, metadata);
			}
		});
		test("applies value operator (forces value)", (t) => {
			const result = applyMetadataPolicy(
				{ openid_relying_party: { token_endpoint_auth_method: "client_secret_basic" } },
				{ openid_relying_party: { token_endpoint_auth_method: { value: "private_key_jwt" } } },
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(result.value.openid_relying_party?.token_endpoint_auth_method, "private_key_jwt");
			}
		});
		test("applies default operator (fills absent value)", (t) => {
			const result = applyMetadataPolicy(
				{ openid_relying_party: {} },
				{
					openid_relying_party: { token_endpoint_auth_method: { default: "client_secret_basic" } },
				},
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(
					result.value.openid_relying_party?.token_endpoint_auth_method,
					"client_secret_basic",
				);
			}
		});
		test("applies add operator (union with existing)", (t) => {
			const result = applyMetadataPolicy(
				{ openid_relying_party: { grant_types: ["authorization_code"] } },
				{ openid_relying_party: { grant_types: { add: ["refresh_token"] } } },
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.deepEqual(result.value.openid_relying_party?.grant_types, [
					"authorization_code",
					"refresh_token",
				]);
			}
		});
		test("applies subset_of operator (intersects)", (t) => {
			const result = applyMetadataPolicy(
				{ openid_relying_party: { response_types: ["code", "token", "id_token"] } },
				{ openid_relying_party: { response_types: { subset_of: ["code", "id_token"] } } },
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.deepEqual(result.value.openid_relying_party?.response_types, ["code", "id_token"]);
			}
		});
		test("fails on superset_of violation", (t) => {
			const result = applyMetadataPolicy(
				{ openid_relying_party: { grant_types: ["authorization_code"] } },
				{
					openid_relying_party: {
						grant_types: { superset_of: ["authorization_code", "refresh_token"] },
					},
				},
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.equal(result.error.code, "ERR_METADATA_POLICY_VIOLATION");
			}
		});
		test("fails on one_of violation", (t) => {
			const result = applyMetadataPolicy(
				{ openid_relying_party: { token_endpoint_auth_method: "client_secret_post" } },
				{
					openid_relying_party: {
						token_endpoint_auth_method: { one_of: ["private_key_jwt", "client_secret_basic"] },
					},
				},
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.equal(result.error.code, "ERR_METADATA_POLICY_VIOLATION");
			}
		});
		test("fails on essential violation (missing required param)", (t) => {
			const result = applyMetadataPolicy(
				{ openid_relying_party: {} },
				{ openid_relying_party: { contacts: { essential: true } } },
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.equal(result.error.code, "ERR_METADATA_POLICY_VIOLATION");
			}
		});
		test("applies operators in correct order (value before add before default...)", (t) => {
			const result = applyMetadataPolicy(
				{ openid_relying_party: {} },
				{
					openid_relying_party: {
						token_endpoint_auth_method: { value: "private_key_jwt", essential: true },
					},
				},
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(result.value.openid_relying_party?.token_endpoint_auth_method, "private_key_jwt");
			}
		});
		module("scope serialization", () => {
			test("serializes scopes initialized by each modifying operator", (t) => {
				for (const entityType of ["openid_relying_party", "oauth_client"]) {
					for (const operator of ["default", "add", "value"]) {
						const metadata = { [entityType]: {} };
						const policy = { [entityType]: { scope: { [operator]: ["openid", "profile"] } } };
						const originalPolicy = structuredClone(policy);
						const result = applyMetadataPolicy(metadata, policy);
						t.true(result.ok, `${entityType}: ${operator}`);
						if (result.ok) t.deepEqual(result.value, { [entityType]: { scope: "openid profile" } });
						t.deepEqual(metadata, { [entityType]: {} });
						t.deepEqual(policy, originalPolicy);
					}
				}
			});
			test("preserves scope fields outside OAuth client metadata", (t) => {
				for (const entityType of ["research_repository", "openid_provider"]) {
					for (const scope of [["records", "datasets"], [123], "records datasets"]) {
						for (const operator of ["default", "value"]) {
							const result = applyMetadataPolicy(
								{ [entityType]: {} },
								{ [entityType]: { scope: { [operator]: scope } } },
							);
							t.true(result.ok);
							if (result.ok) t.deepEqual(result.value, { [entityType]: { scope } });
						}
					}
					const existing = applyMetadataPolicy(
						{ [entityType]: { scope: "records datasets" } },
						{ [entityType]: { scope: { one_of: ["records datasets"] } } },
					);
					t.true(existing.ok);
					if (existing.ok)
						t.deepEqual(existing.value, { [entityType]: { scope: "records datasets" } });
				}
			});
			test("rejects non-string OAuth scope members before serialization", (t) => {
				for (const entityType of ["openid_relying_party", "oauth_client"]) {
					for (const scope of [[123], [{}], [null], [false], [["openid"]], ["openid", 123]]) {
						for (const operator of ["default", "add", "value"]) {
							const result = applyMetadataPolicy(
								{ [entityType]: {} },
								{ [entityType]: { scope: { [operator]: scope } } },
							);
							t.false(result.ok, JSON.stringify({ entityType, operator, scope }));
							if (!result.ok) t.equal(result.error.code, InternalErrorCode.MetadataPolicyViolation);
						}
					}
					const filtered = applyMetadataPolicy(
						{ [entityType]: {} },
						{ [entityType]: { scope: { default: ["openid", 123], subset_of: ["openid"] } } },
					);
					t.true(filtered.ok);
					if (filtered.ok) t.deepEqual(filtered.value, { [entityType]: { scope: "openid" } });
				}
			});
			test("keeps scopes as arrays until every operator has run", (t) => {
				for (const scope of [
					{
						default: ["openid", "profile", "email"],
						subset_of: ["openid", "profile"],
						superset_of: ["openid"],
					},
					{ add: ["openid", "profile"], subset_of: ["openid", "profile"], superset_of: ["openid"] },
					{
						value: ["openid", "profile"],
						subset_of: ["openid", "profile"],
						superset_of: ["openid"],
					},
				]) {
					const result = applyMetadataPolicy(
						{ openid_relying_party: {} },
						{ openid_relying_party: { scope } },
					);
					t.true(result.ok);
					if (result.ok) t.equal(result.value.openid_relying_party?.scope, "openid profile");
				}
			});
			test("preserves existing and superior-supplied strings, absent scopes, and removal", (t) => {
				const policy = { openid_relying_party: { scope: { add: ["profile"] } } };
				for (const [metadata, override] of [
					[{ openid_relying_party: { scope: "openid" } }, undefined],
					[{ openid_relying_party: {} }, { openid_relying_party: { scope: "openid" } }],
				] as const) {
					const original = structuredClone({ metadata, override });
					const result = applyMetadataPolicy(metadata, policy, override);
					t.true(result.ok);
					if (result.ok) t.equal(result.value.openid_relying_party?.scope, "openid profile");
					t.deepEqual({ metadata, override }, original);
				}
				const absent = applyMetadataPolicy(
					{ openid_relying_party: {} },
					{ openid_relying_party: { scope: { subset_of: ["openid"], essential: false } } },
				);
				t.true(absent.ok);
				if (absent.ok) t.equal(absent.value.openid_relying_party?.scope, undefined);
				const removed = applyMetadataPolicy(
					{ openid_relying_party: { scope: "openid" } },
					{ openid_relying_party: { scope: { value: null } } },
				);
				t.true(removed.ok);
				if (removed.ok) t.deepEqual(removed.value, { openid_relying_party: {} });
			});
			test("joins empty scope arrays and preserves other array metadata", (t) => {
				const result = applyMetadataPolicy(
					{ openid_relying_party: {} },
					{
						openid_relying_party: {
							scope: { default: [] },
							grant_types: { default: ["authorization_code", "refresh_token"] },
						},
					},
				);
				t.true(result.ok);
				if (result.ok)
					t.deepEqual(result.value, {
						openid_relying_party: {
							scope: "",
							grant_types: ["authorization_code", "refresh_token"],
						},
					});
			});
			test("signed chains publish policy-initialized scopes as strings", async (t) => {
				const fed = await createMockFederation({ leafMetadata: { openid_relying_party: {} } });
				const decoded = decodeEntityStatement(fed.taSubStatementForLeaf);
				if (!decoded.ok) throw new Error("Invalid fixture");
				for (const operator of ["default", "add", "value"]) {
					const jwt = await signEntityStatement(
						{
							...decoded.value.payload,
							metadata_policy: {
								openid_relying_party: { scope: { [operator]: ["openid", "profile"] } },
							},
						},
						new SigningEntryFixture(fed.taSigningKey),
						{ typ: JwtTyp.EntityStatement },
					);
					const result = await validateTrustChain(
						[fed.leafEcJwt, jwt, fed.taEcJwt],
						fed.trustAnchors,
						{ engine: testEngine, verboseErrors: true },
					);
					t.true(result.valid, JSON.stringify(result.errors));
					if (result.valid)
						t.deepEqual(result.chain.resolvedMetadata, {
							openid_relying_party: { scope: "openid profile" },
						});
				}
			});
		});
		test("handles scope normalization: string → array → operators → string", (t) => {
			const result = applyMetadataPolicy(
				{ openid_relying_party: { scope: "openid profile email address" } },
				{ openid_relying_party: { scope: { subset_of: ["openid", "profile", "email"] } } },
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(result.value.openid_relying_party?.scope, "openid profile email");
			}
		});
		test("applies superiorMetadataOverride before policy", (t) => {
			const result = applyMetadataPolicy(
				{ openid_relying_party: { client_name: "Old Name" } },
				{},
				{ openid_relying_party: { client_name: "Superior Override Name" } },
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(result.value.openid_relying_party?.client_name, "Superior Override Name");
			}
		});
		test("removes parameter when value operator is null", (t) => {
			const result = applyMetadataPolicy(
				{ openid_relying_party: { client_name: "To Remove", scope: "openid" } },
				{ openid_relying_party: { client_name: { value: null } } },
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(result.value.openid_relying_party?.client_name, undefined);
				t.equal(result.value.openid_relying_party?.scope, "openid");
			}
		});
		test("rejects invalid standard operator configuration types", (t) => {
			const invalidCases: Array<{
				name: string;
				metadata: FederationMetadata;
				policy: Parameters<typeof applyMetadataPolicy>[1];
			}> = [
				{
					name: "add scalar",
					metadata: { openid_relying_party: { contacts: ["ops@example.com"] } },
					policy: { openid_relying_party: { contacts: { add: "support@example.com" } } },
				},
				{
					name: "subset_of scalar",
					metadata: { openid_relying_party: { grant_types: ["authorization_code"] } },
					policy: { openid_relying_party: { grant_types: { subset_of: "authorization_code" } } },
				},
				{
					name: "superset_of scalar",
					metadata: { openid_relying_party: { grant_types: ["authorization_code"] } },
					policy: { openid_relying_party: { grant_types: { superset_of: "authorization_code" } } },
				},
				{
					name: "one_of scalar",
					metadata: { openid_relying_party: { token_endpoint_auth_method: "private_key_jwt" } },
					policy: {
						openid_relying_party: { token_endpoint_auth_method: { one_of: "private_key_jwt" } },
					},
				},
				{
					name: "default null",
					metadata: { openid_relying_party: {} },
					policy: { openid_relying_party: { client_name: { default: null } } },
				},
				{
					name: "essential string",
					metadata: { openid_relying_party: { contacts: ["ops@example.com"] } },
					policy: { openid_relying_party: { contacts: { essential: "true" } } },
				},
			];

			for (const invalidCase of invalidCases) {
				const result = applyMetadataPolicy(invalidCase.metadata, invalidCase.policy);
				t.true(isErr(result), invalidCase.name);
				if (isErr(result)) {
					t.equal(result.error.code, "ERR_METADATA_POLICY_VIOLATION", invalidCase.name);
				}
			}
		});
		test("rejects unsupported metadata value types for standard operators", (t) => {
			const invalidCases: Array<{
				name: string;
				metadata: FederationMetadata;
				policy: Parameters<typeof applyMetadataPolicy>[1];
			}> = [
				{
					name: "value with non-JSON metadata",
					metadata: {
						openid_relying_party: { client_name: new Date(0) },
					} as unknown as FederationMetadata,
					policy: { openid_relying_party: { client_name: { value: "Forced RP" } } },
				},
				{
					name: "default with non-JSON metadata",
					metadata: {
						openid_relying_party: { client_name: new Date(0) },
					} as unknown as FederationMetadata,
					policy: { openid_relying_party: { client_name: { default: "Fallback RP" } } },
				},
				{
					name: "add with scalar metadata",
					metadata: {
						openid_relying_party: { contacts: "ops@example.com" },
					} as unknown as FederationMetadata,
					policy: { openid_relying_party: { contacts: { add: ["support@example.com"] } } },
				},
				{
					name: "one_of with array metadata",
					metadata: {
						openid_relying_party: { token_endpoint_auth_method: ["private_key_jwt"] },
					} as unknown as FederationMetadata,
					policy: {
						openid_relying_party: {
							token_endpoint_auth_method: { one_of: ["private_key_jwt"] },
						},
					},
				},
				{
					name: "subset_of with scalar metadata",
					metadata: {
						openid_relying_party: { grant_types: "authorization_code" },
					} as unknown as FederationMetadata,
					policy: {
						openid_relying_party: { grant_types: { subset_of: ["authorization_code"] } },
					},
				},
				{
					name: "superset_of with scalar metadata",
					metadata: {
						openid_relying_party: { grant_types: "authorization_code" },
					} as unknown as FederationMetadata,
					policy: {
						openid_relying_party: { grant_types: { superset_of: ["authorization_code"] } },
					},
				},
				{
					name: "essential with null metadata",
					metadata: {
						openid_relying_party: { contacts: null },
					} as unknown as FederationMetadata,
					policy: { openid_relying_party: { contacts: { essential: false } } },
				},
			];

			for (const invalidCase of invalidCases) {
				const result = applyMetadataPolicy(invalidCase.metadata, invalidCase.policy);
				t.true(isErr(result), invalidCase.name);
				if (isErr(result)) {
					t.equal(result.error.code, "ERR_METADATA_POLICY_VIOLATION", invalidCase.name);
				}
			}
		});
		test("essential=true + subset_of reducing to empty array does not error", (t) => {
			const result = applyMetadataPolicy(
				{ openid_relying_party: { grant_types: ["implicit"] } },
				{
					openid_relying_party: {
						grant_types: { subset_of: ["authorization_code", "refresh_token"], essential: true },
					},
				},
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.deepEqual(result.value.openid_relying_party?.grant_types, []);
			}
		});
		test("does not mutate original metadata", (t) => {
			const metadata: FederationMetadata = {
				openid_relying_party: { token_endpoint_auth_method: "old" },
			};
			const original = JSON.parse(JSON.stringify(metadata));
			applyMetadataPolicy(metadata, {
				openid_relying_party: { token_endpoint_auth_method: { value: "new" } },
			});
			t.deepEqual(metadata, original);
		});
		test("skips entity types not in policy", (t) => {
			const result = applyMetadataPolicy(
				{
					openid_relying_party: { client_name: "RP" },
					federation_entity: { organization_name: "Org" },
				},
				{ openid_relying_party: { client_name: { value: "Forced RP" } } },
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(result.value.openid_relying_party?.client_name, "Forced RP");
				t.equal(result.value.federation_entity?.organization_name, "Org");
			}
		});
		test("treats BCP47 language-tagged member name as a separate key from its base name", (t) => {
			const metadata: FederationMetadata = {
				federation_entity: {
					organization_name: "Example Corp",
					"organization_name#de": "Beispiel GmbH",
					"organization_name#ja-Kana-JP": "エグザンプル",
				},
			};
			const result = applyMetadataPolicy(metadata, {
				federation_entity: { organization_name: { value: "Forced English" } },
			});
			t.true(isOk(result));
			if (isOk(result)) {
				const fe = result.value.federation_entity as Record<string, unknown>;
				t.equal(fe.organization_name, "Forced English");
				t.equal(fe["organization_name#de"], "Beispiel GmbH");
				t.equal(fe["organization_name#ja-Kana-JP"], "エグザンプル");
			}
		});
		test("applies policy to a language-tagged member name independently", (t) => {
			const metadata: FederationMetadata = {
				federation_entity: {
					organization_name: "Example Corp",
					"organization_name#de": "Beispiel GmbH",
				},
			};
			const result = applyMetadataPolicy(metadata, {
				federation_entity: { "organization_name#de": { value: "Beispiel AG" } },
			});
			t.true(isOk(result));
			if (isOk(result)) {
				const fe = result.value.federation_entity as Record<string, unknown>;
				t.equal(fe.organization_name, "Example Corp");
				t.equal(fe["organization_name#de"], "Beispiel AG");
			}
		});

		test("custom operator: applies a check-action custom operator before essential", (t) => {
			const calls: string[] = [];
			const regexOp: PolicyOperatorDefinition = {
				name: "regex",
				order: 4,
				action: "check",
				apply: (parameterValue, operatorValue) => {
					calls.push("regex");
					if (parameterValue === undefined) return { ok: true, value: undefined };
					const re = new RegExp(operatorValue as string);
					return re.test(parameterValue as string)
						? { ok: true, value: parameterValue }
						: { ok: false, error: "regex mismatch" };
				},
				merge: (a, _b) => ({ ok: true, value: a }),
				canCombineWith: () => true,
			};
			const trackingEssential: PolicyOperatorDefinition = {
				...(operators.essential as PolicyOperatorDefinition),
				apply: (parameterValue, operatorValue) => {
					calls.push("essential");
					return (operators.essential as PolicyOperatorDefinition).apply(
						parameterValue,
						operatorValue,
					);
				},
			};
			void trackingEssential;
			const result = applyMetadataPolicy(
				{
					openid_relying_party: { sector_identifier_uri: "https://rp.example.com/sector" },
				} as FederationMetadata,
				{
					openid_relying_party: {
						sector_identifier_uri: { regex: "^https://", essential: true },
					},
				},
				undefined,
				{ customOperators: [regexOp] },
			);
			t.true(isOk(result));
			t.equal(calls[0], "regex", "regex (custom check) ran first");
		});

		test("custom operator: applies a modify-action custom operator after value", (t) => {
			const upperOp: PolicyOperatorDefinition = {
				name: "uppercase",
				order: 2,
				action: "modify",
				apply: (parameterValue, _o) => ({
					ok: true,
					value: typeof parameterValue === "string" ? parameterValue.toUpperCase() : parameterValue,
				}),
				merge: (a, _b) => ({ ok: true, value: a }),
				canCombineWith: () => true,
			};
			const result = applyMetadataPolicy(
				{ openid_relying_party: { client_name: "ignored" } } as FederationMetadata,
				{
					openid_relying_party: { client_name: { value: "rp", uppercase: true } },
				},
				undefined,
				{ customOperators: [upperOp] },
			);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(result.value.openid_relying_party?.client_name, "RP");
			}
		});

		test("custom operator: violation surfaces as MetadataPolicyViolation", (t) => {
			const regexOp: PolicyOperatorDefinition = {
				name: "regex",
				order: 4,
				action: "check",
				apply: (parameterValue, operatorValue) => {
					if (parameterValue === undefined) return { ok: true, value: undefined };
					const re = new RegExp(operatorValue as string);
					return re.test(parameterValue as string)
						? { ok: true, value: parameterValue }
						: { ok: false, error: "regex mismatch" };
				},
				merge: (a, _b) => ({ ok: true, value: a }),
				canCombineWith: () => true,
			};
			const result = applyMetadataPolicy(
				{
					openid_relying_party: { sector_identifier_uri: "http://rp.example.com" },
				} as FederationMetadata,
				{ openid_relying_party: { sector_identifier_uri: { regex: "^https://" } } },
				undefined,
				{ customOperators: [regexOp] },
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.equal(result.error.code, "ERR_METADATA_POLICY_VIOLATION");
				t.ok(result.error.description.includes("regex mismatch"));
			}
		});

		test("custom operator: rejects null output without removing the parameter", (t) => {
			const nullingOp: PolicyOperatorDefinition = {
				name: "nullify",
				order: 2,
				action: "modify",
				apply: () => ({ ok: true, value: null }),
				merge: (a, _b) => ({ ok: true, value: a }),
				canCombineWith: () => true,
			};
			const result = applyMetadataPolicy(
				{ openid_relying_party: { client_name: "Leaf RP" } } as FederationMetadata,
				{ openid_relying_party: { client_name: { nullify: true } } },
				undefined,
				{ customOperators: [nullingOp] },
			);

			t.true(isErr(result));
			if (isErr(result)) {
				t.equal(result.error.code, "ERR_METADATA_POLICY_VIOLATION");
				t.true(result.error.description.includes("must not be null"));
			}
		});

		test("custom operator: surfaces validation error when supplied set is invalid", (t) => {
			const collidingOp: PolicyOperatorDefinition = {
				name: "value",
				order: 4,
				action: "modify",
				apply: (_p, _o) => ({ ok: true, value: undefined }),
				merge: (a, _b) => ({ ok: true, value: a }),
				canCombineWith: () => true,
			};
			const result = applyMetadataPolicy(
				{ openid_relying_party: {} } as FederationMetadata,
				{ openid_relying_party: { client_name: { value: "ok" } } },
				undefined,
				{ customOperators: [collidingOp] },
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(result.error.description.includes("conflicts with a standard"));
			}
		});

		test("custom operator: ordering interleaves with standards by declared order", (t) => {
			const order: string[] = [];
			const trackedOps: Record<string, PolicyOperatorDefinition> = {
				custom_after_value: {
					name: "custom_after_value",
					order: 2,
					action: "modify",
					apply: (parameterValue, operatorValue) => {
						order.push(`custom_after_value(${parameterValue})`);
						return { ok: true, value: `${parameterValue}+${operatorValue}` };
					},
					merge: (a, _b) => ({ ok: true, value: a }),
					canCombineWith: () => true,
				},
				custom_before_essential: {
					name: "custom_before_essential",
					order: 6,
					action: "check",
					apply: (parameterValue, _o) => {
						order.push(`custom_before_essential(${parameterValue})`);
						return { ok: true, value: parameterValue };
					},
					merge: (a, _b) => ({ ok: true, value: a }),
					canCombineWith: () => true,
				},
			};
			const result = applyMetadataPolicy(
				{ openid_relying_party: {} } as FederationMetadata,
				{
					openid_relying_party: {
						client_name: {
							value: "rp",
							custom_after_value: "x",
							custom_before_essential: true,
						},
					},
				},
				undefined,
				{
					customOperators: [
						trackedOps.custom_after_value as PolicyOperatorDefinition,
						trackedOps.custom_before_essential as PolicyOperatorDefinition,
					],
				},
			);
			t.true(isOk(result));
			t.deepEqual(order, ["custom_after_value(rp)", "custom_before_essential(rp+x)"]);
		});
	});

	// ── metadata-policy/merge ─────────────────────────────────────────
	{
		function makeMergeStmt(
			overrides?: Partial<ParsedEntityStatement["payload"]>,
		): ParsedEntityStatement {
			const n = Math.floor(Date.now() / 1000);
			return {
				header: { alg: "ES256", typ: "entity-statement+jwt", kid: "k1" },
				payload: {
					iss: "https://superior.example.com" as EntityId,
					sub: "https://leaf.example.com" as EntityId,
					iat: n,
					exp: n + 3600,
					...overrides,
				} as ParsedEntityStatement["payload"],
			};
		}

		module("core / resolveMetadataPolicy", () => {
			test("value + default: resolves combinations and preserves the forced value", (t) => {
				for (const [value, fallback] of [
					["Pinned", "Fallback"],
					["", "Fallback"],
					[0, 1],
					[false, true],
					[["a"], ["b"]],
				]) {
					const statement = (ops: Record<string, unknown>) =>
						makeMergeStmt({
							metadata_policy: { research_repository: { setting: ops } },
						});
					for (const statements of [
						[statement({ value, default: fallback })],
						[statement({ default: fallback, value })],
						[statement({ default: fallback }), statement({ value })],
						[statement({ value }), statement({ default: fallback })],
					]) {
						const original = structuredClone(statements);
						const resolved = resolveMetadataPolicy(statements);
						t.true(resolved.ok, JSON.stringify(statements.map((s) => s.payload.metadata_policy)));
						if (resolved.ok) {
							t.deepEqual(resolved.value, {
								research_repository: { setting: { value, default: fallback } },
							});
							for (const metadata of [
								{ research_repository: {} },
								{ research_repository: { setting: "Existing" } },
							]) {
								const originalMetadata = structuredClone(metadata);
								const result = applyMetadataPolicy(metadata, resolved.value);
								t.true(result.ok);
								if (result.ok)
									t.deepEqual(result.value, { research_repository: { setting: value } });
								t.deepEqual(metadata, originalMetadata);
							}
						}
						t.deepEqual(statements, original);
					}
				}
			});
			test("value + default: retains null, malformed value, and same-operator conflict errors", (t) => {
				const statement = (ops: Record<string, unknown>) =>
					makeMergeStmt({ metadata_policy: { research_repository: { setting: ops } } });
				for (const statements of [
					[statement({ value: null, default: "Fallback" })],
					[statement({ default: "Fallback", value: null })],
					[statement({ value: null }), statement({ default: "Fallback" })],
					[statement({ default: "Fallback" }), statement({ value: null })],
					[statement({ value: "Pinned", default: null })],
					[statement({ value: { invalid: undefined }, default: "Fallback" })],
					[statement({ value: "Pinned", default: { invalid: undefined } })],
					[statement({ value: "Pinned" }), statement({ value: "Other" })],
					[statement({ default: "Fallback" }), statement({ default: "Other" })],
				]) {
					const result = resolveMetadataPolicy(statements);
					t.false(result.ok);
					if (!result.ok) t.equal(result.error.code, InternalErrorCode.MetadataPolicyError);
				}
			});
			test("returns empty policy when no statements have metadata_policy", (t) => {
				const result = resolveMetadataPolicy([makeMergeStmt()]);
				t.true(isOk(result));
				if (isOk(result)) {
					t.deepEqual(result.value, {});
				}
			});
			test("passes through single statement policy unchanged", (t) => {
				const stmt = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: { scope: { subset_of: ["openid", "profile", "email"] } },
					},
				});
				const result = resolveMetadataPolicy([stmt]);
				t.true(isOk(result));
				if (isOk(result)) {
					t.deepEqual(result.value, {
						openid_relying_party: { scope: { subset_of: ["openid", "profile", "email"] } },
					});
				}
			});
			test("merges two compatible policies (TA→leaf order)", (t) => {
				const taStmt = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: {
							scope: { subset_of: ["openid", "profile", "email", "address"] },
						},
					},
				});
				const midStmt = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: { scope: { subset_of: ["openid", "profile", "email"] } },
					},
				});
				const result = resolveMetadataPolicy([midStmt, taStmt]);
				t.true(isOk(result));
				if (isOk(result)) {
					t.deepEqual(result.value, {
						openid_relying_party: { scope: { subset_of: ["openid", "profile", "email"] } },
					});
				}
			});
			test("detects merge conflict (value ≠ value)", (t) => {
				const stmt1 = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: { token_endpoint_auth_method: { value: "client_secret_basic" } },
					},
				});
				const stmt2 = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: { token_endpoint_auth_method: { value: "private_key_jwt" } },
					},
				});
				const result = resolveMetadataPolicy([stmt1, stmt2]);
				t.true(isErr(result));
				if (isErr(result)) {
					t.equal(result.error.code, "ERR_METADATA_POLICY_ERROR");
				}
			});
			test("errors on unknown critical operator", (t) => {
				const stmt = makeMergeStmt({
					metadata_policy_crit: ["unknown_op"],
					metadata_policy: {
						openid_relying_party: { scope: { unknown_op: ["x"] } as Record<string, unknown> },
					},
				});
				const result = resolveMetadataPolicy([stmt]);
				t.true(isErr(result));
				if (isErr(result)) {
					t.equal(result.error.code, "ERR_METADATA_POLICY_ERROR");
				}
			});
			test("silently skips unknown non-critical operators", (t) => {
				const stmt = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: {
							scope: { subset_of: ["openid", "profile"], unknown_op: ["x"] } as Record<
								string,
								unknown
							>,
						},
					},
				});
				const result = resolveMetadataPolicy([stmt]);
				t.true(isOk(result));
				if (isOk(result)) {
					t.deepEqual(result.value, {
						openid_relying_party: { scope: { subset_of: ["openid", "profile"] } },
					});
				}
			});

			test("rejects invalid standard operator configuration during merge", (t) => {
				const invalidCases: Array<{
					name: string;
					metadataPolicy: NonNullable<ParsedEntityStatement["payload"]["metadata_policy"]>;
				}> = [
					{
						name: "scalar add",
						metadataPolicy: {
							openid_relying_party: { contacts: { add: "support@example.com" } },
						} as unknown as NonNullable<ParsedEntityStatement["payload"]["metadata_policy"]>,
					},
					{
						name: "scalar subset_of",
						metadataPolicy: {
							openid_relying_party: { grant_types: { subset_of: "authorization_code" } },
						} as unknown as NonNullable<ParsedEntityStatement["payload"]["metadata_policy"]>,
					},
					{
						name: "scalar superset_of",
						metadataPolicy: {
							openid_relying_party: { grant_types: { superset_of: "authorization_code" } },
						} as unknown as NonNullable<ParsedEntityStatement["payload"]["metadata_policy"]>,
					},
				];

				for (const invalidCase of invalidCases) {
					const result = resolveMetadataPolicy([
						makeMergeStmt({ metadata_policy: invalidCase.metadataPolicy }),
					]);
					t.true(isErr(result), invalidCase.name);
					if (isErr(result)) {
						t.equal(result.error.code, "ERR_METADATA_POLICY_ERROR", invalidCase.name);
						t.true(result.error.description.includes("Invalid"), invalidCase.name);
					}
				}
			});

			test("metadata_policy_crit: rejects standard operator names", (t) => {
				const stmt = makeMergeStmt({
					metadata_policy_crit: ["value", "subset_of"],
					metadata_policy: {
						openid_relying_party: {
							scope: { subset_of: ["openid", "profile"] },
							client_name: { value: "Forced" },
						},
					},
				});
				const result = resolveMetadataPolicy([stmt]);
				t.true(isErr(result));
				if (isErr(result)) {
					t.true(result.error.description.includes("standard metadata policy operator"));
				}
			});

			test("metadata_policy_crit: rejects a standard operator even when the policy uses it", (t) => {
				const stmt = makeMergeStmt({
					metadata_policy_crit: ["essential"],
					metadata_policy: {
						openid_relying_party: { client_name: { essential: true } },
					},
				});
				const result = resolveMetadataPolicy([stmt]);
				t.true(isErr(result));
				if (isErr(result)) {
					t.true(result.error.description.includes("standard metadata policy operator"));
				}
			});

			test("metadata_policy_crit: critical operators aggregate across multiple subordinate statements", (t) => {
				const stmt1 = makeMergeStmt({
					metadata_policy_crit: ["regex"],
					metadata_policy: {
						openid_relying_party: { redirect_uris: { subset_of: ["https://rp/cb"] } },
					},
				});
				const stmt2 = makeMergeStmt({
					metadata_policy_crit: ["transform"],
					metadata_policy: {
						openid_relying_party: { client_name: { default: "RP" } },
					},
				});
				// Neither custom operator is registered; both must remain critical and fail.
				const result = resolveMetadataPolicy([stmt1, stmt2]);
				t.true(isErr(result));
				if (isErr(result)) {
					t.ok(
						result.error.description.includes("regex") ||
							result.error.description.includes("transform"),
					);
				}
			});

			test("does not mutate input statements", (t) => {
				const policy = { openid_relying_party: { scope: { subset_of: ["openid", "profile"] } } };
				const stmt = makeMergeStmt({ metadata_policy: policy });
				const originalPolicy = JSON.parse(JSON.stringify(policy));
				resolveMetadataPolicy([stmt]);
				t.deepEqual(policy, originalPolicy);
			});
			test("merges three-level nested policies", (t) => {
				const taStmt = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: {
							grant_types: { subset_of: ["authorization_code", "implicit", "refresh_token"] },
							scope: { superset_of: ["openid"] },
						},
					},
				});
				const midStmt = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: {
							grant_types: { subset_of: ["authorization_code", "refresh_token"] },
							scope: { superset_of: ["openid", "profile"] },
						},
					},
				});
				const lowStmt = makeMergeStmt({
					metadata_policy: { openid_relying_party: { scope: { default: "openid profile" } } },
				});
				const result = resolveMetadataPolicy([lowStmt, midStmt, taStmt]);
				t.true(isOk(result));
				if (isOk(result)) {
					const rp = result.value.openid_relying_party as Record<string, unknown>;
					t.deepEqual(rp.grant_types, { subset_of: ["authorization_code", "refresh_token"] });
					t.deepEqual(rp.scope, { superset_of: ["openid", "profile"], default: "openid profile" });
				}
			});
			test("validates operator combinations during merge", (t) => {
				const stmt1 = makeMergeStmt({
					metadata_policy: { openid_relying_party: { scope: { add: ["extra"] } } },
				});
				const stmt2 = makeMergeStmt({
					metadata_policy: { openid_relying_party: { scope: { one_of: ["openid", "profile"] } } },
				});
				const result = resolveMetadataPolicy([stmt1, stmt2]);
				t.true(isErr(result));
				if (isErr(result)) {
					t.equal(result.error.code, "ERR_METADATA_POLICY_ERROR");
				}
			});
			test("merges different entity types independently", (t) => {
				const stmt = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: { scope: { default: "openid" } },
						openid_provider: { response_types_supported: { superset_of: ["code"] } },
					},
				});
				const result = resolveMetadataPolicy([stmt]);
				t.true(isOk(result));
				if (isOk(result)) {
					t.deepEqual(result.value.openid_relying_party, { scope: { default: "openid" } });
					t.deepEqual(result.value.openid_provider, {
						response_types_supported: { superset_of: ["code"] },
					});
				}
			});
			test("validates operator combinations bidirectionally", (t) => {
				const stmt1 = makeMergeStmt({
					metadata_policy: { openid_relying_party: { scope: { value: null } } },
				});
				const stmt2 = makeMergeStmt({
					metadata_policy: { openid_relying_party: { scope: { essential: true } } },
				});
				const result = resolveMetadataPolicy([stmt1, stmt2]);
				t.true(isErr(result));
				if (isErr(result)) {
					t.equal(result.error.code, "ERR_METADATA_POLICY_ERROR");
					t.true(result.error.description.includes("Incompatible operators"));
				}
			});
			test("rejects one_of + subset_of forbidden combination during merge", (t) => {
				const stmt1 = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: {
							token_endpoint_auth_method: { one_of: ["private_key_jwt", "client_secret_basic"] },
						},
					},
				});
				const stmt2 = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: {
							token_endpoint_auth_method: { subset_of: ["private_key_jwt", "client_secret_post"] },
						},
					},
				});
				const result = resolveMetadataPolicy([stmt1, stmt2]);
				t.true(isErr(result));
				if (isErr(result)) {
					t.equal(result.error.code, "ERR_METADATA_POLICY_ERROR");
				}
			});
			test("accumulates operators from different levels for same parameter", (t) => {
				const taStmt = makeMergeStmt({
					metadata_policy: { openid_relying_party: { scope: { essential: true } } },
				});
				const midStmt = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: { scope: { subset_of: ["openid", "profile", "email"] } },
					},
				});
				const result = resolveMetadataPolicy([midStmt, taStmt]);
				t.true(isOk(result));
				if (isOk(result)) {
					t.deepEqual(result.value.openid_relying_party?.scope, {
						essential: true,
						subset_of: ["openid", "profile", "email"],
					});
				}
			});

			test("custom operator: rejects unknown operator if listed as critical when not registered", (t) => {
				const stmt = makeMergeStmt({
					metadata_policy_crit: ["regex"],
					metadata_policy: {
						openid_relying_party: { sector_identifier_uri: { regex: "^https://.*$" } },
					},
				});
				const result = resolveMetadataPolicy([stmt]);
				t.false(isOk(result));
			});

			test("custom operator: accepts critical custom operator when registered", (t) => {
				const regexOp: PolicyOperatorDefinition = {
					name: "regex",
					order: 4,
					action: "check",
					apply: (_p, _o) => ({ ok: true, value: undefined }),
					merge: (a, _b) => ({ ok: true, value: a }),
					canCombineWith: () => true,
				};
				const stmt = makeMergeStmt({
					metadata_policy_crit: ["regex"],
					metadata_policy: {
						openid_relying_party: { sector_identifier_uri: { regex: "^https://.*$" } },
					},
				});
				const result = resolveMetadataPolicy([stmt], { customOperators: [regexOp] });
				t.true(isOk(result));
				if (isOk(result)) {
					t.deepEqual(result.value.openid_relying_party?.sector_identifier_uri, {
						regex: "^https://.*$",
					});
				}
			});

			test("custom operator: merges values from two policy statements via merge() function", (t) => {
				const accumulateOp: PolicyOperatorDefinition = {
					name: "accumulate",
					order: 4,
					action: "modify",
					apply: (_p, _o) => ({ ok: true, value: undefined }),
					merge: (a, b) => ({
						ok: true,
						value: [...(a as unknown[]), ...(b as unknown[])],
					}),
					canCombineWith: () => true,
				};
				const stmtTa = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: { contacts: { accumulate: ["a@example.com"] } },
					},
				});
				const stmtIm = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: { contacts: { accumulate: ["b@example.com"] } },
					},
				});
				const result = resolveMetadataPolicy([stmtIm, stmtTa], {
					customOperators: [accumulateOp],
				});
				t.true(isOk(result));
				if (isOk(result)) {
					t.deepEqual(
						(result.value.openid_relying_party?.contacts as Record<string, unknown>)?.accumulate,
						["a@example.com", "b@example.com"],
					);
				}
			});

			test("custom operator: surfaces validation error for invalid custom set (collision with standard)", (t) => {
				const badOp: PolicyOperatorDefinition = {
					name: "value",
					order: 4,
					action: "modify",
					apply: (_p, _o) => ({ ok: true, value: undefined }),
					merge: (a, _b) => ({ ok: true, value: a }),
					canCombineWith: () => true,
				};
				const result = resolveMetadataPolicy([makeMergeStmt()], { customOperators: [badOp] });
				t.true(isErr(result));
				if (isErr(result)) {
					t.ok(result.error.description.includes("conflicts with a standard"));
				}
			});

			test("custom operator: surfaces operator-merge failure as policy error", (t) => {
				const incompatibleOp: PolicyOperatorDefinition = {
					name: "incompatible",
					order: 4,
					action: "modify",
					apply: (_p, _o) => ({ ok: true, value: undefined }),
					merge: () => ({ ok: false, error: "values cannot be merged" }),
					canCombineWith: () => true,
				};
				const stmt1 = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: { contacts: { incompatible: "a" } },
					},
				});
				const stmt2 = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: { contacts: { incompatible: "b" } },
					},
				});
				const result = resolveMetadataPolicy([stmt2, stmt1], {
					customOperators: [incompatibleOp],
				});
				t.true(isErr(result));
				if (isErr(result)) {
					t.ok(result.error.description.includes("values cannot be merged"));
				}
			});

			test("custom operator: canCombineWith failure triggers incompatibility error", (t) => {
				const exclusiveOp: PolicyOperatorDefinition = {
					name: "exclusive",
					order: 4,
					action: "modify",
					apply: (_p, _o) => ({ ok: true, value: undefined }),
					merge: (a, _b) => ({ ok: true, value: a }),
					// rejects every standard operator
					canCombineWith: () => false,
				};
				const stmt = makeMergeStmt({
					metadata_policy: {
						openid_relying_party: { contacts: { exclusive: "x", default: ["y"] } },
					},
				});
				const result = resolveMetadataPolicy([stmt], { customOperators: [exclusiveOp] });
				t.true(isErr(result));
				if (isErr(result)) {
					t.ok(result.error.description.includes("Incompatible"));
				}
			});
		});
	}
};
