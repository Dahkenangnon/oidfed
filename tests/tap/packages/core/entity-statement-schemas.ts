import type QUnit from "qunit";
import { InternalErrorCode, JwtTyp, MediaType } from "../../../../packages/core/src/constants.js";
import { verifyResolveResponse } from "../../../../packages/core/src/federation-api/resolve.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import {
	decodeEntityStatement,
	decodeSubordinateStatement,
} from "../../../../packages/core/src/jose/verify.js";
import { applyMetadataPolicy } from "../../../../packages/core/src/metadata-policy/apply.js";
import { HistoricalKeyEntrySchema } from "../../../../packages/core/src/schemas/endpoints.js";
import {
	BaseEntityStatementSchema,
	EntityConfigurationSchema,
	EntityIdSchema as EntityStatementEntityIdSchema,
	SubordinateStatementSchema,
} from "../../../../packages/core/src/schemas/entity-statement.js";
import { TrustMarkOwnerSchema } from "../../../../packages/core/src/schemas/trust-mark.js";
import { validateTrustChain } from "../../../../packages/core/src/trust-chain/validate.js";
import type { PolicyOperatorDefinition } from "../../../../packages/core/src/types.js";
import { entityId, isValidEntityId } from "../../../../packages/core/src/types.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import { FixtureCrypto, SigningEntryFixture, testEngine } from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── schemas/entity-statement ─────────────────────────────────────
	{
		const es_now = Math.floor(Date.now() / 1000);

		module("core / schemas/entity-statement / EntityIdSchema", () => {
			test("accepts a valid HTTPS URL", (t) => {
				t.true(EntityStatementEntityIdSchema.safeParse("https://example.com").success);
			});
			test("rejects HTTP URL", (t) => {
				t.false(EntityStatementEntityIdSchema.safeParse("http://example.com").success);
			});
			test("rejects URL with credentials", (t) => {
				t.false(EntityStatementEntityIdSchema.safeParse("https://user:pass@example.com").success);
			});
			test("rejects URL with only username", (t) => {
				t.false(EntityStatementEntityIdSchema.safeParse("https://user@example.com").success);
			});
			test("rejects non-URL string", (t) => {
				t.false(EntityStatementEntityIdSchema.safeParse("not-a-url").success);
			});
			test("rejects empty string", (t) => {
				t.false(EntityStatementEntityIdSchema.safeParse("").success);
			});
			test("accepts HTTPS URL with path", (t) => {
				t.true(
					EntityStatementEntityIdSchema.safeParse("https://example.com/path/to/entity").success,
				);
			});
			test("rejects URL with query parameters", (t) => {
				t.false(EntityStatementEntityIdSchema.safeParse("https://example.com?foo=bar").success);
			});
			test("rejects URL with fragment", (t) => {
				t.false(EntityStatementEntityIdSchema.safeParse("https://example.com#section").success);
			});
			test("rejects URL with both query and fragment", (t) => {
				t.false(
					EntityStatementEntityIdSchema.safeParse("https://example.com?foo=bar#section").success,
				);
			});
			test("rejects URL with path and query", (t) => {
				t.false(EntityStatementEntityIdSchema.safeParse("https://example.com/path?q=1").success);
			});
			test("rejects URL exceeding 2048 characters", (t) => {
				const long = `https://example.com/${"a".repeat(2040)}`;
				t.true(long.length > 2048);
				t.false(EntityStatementEntityIdSchema.safeParse(long).success);
			});
			test("accepts URL exactly 2048 characters", (t) => {
				const path = "a".repeat(2048 - "https://example.com/".length);
				const exact = `https://example.com/${path}`;
				t.equal(exact.length, 2048);
				t.true(EntityStatementEntityIdSchema.safeParse(exact).success);
			});
		});

		module("core / schemas/entity-statement / entityId()", () => {
			test("throws for URL exceeding 2048 characters", (t) => {
				const long = `https://example.com/${"a".repeat(2040)}`;
				try {
					entityId(long);
					t.ok(false, "should have thrown");
				} catch (e: unknown) {
					t.true((e as Error).message.includes("2048"));
				}
			});
			test("accepts valid HTTPS URL within 2048 characters", (t) => {
				try {
					const result = entityId("https://example.com");
					t.equal(result, "https://example.com");
				} catch {
					t.ok(false, "should not throw");
				}
			});
		});

		module("core / schemas/entity-statement / isValidEntityId()", () => {
			test("returns false for URL exceeding 2048 characters", (t) => {
				t.false(isValidEntityId(`https://example.com/${"a".repeat(2040)}`));
			});
			test("returns true for valid HTTPS URL within 2048 characters", (t) => {
				t.true(isValidEntityId("https://example.com"));
			});
			test("returns false for URL with no host component", (t) => {
				t.false(isValidEntityId("https://"));
				t.false(isValidEntityId("https://:8080"));
			});
		});

		module("core / schemas/entity-statement / BaseEntityStatementSchema", () => {
			const validBase = {
				iss: "https://issuer.example.com",
				sub: "https://subject.example.com",
				iat: es_now,
				exp: es_now + 3600,
				jwks: { keys: [{ kty: "EC" as const, kid: "k1", crv: "P-256", x: "a", y: "b" }] },
			};
			test("accepts valid base entity statement", (t) => {
				t.true(BaseEntityStatementSchema.safeParse(validBase).success);
			});
			test("rejects when exp <= iat", (t) => {
				t.false(BaseEntityStatementSchema.safeParse({ ...validBase, exp: es_now - 100 }).success);
			});
			test("rejects when exp === iat", (t) => {
				t.false(
					BaseEntityStatementSchema.safeParse({ ...validBase, exp: es_now, iat: es_now }).success,
				);
			});
			test("allows optional fields to be absent", (t) => {
				t.true(
					BaseEntityStatementSchema.safeParse({
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						iat: es_now,
						exp: es_now + 3600,
						jwks: validBase.jwks,
					}).success,
				);
			});
			test("accepts metadata as nested records", (t) => {
				t.true(
					BaseEntityStatementSchema.safeParse({
						...validBase,
						metadata: { federation_entity: { organization_name: "Test Org" } },
					}).success,
				);
			});
			test("rejects empty metadata_policy_crit array", (t) => {
				t.false(
					BaseEntityStatementSchema.safeParse({
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						iat: es_now,
						exp: es_now + 3600,
						jwks: validBase.jwks,
						metadata_policy_crit: [],
					}).success,
				);
			});
			test("accepts metadata_policy_crit with at least one entry", (t) => {
				t.true(
					BaseEntityStatementSchema.safeParse({
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						iat: es_now,
						exp: es_now + 3600,
						jwks: validBase.jwks,
						metadata_policy_crit: ["custom_operator"],
					}).success,
				);
			});
			test("rejects empty crit array", (t) => {
				t.false(
					BaseEntityStatementSchema.safeParse({
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						iat: es_now,
						exp: es_now + 3600,
						jwks: validBase.jwks,
						crit: [],
					}).success,
				);
			});
			test("accepts crit with at least one entry", (t) => {
				t.true(
					BaseEntityStatementSchema.safeParse({
						iss: "https://issuer.example.com",
						sub: "https://subject.example.com",
						iat: es_now,
						exp: es_now + 3600,
						jwks: validBase.jwks,
						crit: ["x_custom"],
					}).success,
				);
			});
		});

		module("core / schemas/entity-statement / EntityConfigurationSchema", () => {
			const validEC = {
				iss: "https://entity.example.com",
				sub: "https://entity.example.com",
				iat: es_now,
				exp: es_now + 3600,
				jwks: { keys: [{ kty: "EC" as const, kid: "k1", crv: "P-256", x: "a", y: "b" }] },
				authority_hints: ["https://authority.example.com"],
			};
			test("accepts valid entity configuration where iss === sub", (t) => {
				t.true(EntityConfigurationSchema.safeParse(validEC).success);
			});
			test("rejects when iss !== sub", (t) => {
				t.false(
					EntityConfigurationSchema.safeParse({ ...validEC, sub: "https://other.example.com" })
						.success,
				);
			});
			test("allows authority_hints to be absent", (t) => {
				const { authority_hints: _, ...ec } = validEC;
				t.true(EntityConfigurationSchema.safeParse(ec).success);
			});
			test("accepts metadata with at least one entity type", (t) => {
				t.true(
					EntityConfigurationSchema.safeParse({
						...validEC,
						metadata: { federation_entity: { organization_name: "Test Org" } },
					}).success,
				);
			});
			test("rejects when jwks is missing", (t) => {
				const { jwks: _, ...ec } = validEC;
				t.false(EntityConfigurationSchema.safeParse(ec).success);
			});
			test("rejects metadata with no entity types (empty object)", (t) => {
				t.false(EntityConfigurationSchema.safeParse({ ...validEC, metadata: {} }).success);
			});
			test("accepts metadata with multiple entity types", (t) => {
				t.true(
					EntityConfigurationSchema.safeParse({
						...validEC,
						metadata: {
							federation_entity: { organization_name: "Test" },
							openid_relying_party: { client_name: "Test RP" },
						},
					}).success,
				);
			});
			test("rejects empty trust_anchor_hints array", (t) => {
				const baseEC = {
					iss: "https://entity.example.com",
					sub: "https://entity.example.com",
					iat: es_now,
					exp: es_now + 3600,
					jwks: { keys: [{ kty: "EC" as const, kid: "k1", crv: "P-256", x: "a", y: "b" }] },
				};
				t.false(EntityConfigurationSchema.safeParse({ ...baseEC, trust_anchor_hints: [] }).success);
			});
			test("accepts trust_anchor_hints with at least one entry", (t) => {
				const baseEC = {
					iss: "https://entity.example.com",
					sub: "https://entity.example.com",
					iat: es_now,
					exp: es_now + 3600,
					jwks: { keys: [{ kty: "EC" as const, kid: "k1", crv: "P-256", x: "a", y: "b" }] },
				};
				t.true(
					EntityConfigurationSchema.safeParse({
						...baseEC,
						trust_anchor_hints: ["https://ta.example.com"],
					}).success,
				);
			});
		});

		module("core / federation metadata validation", () => {
			const invalidFields: Record<string, unknown>[] = [
				{ endpoint_auth_signing_alg_values_supported: ["none"] },
				{ federation_resolve_endpoint: "http://leaf.example.com/resolve" },
				{ federation_resolve_endpoint: "https://leaf.example.com/resolve#fragment" },
				{ federation_resolve_endpoint: "https://leaf.example.com/resolve#" },
				{ federation_resolve_endpoint: 42 },
				{ endpoint_auth_signing_alg_values_supported: "ES256" },
			];

			test("rejects invalid subordinate federation metadata at public entry points", async (t) => {
				const fed = await createMockFederation();
				const decoded = decodeEntityStatement(fed.taSubStatementForLeaf);
				if (!decoded.ok) throw new Error("Invalid fixture");
				for (const fields of invalidFields) {
					const payload = { ...decoded.value.payload, metadata: { federation_entity: fields } };
					const label = JSON.stringify(fields);
					t.false(SubordinateStatementSchema.safeParse(payload).success, label);
					t.false(
						CorePublic.validateEntityStatementClaims(payload, { kind: "subordinate-statement" }).ok,
						label,
					);
					const jwt = await signEntityStatement(
						payload,
						new SigningEntryFixture(fed.taSigningKey),
						{
							typ: JwtTyp.EntityStatement,
						},
					);
					t.false(decodeSubordinateStatement(jwt).ok, label);
					t.throws(
						() =>
							CorePublic.buildSubordinateStatementPayload({
								issuer: TA_ID,
								subject: LEAF_ID,
								jwks: { keys: [fed.leafPublicKey] },
								metadata: payload.metadata,
							}),
						/metadata\.federation_entity/,
						label,
					);
				}
			});

			test("rejects invalid final federation metadata from policy operators", (t) => {
				for (const fields of invalidFields) {
					for (const operator of ["value", "default"]) {
						const policy = Object.fromEntries(
							Object.entries(fields).map(([key, value]) => [key, { [operator]: value }]),
						);
						const result = applyMetadataPolicy(
							{ federation_entity: {} },
							{ federation_entity: policy },
						);
						t.false(result.ok, JSON.stringify({ fields, operator }));
						if (!result.ok) {
							t.equal(result.error.code, InternalErrorCode.MetadataPolicyViolation);
							t.true(
								result.error.description.includes(`federation_entity.${Object.keys(fields)[0]}`),
							);
						}
					}
				}
				const custom: PolicyOperatorDefinition = {
					name: "replace_endpoint",
					order: 2,
					action: "modify",
					apply: () => ({ ok: true, value: "http://leaf.example.com/resolve" }),
					merge: (a) => ({ ok: true, value: a }),
					canCombineWith: () => true,
				};
				t.false(
					applyMetadataPolicy(
						{ federation_entity: {} },
						{
							federation_entity: { federation_resolve_endpoint: { replace_endpoint: true } },
						},
						undefined,
						{ customOperators: [custom] },
					).ok,
				);
			});

			test("preserves empty results, extensions and valid final transformations", (t) => {
				const samples = [
					{},
					{ federation_entity: {} },
					{
						federation_entity: {
							federation_resolve_endpoint: "https://leaf.example.com:8443/resolve?tenant=a",
							extension: { enabled: true },
						},
						custom_entity: { value: 7 },
					},
				];
				for (const metadata of samples) {
					const result = applyMetadataPolicy(metadata, {});
					t.true(result.ok);
					if (result.ok) t.deepEqual(result.value, metadata);
				}
				const repair: PolicyOperatorDefinition = {
					name: "secure_endpoint",
					order: 2,
					action: "modify",
					apply: () => ({ ok: true, value: "https://leaf.example.com/resolve" }),
					merge: (a) => ({ ok: true, value: a }),
					canCombineWith: () => true,
				};
				const result = applyMetadataPolicy(
					{ federation_entity: {} },
					{
						federation_entity: {
							federation_resolve_endpoint: {
								value: "http://leaf.example.com/resolve",
								secure_endpoint: true,
							},
						},
					},
					undefined,
					{ customOperators: [repair] },
				);
				t.true(result.ok, "validate after all operators finish");
			});

			test("checks higher statements even when a policy could repair their metadata", async (t) => {
				const fed = await createMockFederation({ leafMetadata: { federation_entity: {} } });
				const leaf = decodeEntityStatement(fed.leafEcJwt);
				const subordinate = decodeEntityStatement(fed.taSubStatementForLeaf);
				const higher = decodeEntityStatement(fed.taSubStatementForOp);
				if (!leaf.ok || !subordinate.ok || !higher.ok) throw new Error("Invalid fixture");
				const leafJwt = await signEntityStatement(
					{ ...leaf.value.payload, authority_hints: [OP_ID] },
					new SigningEntryFixture(fed.leafSigningKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const innerJwt = await signEntityStatement(
					{ ...subordinate.value.payload, iss: OP_ID },
					new SigningEntryFixture(fed.opSigningKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const outerJwt = await signEntityStatement(
					{
						...higher.value.payload,
						metadata: {
							federation_entity: { endpoint_auth_signing_alg_values_supported: ["none"] },
						},
						metadata_policy: {
							federation_entity: {
								endpoint_auth_signing_alg_values_supported: { value: ["ES256"] },
							},
						},
					},
					new SigningEntryFixture(fed.taSigningKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const result = await validateTrustChain(
					[leafJwt, innerJwt, outerJwt, fed.taEcJwt],
					fed.trustAnchors,
					{ engine: testEngine, verboseErrors: true },
				);
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) =>
							e.statementIndex === 2 &&
							e.message.includes(
								"metadata.federation_entity.endpoint_auth_signing_alg_values_supported",
							),
					),
				);
			});

			test("checks contextual and custom-operator federation metadata", async (t) => {
				const fed = await createMockFederation({ leafMetadata: { federation_entity: {} } });
				const decoded = decodeEntityStatement(fed.taSubStatementForLeaf);
				if (!decoded.ok) throw new Error("Invalid fixture");
				const custom: PolicyOperatorDefinition = {
					name: "replace_endpoint",
					order: 2,
					action: "modify",
					apply: () => ({ ok: true, value: "http://leaf.example.com/resolve" }),
					merge: (a) => ({ ok: true, value: a }),
					canCombineWith: () => true,
				};
				const customJwt = await signEntityStatement(
					{
						...decoded.value.payload,
						metadata_policy: {
							federation_entity: { federation_resolve_endpoint: { replace_endpoint: true } },
						},
					},
					new SigningEntryFixture(fed.taSigningKey),
					{ typ: JwtTyp.EntityStatement },
				);
				t.false(
					(
						await validateTrustChain([fed.leafEcJwt, customJwt, fed.taEcJwt], fed.trustAnchors, {
							engine: testEngine,
							customPolicyOperators: [custom],
						})
					).valid,
				);
				const jwt = await signEntityStatement(
					{
						...decoded.value.payload,
						metadata_policy: {
							federation_entity: { federation_resolve_endpoint: { essential: true } },
						},
					},
					new SigningEntryFixture(fed.taSigningKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const prepared = await CorePublic.prepareTrustChainValidation(
					[fed.leafEcJwt, jwt, fed.taEcJwt],
					fed.trustAnchors,
					{
						engine: testEngine,
						deferredClaims: [
							{ entityType: "federation_entity", parameter: "federation_resolve_endpoint" },
						],
					},
				);
				t.true(prepared.ok);
				if (!prepared.ok) return;
				t.false(
					(
						await CorePublic.completeTrustChainValidation(prepared.value, {
							federation_entity: { federation_resolve_endpoint: "http://leaf.example.com/resolve" },
						})
					).ok,
				);
				t.true(
					(
						await CorePublic.completeTrustChainValidation(prepared.value, {
							federation_entity: {
								federation_resolve_endpoint: "https://leaf.example.com/resolve",
							},
						})
					).ok,
				);
			});

			test("retains valid overrides and empty resolved metadata", async (t) => {
				const fed = await createMockFederation({
					leafMetadata: { federation_entity: {}, custom_entity: {} },
				});
				const leaf = decodeEntityStatement(fed.leafEcJwt);
				const decoded = decodeEntityStatement(fed.taSubStatementForLeaf);
				if (!leaf.ok || !decoded.ok) throw new Error("Invalid fixture");
				const metadata = {
					federation_entity: { organization_name: "Research Federation", extension: true },
					custom_entity: { answer: 42 },
				};
				const jwt = await signEntityStatement(
					{ ...decoded.value.payload, metadata },
					new SigningEntryFixture(fed.taSigningKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const result = await validateTrustChain(
					[fed.leafEcJwt, jwt, fed.taEcJwt],
					fed.trustAnchors,
					{ engine: testEngine },
				);
				t.true(result.valid);
				if (result.valid) t.deepEqual(result.chain.resolvedMetadata, metadata);
				for (const leafMetadata of [undefined, { custom_entity: {} }]) {
					const leafJwt = await signEntityStatement(
						{ ...leaf.value.payload, metadata: leafMetadata },
						new SigningEntryFixture(fed.leafSigningKey),
						{ typ: JwtTyp.EntityStatement },
					);
					const ssJwt = await signEntityStatement(
						{ ...decoded.value.payload, metadata: {}, constraints: { allowed_entity_types: [] } },
						new SigningEntryFixture(fed.taSigningKey),
						{ typ: JwtTyp.EntityStatement },
					);
					const checked = await validateTrustChain(
						[leafJwt, ssJwt, fed.taEcJwt],
						fed.trustAnchors,
						{ engine: testEngine },
					);
					t.true(checked.valid);
					if (checked.valid) t.deepEqual(checked.chain.resolvedMetadata, {});
				}
			});

			test("reuses an empty Resolve assessment for an anonymous request", async (t) => {
				const fed = await createMockFederation({ leafMetadata: { custom_entity: {} } });
				const statement = decodeEntityStatement(fed.taSubStatementForLeaf);
				if (!statement.ok) throw new Error("Invalid fixture");
				const constrained = await signEntityStatement(
					{ ...statement.value.payload, constraints: { allowed_entity_types: [] } },
					new SigningEntryFixture(fed.taSigningKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const issuer = statement.value.payload.iss;
				const subject = statement.value.payload.sub;
				let calls = 0;
				const service = new CorePublic.FederationResolverService({
					entityId: issuer,
					trustAnchors: fed.trustAnchors,
					crypto: FixtureCrypto.fromJWK(fed.taSigningKey),
					options: {
						...fed.options,
						httpClient: async (input) => {
							calls++;
							const url = new URL(input instanceof Request ? input.url : String(input));
							return url.pathname === "/federation_fetch" && url.searchParams.get("sub") === subject
								? new Response(constrained, {
										headers: { "Content-Type": MediaType.EntityStatement },
									})
								: fed.httpClient(input);
						},
					},
				});
				const request = new Request(
					`${issuer}/resolve?sub=${encodeURIComponent(subject)}&trust_anchor=${encodeURIComponent(issuer)}`,
				);
				const fresh = await service.resolve(request);
				t.equal(fresh.status, 200);
				const after = calls;
				const cached = await service.handleRequest(request);
				t.equal(cached.status, 200);
				t.equal(calls, after, "cache reuse performs no discovery");
				const result = await verifyResolveResponse(
					await cached.text(),
					{ keys: [fed.taPublicKey] },
					{
						engine: testEngine,
						expectedIssuer: issuer,
						expectedSubject: subject,
					},
				);
				t.true(result.ok);
				if (result.ok) t.deepEqual(result.value.metadata, {});
			});

			test("rejects invalid federation metadata in signed overrides and resolved policies", async (t) => {
				const fed = await createMockFederation({ leafMetadata: { federation_entity: {} } });
				const decoded = decodeEntityStatement(fed.taSubStatementForLeaf);
				if (!decoded.ok) throw new Error("Invalid fixture");
				for (const fields of invalidFields) {
					for (const mode of ["override", "value", "default"]) {
						const policy = Object.fromEntries(
							Object.entries(fields).map(([key, value]) => [key, { [mode]: value }]),
						);
						const payload = {
							...decoded.value.payload,
							...(mode === "override"
								? { metadata: { federation_entity: fields } }
								: { metadata_policy: { federation_entity: policy } }),
						};
						const jwt = await signEntityStatement(
							payload,
							new SigningEntryFixture(fed.taSigningKey),
							{
								typ: JwtTyp.EntityStatement,
							},
						);
						const chain = [fed.leafEcJwt, jwt, fed.taEcJwt];
						const result = await validateTrustChain(chain, fed.trustAnchors, {
							engine: testEngine,
							verboseErrors: true,
						});
						t.false(result.valid, JSON.stringify({ fields, mode }));
						t.true(
							result.errors.some(
								(e) =>
									e.code ===
									(mode === "override"
										? InternalErrorCode.TrustChainInvalid
										: InternalErrorCode.MetadataPolicyViolation),
							),
						);
						const generic = await validateTrustChain(chain, fed.trustAnchors, {
							engine: testEngine,
						});
						t.deepEqual(generic.errors, [
							{
								code: InternalErrorCode.TrustChainInvalid,
								message: "Trust chain validation failed",
							},
						]);
					}
				}
			});
		});

		module("core / schemas/entity-statement / SubordinateStatementSchema", () => {
			const validSS = {
				iss: "https://authority.example.com",
				sub: "https://subordinate.example.com",
				iat: es_now,
				exp: es_now + 3600,
				jwks: { keys: [{ kty: "EC" as const, kid: "k1", crv: "P-256", x: "a", y: "b" }] },
			};
			test("accepts valid subordinate statement", (t) => {
				t.true(SubordinateStatementSchema.safeParse(validSS).success);
			});
			test("accepts with optional source_endpoint", (t) => {
				t.true(
					SubordinateStatementSchema.safeParse({
						...validSS,
						source_endpoint: "https://authority.example.com/federation_fetch",
					}).success,
				);
			});
			test("rejects when exp <= iat", (t) => {
				t.false(SubordinateStatementSchema.safeParse({ ...validSS, exp: es_now - 100 }).success);
			});
			test("rejects when iss === sub", (t) => {
				t.false(
					SubordinateStatementSchema.safeParse({
						...validSS,
						iss: "https://same.example.com",
						sub: "https://same.example.com",
					}).success,
				);
			});
			test("rejects when jwks is missing", (t) => {
				const { jwks: _, ...ss } = validSS;
				t.false(SubordinateStatementSchema.safeParse(ss).success);
			});
		});

		module("core / schemas/entity-statement / TrustMarkOwnerSchema", () => {
			test("preserves extra members", (t) => {
				const result = TrustMarkOwnerSchema.safeParse({
					sub: "https://owner.example.com",
					jwks: { keys: [{ kty: "EC", kid: "k1", crv: "P-256", x: "a", y: "b" }] },
					organization_name: "Example Org",
				});
				t.true(result.success);
				if (result.success) {
					t.equal((result.data as Record<string, unknown>).organization_name, "Example Org");
				}
			});
		});

		module("core / schemas/entity-statement / HistoricalKeyEntrySchema", () => {
			test("requires kid field", (t) => {
				t.false(HistoricalKeyEntrySchema.safeParse({ kty: "EC", exp: es_now + 3600 }).success);
			});
			test("accepts entry with kid", (t) => {
				t.true(
					HistoricalKeyEntrySchema.safeParse({ kty: "EC", kid: "key-1", exp: es_now + 3600 })
						.success,
				);
			});
		});
	}
};
