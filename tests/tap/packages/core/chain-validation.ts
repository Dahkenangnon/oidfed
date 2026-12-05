import type { CompactSign, JWK as JoseJWK, JWTHeaderParameters, JWTPayload, SignJWT } from "jose";
import type QUnit from "qunit";
import { InternalErrorCode, JwtTyp } from "../../../../packages/core/src/constants.js";
import { isOk } from "../../../../packages/core/src/errors.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { decodeEntityConfiguration } from "../../../../packages/core/src/jose/verify.js";
import type { EntityStatementPayload } from "../../../../packages/core/src/schemas/entity-statement.js";
import type { JWK } from "../../../../packages/core/src/schemas/jwk.js";
import {
	longestExpiry,
	preferTrustAnchor,
	shortestChain,
} from "../../../../packages/core/src/trust-chain/selection.js";
import {
	calculateChainExpiration,
	chainRemainingTtl,
	describeTrustChain,
	isChainExpired,
	validateTrustChain,
} from "../../../../packages/core/src/trust-chain/validate.js";
import type {
	EntityId,
	ParsedEntityStatement,
	PolicyOperatorDefinition,
	TrustAnchorSet,
	ValidatedTrustChain,
} from "../../../../packages/core/src/types.js";
import { entityId } from "../../../../packages/core/src/types.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── trust-chain/validate ──────────────────────────────────────────
	{
		const vt_now = Math.floor(Date.now() / 1000);
		async function vt_signEC(
			eid: string,
			privateKey: JWK,
			publicKey: JWK,
			overrides?: Record<string, unknown>,
		) {
			return signEntityStatement(
				{
					iss: eid,
					sub: eid,
					iat: vt_now,
					exp: vt_now + 3600,
					jwks: { keys: [publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${eid}/fetch`,
							federation_list_endpoint: `${eid}/list`,
						},
					},
					...overrides,
				},
				new SigningEntryFixture(privateKey),
				{ typ: JwtTyp.EntityStatement },
			);
		}
		async function vt_signSS(
			issuer: string,
			subject: string,
			privateKey: JWK,
			subjectPublicKey: JWK,
			overrides?: Record<string, unknown>,
		) {
			return signEntityStatement(
				{
					iss: issuer,
					sub: subject,
					iat: vt_now,
					exp: vt_now + 3600,
					jwks: { keys: [subjectPublicKey] },
					...overrides,
				},
				new SigningEntryFixture(privateKey),
				{ typ: JwtTyp.EntityStatement },
			);
		}
		async function vt_signRawPayload(payloadJson: string, privateKey: JWK) {
			const jose = await import("jose");
			const cryptoKey = await jose.importJWK(privateKey as unknown as JoseJWK, "ES256");
			return new jose.CompactSign(new TextEncoder().encode(payloadJson))
				.setProtectedHeader({
					alg: "ES256",
					kid: privateKey.kid,
					typ: JwtTyp.EntityStatement,
				} as JWTHeaderParameters)
				.sign(cryptoKey as Parameters<CompactSign["sign"]>[0]);
		}
		async function vt_buildSimple() {
			const taKeys = await generateSigningKey("ES256");
			const leafKeys = await generateSigningKey("ES256");
			const leafEc = await vt_signEC(
				"https://leaf.example.com",
				leafKeys.privateKey,
				leafKeys.publicKey,
				{
					authority_hints: ["https://ta.example.com"],
					metadata: {
						federation_entity: { organization_name: "Leaf Org" },
						openid_relying_party: { client_name: "Leaf RP" },
					},
				},
			);
			const ss = await vt_signSS(
				"https://ta.example.com",
				"https://leaf.example.com",
				taKeys.privateKey,
				leafKeys.publicKey,
			);
			const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
			const taSet: TrustAnchorSet = new Map([
				["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
			]);
			return { chain: [leafEc, ss, taEc], taSet, taKeys, leafKeys };
		}
		module("core / validateTrustChain", () => {
			for (const scenario of [
				{
					name: "TA rejects its immediate intermediate outside the namespace",
					intermediates: 1,
					position: 2,
					excluded: false,
					violates: true,
				},
				{
					name: "TA excludes its immediate intermediate despite a permitted namespace",
					intermediates: 1,
					position: 2,
					excluded: true,
					violates: true,
				},
				{
					name: "TA rejects the top of two intermediates outside the namespace",
					intermediates: 2,
					position: 3,
					excluded: false,
					violates: true,
				},
				{
					name: "Intermediate rejects its immediate intermediate outside the namespace",
					intermediates: 2,
					position: 2,
					excluded: false,
					violates: true,
				},
				{
					name: "Intermediate excludes its immediate intermediate",
					intermediates: 2,
					position: 2,
					excluded: true,
					violates: true,
				},
				{
					name: "TA outside the namespace accepts permitted subordinates",
					intermediates: 2,
					position: 3,
					excluded: true,
					violates: false,
				},
				{
					name: "Intermediate outside the namespace accepts permitted subordinates",
					intermediates: 2,
					position: 2,
					excluded: true,
					violates: false,
				},
				{
					name: "TA rejects a directly registered leaf outside the namespace",
					intermediates: 0,
					position: 1,
					excluded: false,
					violates: true,
				},
				{
					name: "TA accepts a directly registered leaf within the namespace",
					intermediates: 0,
					position: 1,
					excluded: false,
					violates: false,
				},
			]) {
				test(`naming constraint scope: ${scenario.name}`, async (t) => {
					const ids = [
						"https://leaf.good.example",
						...Array.from(
							{ length: scenario.intermediates },
							(_, i) => `https://i${i + 1}.good.example`,
						),
						"https://anchor.example",
					];
					ids[scenario.position] = "https://issuer.example";
					if (scenario.violates && !scenario.excluded)
						ids[scenario.position - 1] = "https://subordinate.bad.example";
					const keys = await Promise.all(ids.map(() => generateSigningKey("ES256")));
					const id = (i: number) => ids[i]!;
					const key = (i: number) => keys[i]!;
					const last = ids.length - 1;
					const entityConfigurations = new Map<string, string>();
					for (let i = 1; i < last; i++)
						entityConfigurations.set(
							id(i),
							await vt_signEC(id(i), key(i).privateKey, key(i).publicKey, {
								authority_hints: [id(i + 1)],
								metadata: {
									federation_entity: {
										federation_fetch_endpoint: `${id(i)}/fetch`,
										federation_list_endpoint: `${id(i)}/list`,
									},
								},
							}),
						);
					const chain = [
						await vt_signEC(id(0), key(0).privateKey, key(0).publicKey, {
							authority_hints: [id(1)],
						}),
					];
					for (let i = 1; i <= last; i++)
						chain.push(await vt_signSS(id(i), id(i - 1), key(i).privateKey, key(i - 1).publicKey));
					const anchorEc = await vt_signEC(id(last), key(last).privateKey, key(last).publicKey);
					const anchors: TrustAnchorSet = new Map([
						[id(last) as EntityId, { jwks: { keys: [key(last).publicKey] } }],
					]);
					t.true(
						(
							await validateTrustChain([...chain, anchorEc], anchors, {
								engine: testEngine,
								entityConfigurations,
								maxTotalFetches: 0,
							})
						).valid,
						"unconstrained chain is valid",
					);
					const naming = {
						permitted: [".good.example"],
						...(scenario.excluded
							? {
									excluded: [
										new URL(id(scenario.violates ? scenario.position - 1 : scenario.position))
											.hostname,
									],
								}
							: {}),
					};
					chain[scenario.position] = await vt_signSS(
						id(scenario.position),
						id(scenario.position - 1),
						key(scenario.position).privateKey,
						key(scenario.position - 1).publicKey,
						{ constraints: { naming_constraints: naming } },
					);
					for (const includeAnchor of [false, true]) {
						const result = await validateTrustChain(
							includeAnchor ? [...chain, anchorEc] : chain,
							anchors,
							{ engine: testEngine, verboseErrors: true, entityConfigurations, maxTotalFetches: 0 },
						);
						t.equal(result.valid, !scenario.violates, `trailing anchor EC: ${includeAnchor}`);
						if (scenario.violates) {
							t.true(
								result.errors.some(
									(error) =>
										error.code === InternalErrorCode.ConstraintViolation &&
										error.statementIndex === scenario.position &&
										error.message.includes(id(scenario.position - 1)),
								),
								"reports the violating subject and carrying statement",
							);
						} else {
							t.deepEqual(result.errors, []);
						}
					}
				});
			}
			test("validates a simple 2-entity chain (leaf → TA)", async (t) => {
				const { chain, taSet } = await vt_buildSimple();
				const result = await validateTrustChain(chain, taSet, { engine: testEngine });
				t.true(result.valid);
				if (result.valid) {
					t.equal(result.chain.entityId, "https://leaf.example.com");
					t.equal(result.chain.trustAnchorId, "https://ta.example.com");
					t.equal(result.chain.statements.length, 3);
				}
			});
			test("validates chains whose compared strings use JSON escapes", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signRawPayload(
					`{"iss":"\\u0068ttps:\\/\\/leaf.example.com","sub":"https:\\/\\/leaf.example.com","iat":${vt_now},"exp":${vt_now + 3600},"jwks":{"keys":[${JSON.stringify(leafKeys.publicKey)}]},"authority_hints":["\\u0068ttps:\\/\\/ta.example.com"]}`,
					leafKeys.privateKey,
				);

				const decodedLeaf = decodeEntityConfiguration(leafEc);
				t.true(isOk(decodedLeaf));
				if (!isOk(decodedLeaf)) return;
				t.equal(decodedLeaf.value.payload.iss, "https://leaf.example.com");
				t.equal(decodedLeaf.value.payload.sub, "https://leaf.example.com");
				t.deepEqual(decodedLeaf.value.payload.authority_hints, ["https://ta.example.com"]);

				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});

				if (!result.valid) {
					t.true(result.valid, result.errors.map((error) => error.message).join("; "));
					return;
				}
				t.equal(result.chain.entityId, "https://leaf.example.com");
				t.equal(result.chain.trustAnchorId, "https://ta.example.com");
			});
			test("does not match Trust Anchors that differ only by port", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const taWithPort = "https://ta.example.com:8443";
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: [taWithPort] },
				);
				const ss = await vt_signSS(
					taWithPort,
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC(taWithPort, taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);

				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});

				t.false(result.valid);
				t.true(result.errors.some((e) => e.code === InternalErrorCode.TrustAnchorUnknown));
			});
			test("does not match leaf Entity Identifiers that differ by port or path", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const mismatchCases = [
					{ leafId: "https://leaf.example.com:8443", statementSub: "https://leaf.example.com" },
					{
						leafId: "https://leaf.example.com/tenant-a",
						statementSub: "https://leaf.example.com/tenant-b",
					},
				];

				for (const mismatchCase of mismatchCases) {
					const leafEc = await vt_signEC(
						mismatchCase.leafId,
						leafKeys.privateKey,
						leafKeys.publicKey,
						{ authority_hints: ["https://ta.example.com"] },
					);
					const ss = await vt_signSS(
						"https://ta.example.com",
						mismatchCase.statementSub,
						taKeys.privateKey,
						leafKeys.publicKey,
					);
					const taEc = await vt_signEC(
						"https://ta.example.com",
						taKeys.privateKey,
						taKeys.publicKey,
					);
					const taSet: TrustAnchorSet = new Map([
						["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
					]);

					const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
						engine: testEngine,
						verboseErrors: true,
					});

					t.false(result.valid, mismatchCase.leafId);
					t.true(
						result.errors.some((e) => e.checkNumber === 12),
						mismatchCase.leafId,
					);
				}
			});
			test("rejects Entity Statement identifiers that are not Entity Identifiers", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"http://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"http://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.field === "iss" || e.field === "sub"));
			});
			test("rejects statements whose expiration is not after issued-at", async (t) => {
				const { chain, taSet, leafKeys } = await vt_buildSimple();
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						iat: vt_now,
						exp: vt_now,
						authority_hints: ["https://ta.example.com"],
					},
				);
				const result = await validateTrustChain([leafEc, ...chain.slice(1)], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.field === "exp" || e.message.includes("exp")));
			});
			test("rejects malformed federation JWKS values in raw statements", async (t) => {
				const { chain, taSet, leafKeys } = await vt_buildSimple();
				const secondKeys = await generateSigningKey("ES256");
				const { kid: _missingKid, ...keyWithoutKid } = leafKeys.publicKey;
				const duplicateA = { ...leafKeys.publicKey, kid: "dup-kid" };
				const duplicateB = { ...secondKeys.publicKey, kid: "dup-kid" };
				const invalidJwksCases: Array<{ name: string; jwks: unknown }> = [
					{ name: "private material", jwks: { keys: [leafKeys.privateKey] } },
					{ name: "duplicate kid", jwks: { keys: [duplicateA, duplicateB] } },
					{ name: "missing kid", jwks: { keys: [keyWithoutKid] } },
				];
				for (const invalidCase of invalidJwksCases) {
					const leafEc = await vt_signEC(
						"https://leaf.example.com",
						leafKeys.privateKey,
						leafKeys.publicKey,
						{
							authority_hints: ["https://ta.example.com"],
							jwks: invalidCase.jwks,
						},
					);
					const result = await validateTrustChain([leafEc, ...chain.slice(1)], taSet, {
						engine: testEngine,
						verboseErrors: true,
					});
					t.false(result.valid, invalidCase.name);
					t.true(
						result.errors.some((e) => e.field === "jwks"),
						invalidCase.name,
					);
				}
			});
			test("rejects malformed metadata shapes in raw statements", async (t) => {
				const { chain, taSet, leafKeys } = await vt_buildSimple();
				const invalidMetadataCases: Array<{ name: string; metadata: unknown }> = [
					{ name: "metadata scalar", metadata: "bad" },
					{ name: "entity metadata null", metadata: { openid_relying_party: null } },
					{ name: "entity metadata scalar", metadata: { openid_relying_party: "bad" } },
					{ name: "entity metadata array", metadata: { openid_relying_party: [] } },
					{ name: "direct null", metadata: { custom_entity: { nested: null } } },
				];
				for (const invalidCase of invalidMetadataCases) {
					const leafEc = await vt_signEC(
						"https://leaf.example.com",
						leafKeys.privateKey,
						leafKeys.publicKey,
						{
							authority_hints: ["https://ta.example.com"],
							metadata: invalidCase.metadata,
						},
					);
					const result = await validateTrustChain([leafEc, ...chain.slice(1)], taSet, {
						engine: testEngine,
						verboseErrors: true,
					});
					t.false(result.valid, invalidCase.name);
					t.true(
						result.errors.some((e) => e.field === "metadata"),
						invalidCase.name,
					);
				}
			});
			test("preserves nulls inside metadata parameter objects and arrays", async (t) => {
				const { chain, taSet, leafKeys } = await vt_buildSimple();
				const metadata = {
					custom_entity: {
						display: [{ name: "Acme", logo: null }, null],
						nested: { value: null },
					},
				};
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"], metadata },
				);
				const result = await validateTrustChain([leafEc, ...chain.slice(1)], taSet, {
					engine: testEngine,
				});
				t.true(result.valid, JSON.stringify(result.errors));
				if (result.valid)
					t.deepEqual(result.chain.resolvedMetadata.custom_entity, metadata.custom_entity);
				const payload = CorePublic.buildEntityConfigurationPayload({
					entityId: entityId("https://leaf.example.com"),
					jwks: { keys: [leafKeys.publicKey] },
					metadata,
					authorityHints: [entityId("https://ta.example.com")],
				});
				t.deepEqual(payload.metadata, metadata);
				t.deepEqual(CorePublic.findInvalidMetadataNullPaths(metadata), []);
				for (const [value, paths] of [
					[null, [[]]],
					[{ custom_entity: null }, [["custom_entity"]]],
					[{ custom_entity: { display: null } }, [["custom_entity", "display"]]],
				] as const)
					t.deepEqual(CorePublic.findInvalidMetadataNullPaths(value), paths);
			});
			test("accepts empty entity metadata objects in raw statements", async (t) => {
				const { chain, taSet, leafKeys } = await vt_buildSimple();
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata: { openid_relying_party: {} },
					},
				);
				const result = await validateTrustChain([leafEc, ...chain.slice(1)], taSet, {
					engine: testEngine,
				});
				t.true(result.valid);
				if (!result.valid) return;
				t.deepEqual(result.chain.resolvedMetadata.openid_relying_party, {});
			});
			test("preserves valid custom entity type metadata", async (t) => {
				const { chain, taSet, leafKeys } = await vt_buildSimple();
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata: { custom_protocol: { display_name: "Custom Entity" } },
					},
				);
				const result = await validateTrustChain([leafEc, ...chain.slice(1)], taSet, {
					engine: testEngine,
				});
				t.true(result.valid);
				if (!result.valid) return;
				t.equal(result.chain.resolvedMetadata.custom_protocol?.display_name, "Custom Entity");
			});
			test("preserves OAuth-only subject metadata", async (t) => {
				const cases: Array<{
					name: string;
					entityType: "oauth_authorization_server" | "oauth_client" | "oauth_resource";
					metadata: Record<string, unknown>;
				}> = [
					{
						name: "OAuth authorization server metadata",
						entityType: "oauth_authorization_server",
						metadata: {
							issuer: "https://leaf.example.com",
							authorization_endpoint: "https://leaf.example.com/oauth2/authorize",
							token_endpoint: "https://leaf.example.com/oauth2/token",
							response_types_supported: ["code"],
						},
					},
					{
						name: "OAuth client metadata",
						entityType: "oauth_client",
						metadata: {
							client_name: "Leaf OAuth Client",
							redirect_uris: ["https://client.example.com/callback"],
							scope: "read write",
							client_registration_types: ["automatic"],
						},
					},
					{
						name: "OAuth resource metadata",
						entityType: "oauth_resource",
						metadata: {
							resource: "https://leaf.example.com/resource",
							authorization_servers: ["https://leaf.example.com"],
							scopes_supported: ["read", "write"],
						},
					},
				];

				for (const testCase of cases) {
					const { chain, taSet, leafKeys } = await vt_buildSimple();
					const leafEc = await vt_signEC(
						"https://leaf.example.com",
						leafKeys.privateKey,
						leafKeys.publicKey,
						{
							authority_hints: ["https://ta.example.com"],
							metadata: { [testCase.entityType]: testCase.metadata },
						},
					);
					const result = await validateTrustChain([leafEc, ...chain.slice(1)], taSet, {
						engine: testEngine,
					});
					t.true(result.valid, testCase.name);
					if (!result.valid) continue;
					t.deepEqual(
						result.chain.resolvedMetadata[testCase.entityType],
						testCase.metadata,
						testCase.name,
					);
					t.false(
						"openid_provider" in result.chain.resolvedMetadata,
						`${testCase.name} has no OpenID Provider metadata`,
					);
					t.false(
						"openid_relying_party" in result.chain.resolvedMetadata,
						`${testCase.name} has no OpenID Relying Party metadata`,
					);
				}
			});
			test("ignores superior metadata for subject entity types that are absent", async (t) => {
				const { chain, taSet, taKeys, leafKeys } = await vt_buildSimple();
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{ metadata: { oauth_client: { client_name: "Injected OAuth Client" } } },
				);
				const result = await validateTrustChain(
					[chain[0] as string, ss, chain[2] as string],
					taSet,
					{ engine: testEngine },
				);
				t.true(result.valid);
				if (!result.valid) return;
				t.false("oauth_client" in result.chain.resolvedMetadata);
				t.true("openid_relying_party" in result.chain.resolvedMetadata);
			});
			test("rejects malformed Entity Configuration claim values in raw statements", async (t) => {
				const { chain, taSet, taKeys, leafKeys } = await vt_buildSimple();
				const leafCases: Array<{ name: string; overrides: Record<string, unknown> }> = [
					{
						name: "invalid authority_hints entry",
						overrides: { authority_hints: ["http://ta.example.com"] },
					},
					{
						name: "invalid trust_anchor_hints entry",
						overrides: {
							authority_hints: ["https://ta.example.com"],
							trust_anchor_hints: ["http://ta.example.com"],
						},
					},
					{
						name: "malformed trust mark reference",
						overrides: {
							authority_hints: ["https://ta.example.com"],
							trust_marks: [{ trust_mark_type: "https://tm.example.com", trust_mark: "not-a-jwt" }],
						},
					},
				];

				for (const invalidCase of leafCases) {
					const leafEc = await vt_signEC(
						"https://leaf.example.com",
						leafKeys.privateKey,
						leafKeys.publicKey,
						invalidCase.overrides,
					);
					const result = await validateTrustChain([leafEc, ...chain.slice(1)], taSet, {
						engine: testEngine,
						verboseErrors: true,
					});
					t.false(result.valid, invalidCase.name);
				}

				const taCases: Array<{ name: string; overrides: Record<string, unknown> }> = [
					{
						name: "invalid trust mark issuer entity ID",
						overrides: {
							trust_mark_issuers: {
								"https://tm.example.com": ["http://issuer.example.com"],
							},
						},
					},
					{
						name: "invalid trust mark owner entity ID",
						overrides: {
							trust_mark_owners: {
								"https://tm.example.com": {
									sub: "http://owner.example.com",
									jwks: { keys: [taKeys.publicKey] },
								},
							},
						},
					},
					{
						name: "malformed trust mark reference in Trust Anchor configuration",
						overrides: {
							trust_marks: [{ trust_mark_type: "https://tm.example.com", trust_mark: "not-a-jwt" }],
						},
					},
				];

				for (const invalidCase of taCases) {
					const taEc = await vt_signEC(
						"https://ta.example.com",
						taKeys.privateKey,
						taKeys.publicKey,
						invalidCase.overrides,
					);
					const result = await validateTrustChain(
						[chain[0] as string, chain[1] as string, taEc],
						taSet,
						{ engine: testEngine, verboseErrors: true },
					);
					t.false(result.valid, invalidCase.name);
				}
			});
			test("rejects malformed critical-claim fields in raw statements", async (t) => {
				const { chain, taSet, leafKeys } = await vt_buildSimple();
				const invalidCritCases: Array<{ name: string; overrides: Record<string, unknown> }> = [
					{ name: "empty crit", overrides: { crit: [] } },
					{ name: "non-array crit", overrides: { crit: "x_custom" } },
					{ name: "non-array metadata_policy_crit", overrides: { metadata_policy_crit: "regex" } },
				];
				for (const invalidCase of invalidCritCases) {
					const leafEc = await vt_signEC(
						"https://leaf.example.com",
						leafKeys.privateKey,
						leafKeys.publicKey,
						{
							authority_hints: ["https://ta.example.com"],
							...invalidCase.overrides,
						},
					);
					const result = await validateTrustChain([leafEc, ...chain.slice(1)], taSet, {
						engine: testEngine,
						verboseErrors: true,
					});
					t.false(result.valid, invalidCase.name);
				}
			});
			test("rejects malformed metadata policy and constraints in raw subordinate statements", async (t) => {
				const { chain, taSet, taKeys, leafKeys } = await vt_buildSimple();
				const invalidSsCases: Array<{ name: string; overrides: Record<string, unknown> }> = [
					{ name: "metadata_policy null", overrides: { metadata_policy: null } },
					{
						name: "metadata_policy parameter not object",
						overrides: { metadata_policy: { openid_relying_party: { scope: "bad" } } },
					},
					{ name: "source_endpoint is not a URL", overrides: { source_endpoint: "not-a-url" } },
					{ name: "empty metadata_policy_crit", overrides: { metadata_policy_crit: [] } },
					{
						name: "non-array metadata_policy_crit",
						overrides: { metadata_policy_crit: "regex" },
					},
					{
						name: "non-string metadata_policy_crit",
						overrides: { metadata_policy_crit: [123] },
					},
					{ name: "standard metadata_policy_crit", overrides: { metadata_policy_crit: ["value"] } },
					{
						name: "invalid allowed_entity_types",
						overrides: { constraints: { allowed_entity_types: ["federation_entity"] } },
					},
					{
						name: "empty allowed_entity_types identifier",
						overrides: { constraints: { allowed_entity_types: [""] } },
					},
					{
						name: "non-string allowed_entity_types identifier",
						overrides: { constraints: { allowed_entity_types: [42] } },
					},
				];
				for (const invalidCase of invalidSsCases) {
					const ss = await vt_signSS(
						"https://ta.example.com",
						"https://leaf.example.com",
						taKeys.privateKey,
						leafKeys.publicKey,
						invalidCase.overrides,
					);
					const result = await validateTrustChain(
						[chain[0] as string, ss, chain[2] as string],
						taSet,
						{ engine: testEngine, verboseErrors: true },
					);
					t.false(result.valid, invalidCase.name);
				}
			});
			test("rejects duplicate metadata_policy members in raw subordinate statements", async (t) => {
				const { chain, taSet, taKeys, leafKeys } = await vt_buildSimple();
				const baseClaims = [
					`"iss":"https://ta.example.com"`,
					`"sub":"https://leaf.example.com"`,
					`"iat":${vt_now}`,
					`"exp":${vt_now + 3600}`,
					`"jwks":${JSON.stringify({ keys: [leafKeys.publicKey] })}`,
				].join(",");
				const duplicateCases: Array<{ name: string; metadataPolicyJson: string }> = [
					{
						name: "duplicate entity type",
						metadataPolicyJson:
							'{"openid_relying_party":{"scope":{"default":"openid"}},"openid_relying_party":{"scope":{"default":"profile"}}}',
					},
					{
						name: "duplicate metadata parameter",
						metadataPolicyJson:
							'{"openid_relying_party":{"scope":{"default":"openid"},"scope":{"default":"profile"}}}',
					},
					{
						name: "duplicate operator",
						metadataPolicyJson:
							'{"openid_relying_party":{"scope":{"default":"openid","default":"profile"}}}',
					},
				];

				for (const duplicateCase of duplicateCases) {
					const ss = await vt_signRawPayload(
						`{${baseClaims},"metadata_policy":${duplicateCase.metadataPolicyJson}}`,
						taKeys.privateKey,
					);
					const result = await validateTrustChain(
						[chain[0] as string, ss, chain[2] as string],
						taSet,
						{ engine: testEngine, verboseErrors: true },
					);
					t.false(result.valid, duplicateCase.name);
					t.true(
						result.errors.some(
							(error) =>
								error.field === "metadata_policy" &&
								error.message.includes("Duplicate metadata_policy member"),
						),
						duplicateCase.name,
					);
				}
			});
			test("applies final subordinate statement when Trust Anchor configuration is omitted", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata: {
							openid_relying_party: { client_name: "Original RP" },
							oauth_client: { client_id: "removed-by-constraint" },
						},
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{
						metadata: { openid_relying_party: { client_name: "TA Override" } },
						metadata_policy: {
							openid_relying_party: { contacts: { default: ["ops@example.com"] } },
						},
						constraints: { allowed_entity_types: ["openid_relying_party"] },
					},
				);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.true(result.valid);
				if (!result.valid) return;
				t.equal(result.chain.trustAnchorId, "https://ta.example.com");
				t.equal(result.chain.resolvedMetadata.openid_relying_party?.client_name, "TA Override");
				t.deepEqual(result.chain.resolvedMetadata.openid_relying_party?.contacts, [
					"ops@example.com",
				]);
				t.false("oauth_client" in result.chain.resolvedMetadata);
			});
			test("accepts registered critical custom metadata policy operators", async (t) => {
				const { chain, taSet, taKeys, leafKeys } = await vt_buildSimple();
				const regexOp: PolicyOperatorDefinition = {
					name: "regex",
					order: 4,
					action: "check",
					apply: (parameterValue, operatorValue) => {
						if (parameterValue === undefined) return { ok: true, value: undefined };
						return new RegExp(operatorValue as string).test(parameterValue as string)
							? { ok: true, value: parameterValue }
							: { ok: false, error: "regex mismatch" };
					},
					merge: (a, _b) => ({ ok: true, value: a }),
					canCombineWith: () => true,
				};
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata: {
							openid_relying_party: {
								sector_identifier_uri: "https://rp.example.com/sector.json",
							},
						},
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{
						metadata_policy_crit: ["regex"],
						metadata_policy: {
							openid_relying_party: { sector_identifier_uri: { regex: "^https://rp" } },
						},
					},
				);
				const result = await validateTrustChain([leafEc, ss, chain[2] as string], taSet, {
					engine: testEngine,
					customPolicyOperators: [regexOp],
					verboseErrors: true,
				});
				t.true(result.valid);
			});
			test("rejects aud in ordinary trust chains by default", async (t) => {
				const { chain, taSet, leafKeys } = await vt_buildSimple();
				const registrationEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						aud: "https://op.example.com",
						authority_hints: ["https://ta.example.com"],
						metadata: {
							federation_entity: { organization_name: "Leaf Org" },
							openid_relying_party: { client_name: "Leaf RP" },
						},
					},
				);
				const result = await validateTrustChain([registrationEc, ...chain.slice(1)], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.field === "aud"));
			});
			test("allows aud only on the first explicit registration trust-chain statement", async (t) => {
				const { chain, taSet, leafKeys } = await vt_buildSimple();
				const registrationEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						aud: "https://op.example.com",
						authority_hints: ["https://ta.example.com"],
						metadata: {
							federation_entity: { organization_name: "Leaf Org" },
							openid_relying_party: { client_name: "Leaf RP" },
						},
					},
				);
				const result = await validateTrustChain([registrationEc, ...chain.slice(1)], taSet, {
					engine: testEngine,
					explicitRegistrationAudience: "https://op.example.com",
				});
				t.true(result.valid);
			});
			test("rejects aud on later statements even with explicit registration audience", async (t) => {
				const { chain, taSet, taKeys, leafKeys } = await vt_buildSimple();
				const ssWithAud = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{ aud: "https://op.example.com" },
				);
				const result = await validateTrustChain(
					[chain[0] as string, ssWithAud, chain[2] as string],
					taSet,
					{
						engine: testEngine,
						verboseErrors: true,
						explicitRegistrationAudience: "https://op.example.com",
					},
				);
				t.false(result.valid);
				t.true(result.errors.some((e) => e.field === "aud" && e.statementIndex === 1));
			});
			test("accepts chain that omits the Trust Anchor EC at the end", async (t) => {
				const { chain, taSet } = await vt_buildSimple();
				// Drop the trailing TA Entity Configuration. The remaining array is
				// [leaf EC, TA-signed SS]; the TA's public keys come from `taSet`.
				const chainWithoutTaEc = chain.slice(0, -1);
				const result = await validateTrustChain(chainWithoutTaEc, taSet, { engine: testEngine });
				t.true(result.valid);
				if (result.valid) {
					t.equal(result.chain.entityId, "https://leaf.example.com");
					t.equal(result.chain.trustAnchorId, "https://ta.example.com");
					t.equal(result.chain.statements.length, 2);
				}
			});
			test("rejects omitted Trust Anchor EC chain ending at an unknown issuer", async (t) => {
				const leafKeys = await generateSigningKey("ES256");
				const unknownKeys = await generateSigningKey("ES256");
				const trustedKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://unknown.example.com"] },
				);
				const ss = await vt_signSS(
					"https://unknown.example.com",
					"https://leaf.example.com",
					unknownKeys.privateKey,
					leafKeys.publicKey,
				);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [trustedKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.code === "ERR_TRUST_ANCHOR_UNKNOWN" && e.statementIndex === 1,
					),
					"expected final issuer to be rejected when no configured Trust Anchor matches it",
				);
			});
			test("rejects omitted Trust Anchor EC chain signed with untrusted keys", async (t) => {
				const taSigningKeys = await generateSigningKey("ES256");
				const taPreTrustedKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taSigningKeys.privateKey,
					leafKeys.publicKey,
				);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taPreTrustedKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.statementIndex === 1 && /TA signature verification failed/i.test(e.message),
					),
					"expected final statement to validate with configured Trust Anchor keys",
				);
			});
			test("rejects chain with unknown trust anchor", async (t) => {
				const { chain } = await vt_buildSimple();
				const result = await validateTrustChain(chain, new Map(), {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.code === "ERR_TRUST_ANCHOR_UNKNOWN"));
			});
			test("rejects expired statements", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ iat: vt_now - 7200, exp: vt_now - 3600, authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{ iat: vt_now - 7200, exp: vt_now - 3600 },
				);
				const taEc = await vt_signEC(
					"https://ta.example.com",
					taKeys.privateKey,
					taKeys.publicKey,
					{ iat: vt_now - 7200, exp: vt_now - 3600 },
				);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.checkNumber === 5));
			});

			test("rejects statements whose exp is not after iat", async (t) => {
				const cases = [
					{ name: "leaf Entity Configuration", statementIndex: 0 },
					{ name: "Subordinate Statement", statementIndex: 1 },
					{ name: "Trust Anchor Entity Configuration", statementIndex: 2 },
				] as const;

				for (const invalidCase of cases) {
					const taKeys = await generateSigningKey("ES256");
					const leafKeys = await generateSigningKey("ES256");
					const invalidTimes = { iat: vt_now, exp: vt_now };
					const leafEc = await vt_signEC(
						"https://leaf.example.com",
						leafKeys.privateKey,
						leafKeys.publicKey,
						{
							authority_hints: ["https://ta.example.com"],
							...(invalidCase.statementIndex === 0 ? invalidTimes : {}),
						},
					);
					const ss = await vt_signSS(
						"https://ta.example.com",
						"https://leaf.example.com",
						taKeys.privateKey,
						leafKeys.publicKey,
						invalidCase.statementIndex === 1 ? invalidTimes : {},
					);
					const taEc = await vt_signEC(
						"https://ta.example.com",
						taKeys.privateKey,
						taKeys.publicKey,
						invalidCase.statementIndex === 2 ? invalidTimes : {},
					);
					const taSet: TrustAnchorSet = new Map([
						["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
					]);
					const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
						engine: testEngine,
						clock: { now: () => vt_now },
						verboseErrors: true,
					});
					t.false(result.valid, invalidCase.name);
					t.true(
						result.errors.some(
							(e) =>
								e.statementIndex === invalidCase.statementIndex &&
								e.field === "exp" &&
								/exp must be after iat/i.test(e.message),
						),
						invalidCase.name,
					);
				}
			});

			test("rejects statement with iat in the future", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ iat: vt_now + 7200, exp: vt_now + 86400, authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{ iat: vt_now - 60, exp: vt_now + 86400 },
				);
				const taEc = await vt_signEC(
					"https://ta.example.com",
					taKeys.privateKey,
					taKeys.publicKey,
					{ iat: vt_now - 60, exp: vt_now + 86400 },
				);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some((e) => /iat.*future/i.test(e.message ?? "")),
					"expected an iat-in-future rejection",
				);
			});

			test("rejects leaf entity configuration where iss does not equal sub", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await signEntityStatement(
					{
						iss: "https://leaf.example.com",
						sub: "https://other.example.com",
						iat: vt_now,
						exp: vt_now + 86400,
						jwks: { keys: [leafKeys.publicKey] },
						authority_hints: ["https://ta.example.com"],
					},
					new SigningEntryFixture(leafKeys.privateKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{ iat: vt_now, exp: vt_now + 86400 },
				);
				const taEc = await vt_signEC(
					"https://ta.example.com",
					taKeys.privateKey,
					taKeys.publicKey,
					{ iat: vt_now, exp: vt_now + 86400 },
				);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some((e) => /iss.*sub|Leaf EC iss/i.test(e.message ?? "")),
					"expected leaf iss/sub mismatch rejection",
				);
			});

			test("rejects trust anchor signed with a key not in the pre-trusted trustAnchors set", async (t) => {
				const taSigningKeys = await generateSigningKey("ES256");
				const taPreTrustedKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ iat: vt_now, exp: vt_now + 86400, authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taSigningKeys.privateKey,
					leafKeys.publicKey,
					{ iat: vt_now, exp: vt_now + 86400 },
				);
				const taEc = await vt_signEC(
					"https://ta.example.com",
					taSigningKeys.privateKey,
					taSigningKeys.publicKey,
					{ iat: vt_now, exp: vt_now + 86400 },
				);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taPreTrustedKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some((e) => /TA signature/i.test(e.message ?? "")),
					"expected TA signature verification failure",
				);
			});
			test("rejects chain with invalid leaf self-signature", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const wrongKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					wrongKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.checkNumber === 10));
			});
			test("accumulates multiple errors", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ iat: vt_now - 7200, exp: vt_now - 3600, authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{ iat: vt_now - 7200, exp: vt_now - 3600 },
				);
				const taEc = await vt_signEC(
					"https://ta.example.com",
					taKeys.privateKey,
					taKeys.publicKey,
					{ iat: vt_now - 7200, exp: vt_now - 3600 },
				);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.ok(result.errors.length > 1);
			});
			test("detects chain continuity violation (check 12)", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://other.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.checkNumber === 12));
			});
			test("validates signature at all chain positions including j=0 (check 13)", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const wrongKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					wrongKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.checkNumber === 13));
			});
			test("applies superior metadata override from immediate superior (first SS, not last)", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const intKeys = await generateSigningKey("ES256");
				const entityConfigurations = new Map([
					[
						"https://int.example.com",
						await vt_signEC("https://int.example.com", intKeys.privateKey, intKeys.publicKey, {
							authority_hints: ["https://ta.example.com"],
						}),
					],
				]);
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://int.example.com"],
						metadata: {
							openid_relying_party: { client_name: "Original", scope: "openid profile email" },
						},
					},
				);
				const ssIntLeaf = await vt_signSS(
					"https://int.example.com",
					"https://leaf.example.com",
					intKeys.privateKey,
					leafKeys.publicKey,
					{
						metadata: { openid_relying_party: { client_name: "Overridden by Int" } },
						metadata_policy: {
							openid_relying_party: { scope: { subset_of: ["openid", "profile", "email"] } },
						},
					},
				);
				const ssTaInt = await vt_signSS(
					"https://ta.example.com",
					"https://int.example.com",
					taKeys.privateKey,
					intKeys.publicKey,
					{ metadata: { openid_relying_party: { client_name: "Should Not Override" } } },
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ssIntLeaf, ssTaInt, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
					entityConfigurations,
					maxTotalFetches: 0,
				});
				t.true(result.valid);
				if (result.valid)
					t.equal(
						result.chain.resolvedMetadata.openid_relying_party?.client_name,
						"Overridden by Int",
					);
			});
			test("rejects statement without jwks", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await signEntityStatement(
					{
						iss: "https://ta.example.com",
						sub: "https://leaf.example.com",
						iat: vt_now,
						exp: vt_now + 3600,
					},
					new SigningEntryFixture(taKeys.privateKey),
					{ typ: JwtTyp.EntityStatement },
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("jwks")));
			});
			test("rejects crit containing standard claim", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"], crit: ["iss"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("crit")));
			});
			test("rejects crit with unknown extension", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"], crit: ["x_custom_ext"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
			});
			test("accepts crit with registered extension", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						crit: ["x_custom_ext"],
						x_custom_ext: "some value",
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					understoodCriticalClaims: new Set(["x_custom_ext"]),
					verboseErrors: true,
				});
				t.true(result.valid);
			});
			test("rejects EC-only claims in subordinate statement", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{ trust_marks: [{ trust_mark_type: "x", trust_mark: "y" }] },
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("trust_marks")));
			});
			test("rejects EC-only claim trust_mark_issuers in subordinate statement", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{ trust_mark_issuers: { "https://example.com/tm": ["https://issuer.example.com"] } },
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("trust_mark_issuers")));
			});
			test("rejects EC-only claim trust_mark_owners in subordinate statement", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{
						trust_mark_owners: {
							"https://example.com/tm": { sub: "https://owner.example.com", jwks: { keys: [] } },
						},
					},
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("trust_mark_owners")));
			});
			test("rejects empty authority_hints array", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: [] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.message.includes("authority_hints") && e.message.includes("empty"),
					),
				);
			});
			for (const anchorHints of [false, true]) {
				test(`accepts TA EC with superiors (anchor hints: ${anchorHints})`, async (t) => {
					const { chain, taSet, taKeys } = await vt_buildSimple();
					const taEc = await vt_signEC(
						"https://ta.example.com",
						taKeys.privateKey,
						taKeys.publicKey,
						{
							authority_hints: ["https://other.example.com"],
							...(anchorHints ? { trust_anchor_hints: ["https://other.example.com"] } : {}),
						},
					);
					const statements = [...chain.slice(0, -1), taEc];
					const result = await validateTrustChain(statements, taSet, {
						engine: testEngine,
						verboseErrors: true,
					});
					t.true(result.valid, JSON.stringify(result.errors));
					const unknown = await validateTrustChain(statements, new Map(), {
						engine: testEngine,
						verboseErrors: true,
					});
					t.false(unknown.valid);
					t.true(unknown.errors.some((e) => e.code === InternalErrorCode.TrustAnchorUnknown));
					const wrongKeys = await generateSigningKey("ES256");
					const untrusted = await validateTrustChain(
						statements,
						new Map([["https://ta.example.com", { jwks: { keys: [wrongKeys.publicKey] } }]]),
						{ engine: testEngine, verboseErrors: true },
					);
					t.false(untrusted.valid);
					t.true(untrusted.errors.some((e) => e.code === InternalErrorCode.SignatureInvalid));
				});
			}
			for (const [field, value] of [
				["authority_hints", []],
				["authority_hints", ["http://other.example.com"]],
				["authority_hints", "https://other.example.com"],
				["trust_anchor_hints", []],
				["trust_anchor_hints", ["http://other.example.com"]],
			] as const) {
				test(`rejects malformed TA hints: ${field}=${JSON.stringify(value)}`, async (t) => {
					const { chain, taSet, taKeys } = await vt_buildSimple();
					const taEc = await vt_signEC(
						"https://ta.example.com",
						taKeys.privateKey,
						taKeys.publicKey,
						{ authority_hints: ["https://other.example.com"], [field]: value },
					);
					const result = await validateTrustChain([...chain.slice(0, -1), taEc], taSet, {
						engine: testEngine,
						verboseErrors: true,
					});
					t.false(result.valid);
					t.true(result.errors.some((e) => e.field === field));
				});
			}
			test("rejects TA EC with trust_anchor_hints but no declared superiors", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC(
					"https://ta.example.com",
					taKeys.privateKey,
					taKeys.publicKey,
					{ trust_anchor_hints: ["https://other.example.com"] },
				);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.message.includes("Trust Anchor") && e.message.includes("trust_anchor_hints"),
					),
				);
			});
			test("rejects SS issuer not in subject's authority_hints", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://other.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("authority_hints")));
			});
			test("rejects SS-only claims in entity configuration", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						source_endpoint: "https://example.com/fetch",
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("source_endpoint")));
			});
			test("rejects SS-only claim metadata_policy in entity configuration", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata_policy: { openid_relying_party: { contacts: { add: ["admin@example.com"] } } },
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("metadata_policy")));
			});
			test("rejects SS-only claim constraints in entity configuration", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"], constraints: { max_path_length: 0 } },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("constraints")));
			});
			test("rejects metadata containing null values", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata: { openid_relying_party: { client_name: "Test", scope: null } },
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("null")));
			});
			test("rejects chain statement with aud", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"], aud: "https://someone.example.com" },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("aud")));
			});
			test("rejects chain statement with trust_anchor", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"], trust_anchor: "https://ta.example.com" },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("trust_anchor")));
			});
			test("reports an unauthorized published mark independently of chain validity", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const intKeys = await generateSigningKey("ES256");
				const entityConfigurations = new Map([
					[
						"https://int.example.com",
						await vt_signEC("https://int.example.com", intKeys.privateKey, intKeys.publicKey, {
							authority_hints: ["https://ta.example.com"],
						}),
					],
				]);
				const leafKeys = await generateSigningKey("ES256");
				const tmIssuerKeys = await generateSigningKey("ES256");
				const trustMarkJwt = await signEntityStatement(
					{
						iss: "https://non-approved-issuer.example.com",
						sub: "https://leaf.example.com",
						iat: vt_now,
						exp: vt_now + 3600,
						trust_mark_type: "https://trust-mark-type.example.com",
					},
					new SigningEntryFixture(tmIssuerKeys.privateKey),
					{ typ: "trust-mark+jwt" },
				);
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://int.example.com"],
						trust_marks: [
							{ trust_mark_type: "https://trust-mark-type.example.com", trust_mark: trustMarkJwt },
						],
					},
				);
				const ssIntLeaf = await vt_signSS(
					"https://int.example.com",
					"https://leaf.example.com",
					intKeys.privateKey,
					leafKeys.publicKey,
				);
				const ssTaInt = await vt_signSS(
					"https://ta.example.com",
					"https://int.example.com",
					taKeys.privateKey,
					intKeys.publicKey,
				);
				const taEc = await vt_signEC(
					"https://ta.example.com",
					taKeys.privateKey,
					taKeys.publicKey,
					{
						trust_mark_issuers: {
							"https://trust-mark-type.example.com": ["https://approved-issuer.example.com"],
						},
					},
				);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ssIntLeaf, ssTaInt, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
					entityConfigurations,
					maxTotalFetches: 0,
				});
				t.true(result.valid);
				if (result.valid) {
					t.deepEqual(result.chain.trustMarks, []);
					t.equal(result.chain.trustMarkEvaluations[0]?.status, "invalid");
				}
			});
			test("reports a published mark with unavailable issuer keys as unevaluated", async (t) => {
				const { chain, taSet, taKeys, leafKeys } = await vt_buildSimple();
				const issuerKeys = await generateSigningKey("ES256");
				const trustMarkType = "https://trust-mark-type.example.com";
				const trustMarkJwt = await signEntityStatement(
					{
						iss: "https://issuer.example.com",
						sub: "https://leaf.example.com",
						iat: vt_now,
						trust_mark_type: trustMarkType,
					},
					new SigningEntryFixture(issuerKeys.privateKey),
					{ typ: JwtTyp.TrustMark },
				);
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						trust_marks: [{ trust_mark_type: trustMarkType, trust_mark: trustMarkJwt }],
					},
				);
				const taEc = await vt_signEC(
					"https://ta.example.com",
					taKeys.privateKey,
					taKeys.publicKey,
					{
						trust_mark_issuers: {
							[trustMarkType]: ["https://issuer.example.com"],
						},
					},
				);

				const result = await validateTrustChain([leafEc, chain[1] as string, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});

				t.true(result.valid);
				if (result.valid) {
					t.deepEqual(result.chain.trustMarks, []);
					t.equal(result.chain.trustMarkEvaluations[0]?.status, "unevaluated");
				}
			});
			test("reports malformed mark payload claims independently of chain validity", async (t) => {
				const { chain, taSet, taKeys, leafKeys } = await vt_buildSimple();
				const trustMarkType = "https://trust-mark-type.example.com";
				const trustMarkJwt = await signEntityStatement(
					{
						iss: "https://ta.example.com",
						sub: "https://leaf.example.com",
						iat: vt_now,
						logo_uri: "not-a-url",
						trust_mark_type: trustMarkType,
					},
					new SigningEntryFixture(taKeys.privateKey),
					{ typ: JwtTyp.TrustMark },
				);
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						trust_marks: [{ trust_mark_type: trustMarkType, trust_mark: trustMarkJwt }],
					},
				);
				const taEc = await vt_signEC(
					"https://ta.example.com",
					taKeys.privateKey,
					taKeys.publicKey,
					{
						trust_mark_issuers: {
							[trustMarkType]: ["https://ta.example.com"],
						},
					},
				);

				const result = await validateTrustChain([leafEc, chain[1] as string, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});

				t.true(result.valid);
				if (result.valid) {
					t.deepEqual(result.chain.trustMarks, []);
					t.equal(result.chain.trustMarkEvaluations[0]?.status, "invalid");
				}
			});
			test("rejects published trust mark when outer type does not match inner type", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const issuerKeys = await generateSigningKey("ES256");
				const tmJwt = await signEntityStatement(
					{
						iss: "https://issuer.example.com",
						sub: "https://leaf.example.com",
						trust_mark_type: "https://tm-b.example.com",
						iat: vt_now,
					},
					new SigningEntryFixture(issuerKeys.privateKey),
					{ typ: JwtTyp.TrustMark },
				);
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						trust_marks: [{ trust_mark_type: "https://tm-a.example.com", trust_mark: tmJwt }],
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC(
					"https://ta.example.com",
					taKeys.privateKey,
					taKeys.publicKey,
					{
						trust_mark_issuers: {
							"https://tm-a.example.com": ["https://issuer.example.com"],
							"https://tm-b.example.com": ["https://issuer.example.com"],
						},
					},
				);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.field === "trust_marks"));
			});
			test("rejects entity statement with missing kid header", async (t) => {
				const jose = await import("jose");
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafCryptoKey = await jose.importJWK(
					leafKeys.privateKey as unknown as JoseJWK,
					"ES256",
				);
				const leafEc = await new jose.SignJWT({
					iss: "https://leaf.example.com",
					sub: "https://leaf.example.com",
					iat: vt_now,
					exp: vt_now + 3600,
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
				} as unknown as JWTPayload)
					.setProtectedHeader({ alg: "ES256", typ: JwtTyp.EntityStatement } as JWTHeaderParameters)
					.sign(leafCryptoKey as Parameters<SignJWT["sign"]>[0]);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.field === "kid"));
			});
			test("rejects EC containing trust_chain header", async (t) => {
				const jose = await import("jose");
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafCryptoKey = await jose.importJWK(
					leafKeys.privateKey as unknown as JoseJWK,
					"ES256",
				);
				const leafEc = await new jose.SignJWT({
					iss: "https://leaf.example.com",
					sub: "https://leaf.example.com",
					iat: vt_now,
					exp: vt_now + 3600,
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
				} as unknown as JWTPayload)
					.setProtectedHeader({
						alg: "ES256",
						typ: JwtTyp.EntityStatement,
						kid: leafKeys.publicKey.kid as string,
						trust_chain: ["some.jwt"],
					} as JWTHeaderParameters)
					.sign(leafCryptoKey as Parameters<SignJWT["sign"]>[0]);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("trust_chain")));
			});
			test("rejects SS containing trust_chain header", async (t) => {
				const jose = await import("jose");
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const taCryptoKey = await jose.importJWK(taKeys.privateKey as unknown as JoseJWK, "ES256");
				const ss = await new jose.SignJWT({
					iss: "https://ta.example.com",
					sub: "https://leaf.example.com",
					iat: vt_now,
					exp: vt_now + 3600,
					jwks: { keys: [leafKeys.publicKey] },
				} as unknown as JWTPayload)
					.setProtectedHeader({
						alg: "ES256",
						typ: JwtTyp.EntityStatement,
						kid: taKeys.publicKey.kid as string,
						trust_chain: ["some.jwt"],
					} as JWTHeaderParameters)
					.sign(taCryptoKey as Parameters<SignJWT["sign"]>[0]);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("trust_chain")));
			});
			test("rejects SS containing peer_trust_chain header", async (t) => {
				const jose = await import("jose");
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const taCryptoKey = await jose.importJWK(taKeys.privateKey as unknown as JoseJWK, "ES256");
				const ss = await new jose.SignJWT({
					iss: "https://ta.example.com",
					sub: "https://leaf.example.com",
					iat: vt_now,
					exp: vt_now + 3600,
					jwks: { keys: [leafKeys.publicKey] },
				} as unknown as JWTPayload)
					.setProtectedHeader({
						alg: "ES256",
						typ: JwtTyp.EntityStatement,
						kid: taKeys.publicKey.kid as string,
						peer_trust_chain: ["some.jwt"],
					} as JWTHeaderParameters)
					.sign(taCryptoKey as Parameters<SignJWT["sign"]>[0]);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("peer_trust_chain")));
			});
			test("rejects EC containing peer_trust_chain header", async (t) => {
				const jose = await import("jose");
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafCryptoKey = await jose.importJWK(
					leafKeys.privateKey as unknown as JoseJWK,
					"ES256",
				);
				const leafEc = await new jose.SignJWT({
					iss: "https://leaf.example.com",
					sub: "https://leaf.example.com",
					iat: vt_now,
					exp: vt_now + 3600,
					jwks: { keys: [leafKeys.publicKey] },
					authority_hints: ["https://ta.example.com"],
				} as unknown as JWTPayload)
					.setProtectedHeader({
						alg: "ES256",
						typ: JwtTyp.EntityStatement,
						kid: leafKeys.publicKey.kid as string,
						peer_trust_chain: ["some.jwt"],
					} as JWTHeaderParameters)
					.sign(leafCryptoKey as Parameters<SignJWT["sign"]>[0]);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(result.errors.some((e) => e.message.includes("peer_trust_chain")));
			});
			test("rejects federation_entity metadata containing jwks", async (t) => {
				const { taSet, leafKeys, taKeys } = await vt_buildSimple();
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata: {
							federation_entity: {
								organization_name: "Test",
								jwks: { keys: [leafKeys.publicKey] },
							},
						},
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.message.includes("jwks") && e.message.includes("federation_entity"),
					),
				);
			});
			test("rejects federation_entity metadata containing jwks_uri", async (t) => {
				const { taSet, leafKeys, taKeys } = await vt_buildSimple();
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata: {
							federation_entity: {
								organization_name: "Test",
								jwks_uri: "https://example.com/jwks",
							},
						},
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.message.includes("jwks_uri") && e.message.includes("federation_entity"),
					),
				);
			});
			test("rejects federation_entity metadata containing signed_jwks_uri", async (t) => {
				const { taSet, leafKeys, taKeys } = await vt_buildSimple();
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata: {
							federation_entity: {
								organization_name: "Test",
								signed_jwks_uri: "https://example.com/signed-jwks",
							},
						},
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.message.includes("signed_jwks_uri") && e.message.includes("federation_entity"),
					),
				);
			});
			test("rejects openid_provider.issuer not matching entity identifier", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata: {
							openid_provider: {
								issuer: "https://different.example.com",
								authorization_endpoint: "https://leaf.example.com/auth",
								token_endpoint: "https://leaf.example.com/token",
								response_types_supported: ["code"],
								subject_types_supported: ["public"],
								id_token_signing_alg_values_supported: ["RS256"],
							},
						},
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.message.includes("openid_provider") && e.message.includes("issuer"),
					),
				);
			});
			test("rejects leaf EC whose openid_relying_party.jwks mixes signing and encryption keys without 'use'", async (t) => {
				const { taSet, leafKeys, taKeys } = await vt_buildSimple();
				const sigKey = {
					kty: "EC",
					kid: "sig-1",
					crv: "P-256",
					x: "x1",
					y: "y1",
					alg: "ES256",
				};
				const encKey = {
					kty: "RSA",
					kid: "enc-1",
					n: "n1",
					e: "AQAB",
					alg: "RSA-OAEP-256",
				};
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata: {
							openid_relying_party: {
								redirect_uris: ["https://leaf.example.com/cb"],
								jwks: { keys: [sigKey, encKey] },
							},
						},
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.message.includes("signing and encryption") && e.message.includes("'use'"),
					),
				);
			});

			test("rejects oauth_authorization_server.issuer not matching entity identifier", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata: { oauth_authorization_server: { issuer: "https://different.example.com" } },
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.message.includes("oauth_authorization_server") && e.message.includes("issuer"),
					),
				);
			});
			test("rejects SS metadata with openid_provider.issuer not matching subject", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{ metadata: { openid_provider: { issuer: "https://wrong.example.com" } } },
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.message.includes("openid_provider") && e.message.includes("issuer"),
					),
				);
			});
			test("rejects SS metadata with oauth_authorization_server.issuer not matching subject", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{ metadata: { oauth_authorization_server: { issuer: "https://wrong.example.com" } } },
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.message.includes("oauth_authorization_server") && e.message.includes("issuer"),
					),
				);
			});
			test("rejects crit with duplicate claim names", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"], crit: ["x_ext", "x_ext"], x_ext: "value" },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					understoodCriticalClaims: new Set(["x_ext"]),
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some((e) => e.message.includes("Duplicate") && e.message.includes("crit")),
				);
			});
			test("rejects crit claim name absent from JWT payload", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"], crit: ["x_absent"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					understoodCriticalClaims: new Set(["x_absent"]),
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some(
						(e) => e.message.includes("does not exist") && e.message.includes("crit"),
					),
				);
			});
			test("validates chain with constraints (max_path_length)", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{ constraints: { max_path_length: 0 } },
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.true(result.valid);
			});
			test("value + default: validates signed policies within and across superiors", async (t) => {
				const { chain, taSet, taKeys, leafKeys } = await vt_buildSimple();
				const intermediateKeys = await generateSigningKey("ES256");
				const entityConfigurations = new Map([
					[
						"https://intermediate.example.com",
						await vt_signEC(
							"https://intermediate.example.com",
							intermediateKeys.privateKey,
							intermediateKeys.publicKey,
							{ authority_hints: ["https://ta.example.com"] },
						),
					],
				]);
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://intermediate.example.com"],
						metadata: { openid_relying_party: {} },
					},
				);
				const policy = (ops: Record<string, unknown>) => ({
					metadata_policy: { openid_relying_party: { client_name: ops } },
				});
				for (const value of ["Pinned", null]) {
					for (const [superior, immediate] of [
						[{}, policy({ value, default: "Fallback" })],
						[policy({ value }), policy({ default: "Fallback" })],
						[policy({ default: "Fallback" }), policy({ value })],
					]) {
						const intermediateSs = await vt_signSS(
							"https://ta.example.com",
							"https://intermediate.example.com",
							taKeys.privateKey,
							intermediateKeys.publicKey,
							superior,
						);
						const leafSs = await vt_signSS(
							"https://intermediate.example.com",
							"https://leaf.example.com",
							intermediateKeys.privateKey,
							leafKeys.publicKey,
							immediate,
						);
						const result = await validateTrustChain(
							[leafEc, leafSs, intermediateSs, chain[2] as string],
							taSet,
							{ engine: testEngine, verboseErrors: true, entityConfigurations, maxTotalFetches: 0 },
						);
						t.equal(result.valid, value !== null, JSON.stringify(result.errors));
						if (value === null)
							t.true(
								result.errors.some((error) => error.code === InternalErrorCode.MetadataPolicyError),
							);
						else if (result.valid)
							t.deepEqual(result.chain.resolvedMetadata, {
								openid_relying_party: { client_name: "Pinned" },
							});
					}
				}
			});
			test("accepts large max_path_length constraints on short signed chains", async (t) => {
				const { chain, taSet, taKeys, leafKeys } = await vt_buildSimple();
				for (const maxPathLength of [101, 1000]) {
					const ss = await vt_signSS(
						"https://ta.example.com",
						"https://leaf.example.com",
						taKeys.privateKey,
						leafKeys.publicKey,
						{ constraints: { max_path_length: maxPathLength } },
					);
					for (const includeAnchor of [false, true]) {
						const statements = [chain[0] as string, ss];
						if (includeAnchor) statements.push(chain[2] as string);
						const result = await validateTrustChain(statements, taSet, {
							engine: testEngine,
							verboseErrors: true,
						});
						t.true(result.valid, `max=${maxPathLength}, anchor configuration=${includeAnchor}`);
					}
				}
			});
			test("enforces max_path_length against the actual intermediates in a signed chain", async (t) => {
				const { chain, taSet, taKeys, leafKeys } = await vt_buildSimple();
				const intermediateKeys = await generateSigningKey("ES256");
				const entityConfigurations = new Map([
					[
						"https://intermediate.example.com",
						await vt_signEC(
							"https://intermediate.example.com",
							intermediateKeys.privateKey,
							intermediateKeys.publicKey,
							{ authority_hints: ["https://ta.example.com"] },
						),
					],
				]);
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://intermediate.example.com"] },
				);
				const leafSs = await vt_signSS(
					"https://intermediate.example.com",
					"https://leaf.example.com",
					intermediateKeys.privateKey,
					leafKeys.publicKey,
				);
				for (const maxPathLength of [0, 1]) {
					const intermediateSs = await vt_signSS(
						"https://ta.example.com",
						"https://intermediate.example.com",
						taKeys.privateKey,
						intermediateKeys.publicKey,
						{ constraints: { max_path_length: maxPathLength } },
					);
					const result = await validateTrustChain(
						[leafEc, leafSs, intermediateSs, chain[2] as string],
						taSet,
						{ engine: testEngine, verboseErrors: true, entityConfigurations, maxTotalFetches: 0 },
					);
					t.equal(result.valid, maxPathLength === 1, `one intermediate, max=${maxPathLength}`);
					if (maxPathLength === 0) {
						t.true(
							result.errors.some(
								(error) =>
									error.code === InternalErrorCode.ConstraintViolation &&
									error.statementIndex === 2,
							),
						);
					}
				}
			});
			test("applies custom entity type constraints to signed chains", async (t) => {
				const { chain, taSet, taKeys, leafKeys } = await vt_buildSimple();
				const metadata = {
					federation_entity: { organization_name: "Leaf Org" },
					openid_relying_party: { client_name: "Leaf RP" },
					research_repository: { repository_name: "Research Archive" },
				};
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"], metadata },
				);
				const cases: Array<{
					allowed: string[] | undefined;
					expected: Record<string, Record<string, unknown>>;
				}> = [
					{
						allowed: ["research_repository"],
						expected: {
							federation_entity: metadata.federation_entity,
							research_repository: metadata.research_repository,
						},
					},
					{
						allowed: ["openid_relying_party", "research_repository"],
						expected: metadata,
					},
					{
						allowed: ["openid_relying_party", "unused_repository"],
						expected: {
							federation_entity: metadata.federation_entity,
							openid_relying_party: metadata.openid_relying_party,
						},
					},
					{
						allowed: [],
						expected: { federation_entity: metadata.federation_entity },
					},
					{ allowed: undefined, expected: metadata },
				];
				for (const { allowed, expected } of cases) {
					const ss = await vt_signSS(
						"https://ta.example.com",
						"https://leaf.example.com",
						taKeys.privateKey,
						leafKeys.publicKey,
						allowed === undefined ? {} : { constraints: { allowed_entity_types: allowed } },
					);
					const result = await validateTrustChain([leafEc, ss, chain[2] as string], taSet, {
						engine: testEngine,
						verboseErrors: true,
					});
					const label = JSON.stringify(allowed) ?? "constraint omitted";
					t.true(result.valid, label);
					if (result.valid) t.deepEqual(result.chain.resolvedMetadata, expected, label);
				}
			});
			test("applies allowed_entity_types filter after merging Immediate Superior SS metadata", async (t) => {
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{
						authority_hints: ["https://ta.example.com"],
						metadata: { openid_relying_party: { client_name: "RP" } },
					},
				);
				const ss = await vt_signSS(
					"https://ta.example.com",
					"https://leaf.example.com",
					taKeys.privateKey,
					leafKeys.publicKey,
					{
						metadata: { oauth_client: { client_id: "c1" } },
						constraints: { allowed_entity_types: ["openid_relying_party"] },
					},
				);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.true(result.valid);
				if (!result.valid) return;
				t.false("oauth_client" in (result.chain.resolvedMetadata as Record<string, unknown>));
				t.true(
					"openid_relying_party" in (result.chain.resolvedMetadata as Record<string, unknown>),
				);
			});
			test("rejects chain statement with missing exp", async (t) => {
				const jose = await import("jose");
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const taCryptoKey = await jose.importJWK(taKeys.privateKey as unknown as JoseJWK, "ES256");
				// This subordinate statement omits exp to exercise required-claim validation.
				const ss = await new jose.SignJWT({
					iss: "https://ta.example.com",
					sub: "https://leaf.example.com",
					iat: vt_now,
					jwks: { keys: [leafKeys.publicKey] },
				} as unknown as JWTPayload)
					.setProtectedHeader({
						alg: "ES256",
						typ: JwtTyp.EntityStatement,
						kid: taKeys.publicKey.kid as string,
					} as JWTHeaderParameters)
					.sign(taCryptoKey as Parameters<SignJWT["sign"]>[0]);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some((e) => e.checkNumber === 1 && e.field === "exp"),
					"expected a missing-exp rejection (checkNumber 1, field exp)",
				);
			});
			test("rejects chain statement with missing iat", async (t) => {
				const jose = await import("jose");
				const taKeys = await generateSigningKey("ES256");
				const leafKeys = await generateSigningKey("ES256");
				const leafEc = await vt_signEC(
					"https://leaf.example.com",
					leafKeys.privateKey,
					leafKeys.publicKey,
					{ authority_hints: ["https://ta.example.com"] },
				);
				const taCryptoKey = await jose.importJWK(taKeys.privateKey as unknown as JoseJWK, "ES256");
				// This subordinate statement omits iat to exercise required-claim validation.
				const ss = await new jose.SignJWT({
					iss: "https://ta.example.com",
					sub: "https://leaf.example.com",
					exp: vt_now + 3600,
					jwks: { keys: [leafKeys.publicKey] },
				} as unknown as JWTPayload)
					.setProtectedHeader({
						alg: "ES256",
						typ: JwtTyp.EntityStatement,
						kid: taKeys.publicKey.kid as string,
					} as JWTHeaderParameters)
					.sign(taCryptoKey as Parameters<SignJWT["sign"]>[0]);
				const taEc = await vt_signEC("https://ta.example.com", taKeys.privateKey, taKeys.publicKey);
				const taSet: TrustAnchorSet = new Map([
					["https://ta.example.com" as EntityId, { jwks: { keys: [taKeys.publicKey] } }],
				]);
				const result = await validateTrustChain([leafEc, ss, taEc], taSet, {
					engine: testEngine,
					verboseErrors: true,
				});
				t.false(result.valid);
				t.true(
					result.errors.some((e) => e.checkNumber === 1 && e.field === "iat"),
					"expected a missing-iat rejection (checkNumber 1, field iat)",
				);
			});
		});
		module("core / calculateChainExpiration", () => {
			test("returns minimum exp from all statements", (t) => {
				const statements: ParsedEntityStatement[] = [
					{
						header: { alg: "ES256", typ: "entity-statement+jwt", kid: "k1" },
						payload: {
							iss: "a",
							sub: "a",
							iat: vt_now,
							exp: vt_now + 7200,
						} as EntityStatementPayload,
					},
					{
						header: { alg: "ES256", typ: "entity-statement+jwt", kid: "k1" },
						payload: {
							iss: "b",
							sub: "a",
							iat: vt_now,
							exp: vt_now + 3600,
						} as EntityStatementPayload,
					},
					{
						header: { alg: "ES256", typ: "entity-statement+jwt", kid: "k1" },
						payload: {
							iss: "c",
							sub: "c",
							iat: vt_now,
							exp: vt_now + 1800,
						} as EntityStatementPayload,
					},
				];
				t.equal(calculateChainExpiration(statements), vt_now + 1800);
			});
		});
		module("core / isChainExpired", () => {
			test("returns true when chain has expired", (t) => {
				const chain = {
					statements: [],
					entityId: "https://leaf.example.com" as EntityId,
					trustAnchorId: "https://ta.example.com" as EntityId,
					expiresAt: vt_now - 100,
					resolvedMetadata: {},
					trustMarks: [],
					trustMarkEvaluations: [],
				} as ValidatedTrustChain;
				t.true(isChainExpired(chain, { now: () => vt_now }));
			});
			test("returns false when chain is still valid", (t) => {
				const chain = {
					statements: [],
					entityId: "https://leaf.example.com" as EntityId,
					trustAnchorId: "https://ta.example.com" as EntityId,
					expiresAt: vt_now + 3600,
					resolvedMetadata: {},
					trustMarks: [],
					trustMarkEvaluations: [],
				} as ValidatedTrustChain;
				t.false(isChainExpired(chain, { now: () => vt_now }));
			});
			test("returns true when expiresAt equals now (boundary)", (t) => {
				const chain = {
					statements: [],
					entityId: "https://leaf.example.com" as EntityId,
					trustAnchorId: "https://ta.example.com" as EntityId,
					expiresAt: vt_now,
					resolvedMetadata: {},
					trustMarks: [],
					trustMarkEvaluations: [],
				} as ValidatedTrustChain;
				t.true(isChainExpired(chain, { now: () => vt_now }));
			});
		});
		module("core / chainRemainingTtl", () => {
			test("returns remaining seconds", (t) => {
				t.equal(
					chainRemainingTtl({ expiresAt: vt_now + 3600 } as ValidatedTrustChain, {
						now: () => vt_now,
					}),
					3600,
				);
			});
			test("returns 0 when expired", (t) => {
				t.equal(
					chainRemainingTtl({ expiresAt: vt_now - 100 } as ValidatedTrustChain, {
						now: () => vt_now,
					}),
					0,
				);
			});
		});
		module("core / describeTrustChain", () => {
			test("returns hostnames joined by ←", (t) => {
				const chain = {
					statements: [
						{ header: {}, payload: { sub: "https://leaf.example.com" } },
						{ header: {}, payload: { sub: "https://leaf.example.com" } },
						{ header: {}, payload: { sub: "https://ta.example.com" } },
					],
				} as unknown as ValidatedTrustChain;
				t.equal(describeTrustChain(chain), "leaf.example.com ← leaf.example.com ← ta.example.com");
			});
		});
		{
			const sc_makeChain = (
				length: number,
				expiresAt: number,
				taId: string,
			): ValidatedTrustChain => ({
				statements: Array(length).fill({
					header: {},
					payload: {
						sub: "https://a.example.com",
						iss: "https://a.example.com",
						iat: vt_now,
						exp: expiresAt,
					},
				} as ParsedEntityStatement),
				entityId: "https://leaf.example.com" as EntityId,
				trustAnchorId: taId as EntityId,
				expiresAt,
				resolvedMetadata: {},
				trustMarks: [],
				trustMarkEvaluations: [],
			});
			module("core / shortestChain", () => {
				test("selects chain with fewest statements", (t) => {
					const chains = [
						sc_makeChain(4, vt_now + 3600, "https://ta1.example.com"),
						sc_makeChain(2, vt_now + 3600, "https://ta2.example.com"),
						sc_makeChain(3, vt_now + 3600, "https://ta3.example.com"),
					];
					t.equal(shortestChain(chains).statements.length, 2);
				});
			});
			module("core / longestExpiry", () => {
				test("selects chain with latest expiration", (t) => {
					const chains = [
						sc_makeChain(3, vt_now + 1800, "https://ta1.example.com"),
						sc_makeChain(3, vt_now + 7200, "https://ta2.example.com"),
						sc_makeChain(3, vt_now + 3600, "https://ta3.example.com"),
					];
					t.equal(longestExpiry(chains).expiresAt, vt_now + 7200);
				});
			});
			module("core / preferTrustAnchor", () => {
				test("prefers chain with matching TA", (t) => {
					const chains = [
						sc_makeChain(3, vt_now + 3600, "https://ta1.example.com"),
						sc_makeChain(4, vt_now + 3600, "https://preferred.example.com"),
						sc_makeChain(2, vt_now + 3600, "https://ta3.example.com"),
					];
					t.equal(
						preferTrustAnchor("https://preferred.example.com")(chains).trustAnchorId,
						"https://preferred.example.com",
					);
				});
				test("falls back to shortest when no TA match", (t) => {
					const chains = [
						sc_makeChain(4, vt_now + 3600, "https://ta1.example.com"),
						sc_makeChain(2, vt_now + 3600, "https://ta2.example.com"),
					];
					t.equal(
						preferTrustAnchor("https://nonexistent.example.com")(chains).statements.length,
						2,
					);
				});
			});
		}
	}
};
