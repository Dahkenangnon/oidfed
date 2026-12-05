import type { SubordinateRecord } from "@oidfed/core";
import {
	assertMetadataValuesNotNull,
	InvalidMetadata,
	InvalidSubordinateRecord,
	sanitizeSubordinateMetadata,
} from "@oidfed/core";
import type QUnit from "qunit";
import { InvalidAuthorityConfig } from "../../../../packages/authority/src/errors.js";
import {
	type AuthorityConfig,
	Intermediate,
	type IntermediateConfig,
	TrustAnchor,
} from "../../../../packages/authority/src/index.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	type EntityId,
	entityId,
	isFederationEntityOperationalField,
	isOk,
	type JWK,
	JwtTyp,
	WELL_KNOWN_OPENID_FEDERATION,
} from "../../../../packages/core/src/index.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	fixtureSigner,
	generateSigningKey,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { createAuthorityServer, createFederationSigningKey } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// utils/subordinate-statement-shape — pure helpers
	// -------------------------------------------------------------------------
	module("authority / sanitizeSubordinateMetadata", () => {
		test("public sanitizers preserve own extension names without changing prototypes", (t) => {
			const prototype = Object.getOwnPropertyDescriptors(Object.prototype);
			const metadata = JSON.parse(`{
				"__proto__": {"example_claim": "retained"},
				"constructor": {"example_claim": "constructor"},
				"toString": {"example_claim": "toString"},
				"hasOwnProperty": {"example_claim": "hasOwnProperty"},
				"federation_entity": {
					"__proto__": {"example_claim": "descriptive"},
					"constructor": "retained", "toString": "retained", "hasOwnProperty": "retained",
					"federation_fetch_endpoint": "https://authority.example/fetch"
				}
			}`) as Record<string, unknown>;
			const before = JSON.stringify(metadata);
			const result = sanitizeSubordinateMetadata(metadata)!;
			t.strictEqual(Object.getPrototypeOf(result), Object.prototype);
			const federation = result.federation_entity as Record<string, unknown>;
			t.strictEqual(Object.getPrototypeOf(federation), Object.prototype);
			for (const name of ["__proto__", "constructor", "toString", "hasOwnProperty"]) {
				t.true(Object.hasOwn(result, name), `entity type ${name}`);
				t.true(Object.hasOwn(federation, name), `parameter ${name}`);
				t.deepEqual(JSON.parse(JSON.stringify(result))[name], metadata[name]);
			}
			t.false(Object.hasOwn(federation, "federation_fetch_endpoint"));
			t.equal(JSON.stringify(metadata), before, "input is unchanged");
			const after = Object.getOwnPropertyDescriptors(Object.prototype);
			t.deepEqual(Reflect.ownKeys(after), Reflect.ownKeys(prototype));
			for (const key of Object.keys(prototype)) {
				for (const field of [
					"value",
					"get",
					"set",
					"writable",
					"enumerable",
					"configurable",
				] as const)
					t.strictEqual(
						after[key]?.[field],
						prototype[key]?.[field],
						`${key}.${field} is unchanged`,
					);
			}
		});

		test("strips every federation_entity operational field", (t) => {
			const input = {
				federation_entity: {
					federation_fetch_endpoint: "https://a.example/fetch",
					federation_list_endpoint: "https://a.example/list",
					federation_resolve_endpoint: "https://a.example/resolve",
					federation_extended_list_endpoint: "https://a.example/extended",
					federation_trust_mark_endpoint: "https://a.example/tm",
					federation_trust_mark_status_endpoint: "https://a.example/tm-status",
					federation_trust_mark_list_endpoint: "https://a.example/tm-list",
					federation_historical_keys_endpoint: "https://a.example/hist",
					organization_name: "Acme",
				},
			};
			const out = sanitizeSubordinateMetadata(input);
			t.deepEqual(out, { federation_entity: { organization_name: "Acme" } });
		});

		test("strips *_auth_methods companions", (t) => {
			const input = {
				federation_entity: {
					federation_fetch_endpoint_auth_methods: ["private_key_jwt"],
					federation_list_endpoint_auth_methods: ["none"],
					organization_uri: "https://acme.example",
				},
			};
			const out = sanitizeSubordinateMetadata(input);
			t.deepEqual(out, { federation_entity: { organization_uri: "https://acme.example" } });
		});

		test("strips endpoint_auth_signing_alg_values_supported", (t) => {
			const input = {
				federation_entity: {
					endpoint_auth_signing_alg_values_supported: ["ES256", "RS256"],
					policy_uri: "https://acme.example/policy",
				},
			};
			const out = sanitizeSubordinateMetadata(input);
			t.deepEqual(out, { federation_entity: { policy_uri: "https://acme.example/policy" } });
		});

		test("keeps descriptive federation_entity claims", (t) => {
			const input = {
				federation_entity: {
					organization_name: "Acme",
					organization_uri: "https://acme.example",
					policy_uri: "https://acme.example/policy",
					homepage_uri: "https://acme.example",
					logo_uri: "https://acme.example/logo.svg",
					contacts: ["legal@acme.example"],
				},
			};
			const out = sanitizeSubordinateMetadata(input);
			t.deepEqual(out, input);
		});

		test("passes openid_relying_party / openid_provider / oauth_* blocks through unchanged", (t) => {
			const input = {
				openid_relying_party: { redirect_uris: ["https://rp.example/cb"] },
				openid_provider: { issuer: "https://op.example" },
				oauth_authorization_server: { issuer: "https://op.example" },
				oauth_client: { redirect_uris: ["https://rp.example/cb"] },
				oauth_resource: { resource: "https://api.example" },
			};
			const out = sanitizeSubordinateMetadata(input);
			t.deepEqual(out, input);
		});

		test("preserves federation_registration_endpoint inside openid_provider", (t) => {
			const input = {
				openid_provider: {
					issuer: "https://op.example",
					federation_registration_endpoint: "https://op.example/fedreg",
				},
			};
			const out = sanitizeSubordinateMetadata(input);
			t.deepEqual(out, input);
		});

		test("returns undefined when input is undefined", (t) => {
			t.equal(sanitizeSubordinateMetadata(undefined), undefined);
		});

		test("returns undefined when nothing survives", (t) => {
			const input = {
				federation_entity: {
					federation_fetch_endpoint: "https://a.example/fetch",
					federation_list_endpoint: "https://a.example/list",
				},
			};
			t.equal(sanitizeSubordinateMetadata(input), undefined);
		});

		test("omits federation_entity entirely when only operational fields existed", (t) => {
			const input = {
				openid_provider: { issuer: "https://op.example" },
				federation_entity: { federation_fetch_endpoint: "https://a.example/fetch" },
			};
			const out = sanitizeSubordinateMetadata(input);
			t.deepEqual(out, { openid_provider: { issuer: "https://op.example" } });
		});

		test("FEDERATION_ENTITY_OPERATIONAL_FIELDS includes every endpoint URL and companion", (t) => {
			const expected = [
				"federation_fetch_endpoint",
				"federation_list_endpoint",
				"federation_resolve_endpoint",
				"federation_extended_list_endpoint",
				"federation_trust_mark_endpoint",
				"federation_trust_mark_status_endpoint",
				"federation_trust_mark_list_endpoint",
				"federation_historical_keys_endpoint",
			];
			for (const field of expected) {
				t.ok(isFederationEntityOperationalField(field), `${field} is operational`);
				t.ok(
					isFederationEntityOperationalField(`${field}_auth_methods`),
					`${field}_auth_methods is operational`,
				);
			}
			t.ok(isFederationEntityOperationalField("endpoint_auth_signing_alg_values_supported"));
			t.notOk(isFederationEntityOperationalField("organization_name"));
			t.notOk(isFederationEntityOperationalField("federation_registration_endpoint"));
		});
	});

	module("authority / assertMetadataValuesNotNull", () => {
		test("leaves nested values to protocol-specific validation", (t) => {
			assertMetadataValuesNotNull({
				openid_credential_issuer: {
					credential_configurations_supported: {
						one: { credential_metadata: { claims: [{ path: ["namespace", "element", null] }] } },
					},
				},
				openid_credential_verifier: {
					dcql_queries: [{ credentials: [{ claims: [{ path: ["names", null, "given"] }] }] }],
				},
			});
			for (const metadata of [
				{ openid_credential_verifier: { dcql_queries: [null] } },
				{
					openid_credential_verifier: {
						dcql_queries: [{ credentials: [{ claims: [{ path: null }] }] }],
					},
				},
				{
					openid_credential_verifier: {
						dcql_queries: [{ credentials: [{ claims: [{ path: ["name", { nested: null }] }] }] }],
					},
				},
				{
					openid_credential_verifier: {
						dcql_queries: [
							{ credentials: [{ claims: [{ path: ["names", null], custom: null }] }] },
						],
					},
				},
				{ openid_credential_verifier: { "dcql_queries[0].credentials[0].claims[0].path": [null] } },
				{
					openid_provider: {
						dcql_queries: [{ credentials: [{ claims: [{ path: ["names", null] }] }] }],
					},
				},
				{
					openid_credential_issuer: {
						credential_configurations_supported: {
							one: {
								credential_metadata: { claims: [{ path: ["names", null], mandatory: null }] },
							},
						},
					},
				},
			])
				assertMetadataValuesNotNull(metadata);
			t.ok(true, "nested nulls do not violate the generic Federation rule");
		});
		test("accepts undefined", (t) => {
			assertMetadataValuesNotNull(undefined);
			t.ok(true);
		});
		test("accepts a clean object", (t) => {
			assertMetadataValuesNotNull({
				federation_entity: { organization_name: "Acme" },
				openid_provider: { scopes_supported: ["openid"] },
			});
			t.ok(true);
		});
		test("throws on a null leaf one level deep", (t) => {
			t.throws(
				() => assertMetadataValuesNotNull({ federation_entity: { organization_name: null } }),
				InvalidMetadata,
			);
		});
		test("accepts nulls nested in metadata parameter arrays and objects", (t) => {
			assertMetadataValuesNotNull({
				custom_entity: { display: [{ name: "Acme", logo: null }, null], nested: { value: null } },
			});
			t.ok(true);
		});
		test("rejects null entity-type blocks", (t) => {
			t.throws(() => assertMetadataValuesNotNull({ custom_entity: null }), InvalidMetadata);
		});
		test("error carries the dotted path to the null leaf", (t) => {
			try {
				assertMetadataValuesNotNull({
					openid_provider: { issuer: null },
				});
				t.notOk(true, "expected throw");
			} catch (err) {
				if (err instanceof InvalidMetadata) {
					t.equal(err.path, "openid_provider.issuer");
				} else {
					t.notOk(true, "wrong error type");
				}
			}
		});
	});

	// -------------------------------------------------------------------------
	// createAuthorityServer — construction-time guards
	// -------------------------------------------------------------------------
	module("authority / createAuthorityServer construction guards", () => {
		const SPEC_ENTITY = entityId("https://acme.example");
		const PARENT = entityId("https://parent.example");

		async function baseConfig(overrides?: Partial<AuthorityConfig>): Promise<AuthorityConfig> {
			const { privateKey } = await generateSigningKey("ES256");
			const signingKey = { ...privateKey, kid: "ck-1" };
			return {
				entityId: SPEC_ENTITY,
				crypto: new FixtureCrypto(createFederationSigningKey(signingKey)),
				storage: memoryStorage({ engine: testEngine }),
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${SPEC_ENTITY}/federation_fetch`,
						federation_list_endpoint: `${SPEC_ENTITY}/federation_list`,
					},
				},
				...overrides,
			} as AuthorityConfig;
		}

		test("an anchor with Superiors publishes and updates anchor policy", async (t) => {
			const type = "https://example.org/accreditation";
			const cfg = await baseConfig({
				authorityHints: [PARENT],
				trustAnchorHints: [PARENT],
				trustMarkIssuers: { [type]: [] },
			});
			const anchor = await TrustAnchor.create(fixtureHostConfig(cfg));
			let decoded = decodeEntityStatement(await anchor.getEntityConfiguration());
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.deepEqual(decoded.value.payload.authority_hints?.map(String), [String(PARENT)]);
			t.deepEqual(decoded.value.payload.trust_anchor_hints?.map(String), [String(PARENT)]);
			t.deepEqual(decoded.value.payload.trust_mark_issuers, { [type]: [] });
			await anchor.setTrustMarkIssuers({ [type]: [SPEC_ENTITY] });
			const keys = await cfg.crypto.keyring.entry("federation");
			await anchor.setTrustMarkOwners({ [type]: { sub: SPEC_ENTITY, jwks: keys.publishedJwks } });
			decoded = decodeEntityStatement(await anchor.getEntityConfiguration());
			if (!decoded.ok) return t.true(false);
			t.deepEqual(decoded.value.payload.trust_mark_issuers?.[type]?.map(String), [
				String(SPEC_ENTITY),
			]);
			t.deepEqual(decoded.value.payload.trust_mark_owners?.[type]?.jwks, keys.publishedJwks);
			const anchors = CorePublic.createTrustAnchorSet([
				{ entityId: SPEC_ENTITY, jwks: keys.publishedJwks },
			]);
			const validated = await anchor.discoverEntityFromChain(
				SPEC_ENTITY,
				[await anchor.getEntityConfiguration()],
				{ trustAnchors: anchors, offline: true },
			);
			t.true(validated.ok, JSON.stringify(validated));
		});

		test("accepts a minimal TA config (no authorityHints, both required endpoints)", async (t) => {
			const cfg = await baseConfig();
			const s = await createAuthorityServer(cfg);
			t.ok(s);
		});

		test("preserves nested extension nulls in published configurations", async (t) => {
			const extension = { display: [{ name: "Acme", logo: null }, null] };
			const cfg = await baseConfig();
			const server = await createAuthorityServer({
				...cfg,
				metadata: { federation_entity: { ...cfg.metadata.federation_entity, ...extension } },
			});
			const jwt = await (await server).getEntityConfiguration();
			const parsed = decodeEntityStatement(jwt);
			t.true(parsed.ok);
			if (parsed.ok)
				t.deepEqual(parsed.value.payload.metadata?.federation_entity?.display, extension.display);
		});

		test("accepts a minimal Intermediate config (non-empty authorityHints)", async (t) => {
			const cfg = await baseConfig({ authorityHints: [PARENT] });
			const s = await createAuthorityServer(cfg);
			t.ok(s);
		});

		test("throws when authorityHints is an explicit empty array", async (t) => {
			const cfg = await baseConfig({ authorityHints: [] as unknown as [EntityId, ...EntityId[]] });
			await t.rejects((async () => await createAuthorityServer(cfg))(), InvalidAuthorityConfig);
		});

		test("throws when trustAnchorHints is an explicit empty array", async (t) => {
			const cfg = await baseConfig({
				authorityHints: [PARENT],
				trustAnchorHints: [],
			});
			await t.rejects((async () => await createAuthorityServer(cfg))(), InvalidAuthorityConfig);
		});

		test("throws when trustAnchorHints contains an invalid Entity Identifier", async (t) => {
			const cfg = await baseConfig({
				authorityHints: [PARENT],
				trustAnchorHints: ["http://ta.example" as EntityId],
			});
			await t.rejects((async () => await createAuthorityServer(cfg))(), InvalidAuthorityConfig);
		});

		test("throws when Trust Anchor config carries trustAnchorHints", async (t) => {
			const cfg = await baseConfig({ trustAnchorHints: [PARENT] });
			await t.rejects((async () => await createAuthorityServer(cfg))(), InvalidAuthorityConfig);
		});

		test("throws when Intermediate config carries trustMarkIssuers", async (t) => {
			const cfg = await baseConfig({
				authorityHints: [PARENT],
				trustMarkIssuers: { "https://example/tm": [SPEC_ENTITY] },
			});
			await t.rejects((async () => await createAuthorityServer(cfg))(), InvalidAuthorityConfig);
		});

		test("throws when Intermediate config carries trustMarkOwners", async (t) => {
			const { publicKey } = await generateSigningKey("ES256");
			const cfg = await baseConfig({
				authorityHints: [PARENT],
				trustMarkOwners: {
					"https://example/tm": { sub: "https://owner.example", jwks: { keys: [publicKey] } },
				},
			});
			await t.rejects((async () => await createAuthorityServer(cfg))(), InvalidAuthorityConfig);
		});

		test("accepts TA with trustMarkIssuers", async (t) => {
			const cfg = await baseConfig({
				trustMarkIssuers: { "https://example/tm": [SPEC_ENTITY] },
			});
			const s = await createAuthorityServer(cfg);
			t.ok(s);
		});

		test("throws when federation_entity lacks federation_fetch_endpoint", async (t) => {
			const cfg = await baseConfig({
				metadata: {
					federation_entity: {
						federation_list_endpoint: `${SPEC_ENTITY}/federation_list`,
					},
				},
			});
			await t.rejects((async () => await createAuthorityServer(cfg))(), InvalidAuthorityConfig);
		});

		test("throws when federation_entity lacks federation_list_endpoint", async (t) => {
			const cfg = await baseConfig({
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${SPEC_ENTITY}/federation_fetch`,
					},
				},
			});
			await t.rejects((async () => await createAuthorityServer(cfg))(), InvalidAuthorityConfig);
		});

		test("throws when an advertised federation endpoint URL is not HTTPS", async (t) => {
			const cfg = await baseConfig({
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: "http://acme.example/federation_fetch",
						federation_list_endpoint: `${SPEC_ENTITY}/federation_list`,
					},
				},
			});
			await t.rejects((async () => await createAuthorityServer(cfg))(), InvalidAuthorityConfig);
		});

		test("throws when advertised federation endpoint paths collide", async (t) => {
			const cfg = await baseConfig({
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${SPEC_ENTITY}/same-endpoint`,
						federation_list_endpoint: `${SPEC_ENTITY}/same-endpoint`,
					},
				},
			});
			await t.rejects((async () => await createAuthorityServer(cfg))(), InvalidAuthorityConfig);
		});

		test("throws when trust mark endpoints are advertised without storage capability", async (t) => {
			const cfg = await baseConfig({
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${SPEC_ENTITY}/federation_fetch`,
						federation_list_endpoint: `${SPEC_ENTITY}/federation_list`,
						federation_trust_mark_endpoint: `${SPEC_ENTITY}/federation_trust_mark`,
					},
				},
			});
			await t.rejects(
				(async () => await createAuthorityServer(cfg))(),
				/storage capability trustMark:read/,
			);
		});

		test("throws when metadata has a null leaf", async (t) => {
			const cfg = await baseConfig({
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${SPEC_ENTITY}/federation_fetch`,
						federation_list_endpoint: `${SPEC_ENTITY}/federation_list`,
						organization_name: null as unknown as string,
					},
				},
			});
			await t.rejects((async () => await createAuthorityServer(cfg))(), InvalidMetadata);
		});
	});

	// -------------------------------------------------------------------------
	// EC emission — role-aware gating of trust_mark_issuers / trust_mark_owners
	// -------------------------------------------------------------------------
	module("authority / EC emission role gating", () => {
		const TA_AUTH = entityId("https://ta-shape.example");
		const INT_AUTH = entityId("https://int-shape.example");
		const PARENT = entityId("https://parent.example");

		async function setupServer(opts: {
			id: EntityId;
			authorityHints?: EntityId[];
			trustAnchorHints?: EntityId[];
			trustMarkIssuers?: Record<string, string[]>;
			trustMarkOwners?: Record<string, { sub: string; jwks: { keys: JWK[] } }>;
		}) {
			const { privateKey } = await generateSigningKey("ES256");
			const signingKey = { ...privateKey, kid: "k1" };
			const crypto = new FixtureCrypto(createFederationSigningKey(signingKey));
			const cfg: AuthorityConfig = {
				entityId: opts.id,
				crypto,
				storage: memoryStorage({ engine: testEngine }),
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${opts.id}/federation_fetch`,
						federation_list_endpoint: `${opts.id}/federation_list`,
					},
				},
				...(opts.authorityHints !== undefined ? { authorityHints: opts.authorityHints } : {}),
				...(opts.trustAnchorHints !== undefined ? { trustAnchorHints: opts.trustAnchorHints } : {}),
				...(opts.trustMarkIssuers !== undefined ? { trustMarkIssuers: opts.trustMarkIssuers } : {}),
				...(opts.trustMarkOwners !== undefined ? { trustMarkOwners: opts.trustMarkOwners } : {}),
			} as AuthorityConfig;
			return await createAuthorityServer(cfg);
		}

		async function readEC(server: Awaited<ReturnType<typeof createAuthorityServer>>, id: EntityId) {
			const httpHandler = (await server).handler();
			const res = await httpHandler(new Request(`${id}${WELL_KNOWN_OPENID_FEDERATION}`));
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			if (!isOk(decoded)) throw new Error("EC decode failed");
			return decoded.value;
		}

		test("TA EC omits authority_hints", async (t) => {
			const s = await setupServer({ id: TA_AUTH });
			const { payload } = await readEC(s, TA_AUTH);
			t.notOk((payload as Record<string, unknown>).authority_hints);
		});

		test("TA EC emits trust_mark_issuers when configured", async (t) => {
			const s = await setupServer({
				id: TA_AUTH,
				trustMarkIssuers: { "https://example/tm": [TA_AUTH] },
			});
			const { payload } = await readEC(s, TA_AUTH);
			t.ok((payload as Record<string, unknown>).trust_mark_issuers);
		});

		test("Intermediate EC includes authority_hints", async (t) => {
			const s = await setupServer({ id: INT_AUTH, authorityHints: [PARENT] });
			const { payload } = await readEC(s, INT_AUTH);
			t.deepEqual((payload as Record<string, unknown>).authority_hints, [PARENT]);
		});

		test("Intermediate EC includes trust_anchor_hints when configured", async (t) => {
			const preferredAnchor = entityId("https://preferred-ta.example");
			const s = await setupServer({
				id: INT_AUTH,
				authorityHints: [PARENT],
				trustAnchorHints: [preferredAnchor],
			});
			const { payload } = await readEC(s, INT_AUTH);
			t.deepEqual((payload as Record<string, unknown>).trust_anchor_hints, [preferredAnchor]);
		});

		test("EC payload has no constraints / metadata_policy / metadata_policy_crit / source_endpoint", async (t) => {
			const s = await setupServer({ id: INT_AUTH, authorityHints: [PARENT] });
			const { payload } = await readEC(s, INT_AUTH);
			const p = payload as Record<string, unknown>;
			t.notOk("constraints" in p);
			t.notOk("metadata_policy" in p);
			t.notOk("metadata_policy_crit" in p);
			t.notOk("source_endpoint" in p);
		});

		test("EC payload has no trust_anchor_hints or aud", async (t) => {
			const s = await setupServer({ id: INT_AUTH, authorityHints: [PARENT] });
			const { payload } = await readEC(s, INT_AUTH);
			const p = payload as Record<string, unknown>;
			t.notOk("trust_anchor_hints" in p);
			t.notOk("aud" in p);
		});

		test("EC JWT header has no trust_chain or peer_trust_chain", async (t) => {
			const s = await setupServer({ id: TA_AUTH });
			const { header } = await readEC(s, TA_AUTH);
			const h = header as Record<string, unknown>;
			t.notOk("trust_chain" in h);
			t.notOk("peer_trust_chain" in h);
		});

		test("EC JWT header has typ=entity-statement+jwt and a kid", async (t) => {
			const s = await setupServer({ id: TA_AUTH });
			const { header } = await readEC(s, TA_AUTH);
			t.equal(header.typ, JwtTyp.EntityStatement);
			t.ok(header.kid);
		});
	});

	// -------------------------------------------------------------------------
	// Subordinate Statement build — sanitization in buildSubordinateStatement
	// -------------------------------------------------------------------------
	module("authority / Subordinate Statement build sanitization", () => {
		const PARENT_ID = entityId("https://parent-shape.example");
		const CHILD_ID = entityId("https://child-shape.example");

		async function setupParent(): Promise<{
			server: Awaited<ReturnType<typeof createAuthorityServer>>;
		}> {
			const { privateKey } = await generateSigningKey("ES256");
			const signingKey = { ...privateKey, kid: "p1" };
			const crypto = new FixtureCrypto(createFederationSigningKey(signingKey));
			const storage = memoryStorage({ engine: testEngine });
			const subordinate = storage.subordinate;
			const childKeys = await generateSigningKey("ES256");
			const childPublic = { ...childKeys.publicKey, kid: "c1" };
			// Insert a valid record without federation_entity endpoint URLs; wire-layer
			// sanitization is covered separately.
			await subordinate.register({
				entityId: CHILD_ID,
				jwks: { keys: [childPublic] },
				metadata: {
					federation_entity: { organization_name: "Child" },
					openid_relying_party: { redirect_uris: [`${CHILD_ID}/cb`] },
				},
				entityTypes: ["federation_entity", "openid_relying_party"],
				isIntermediate: false,
				createdAt: 1,
				updatedAt: 1,
			} as unknown as SubordinateRecord);
			const cfg: AuthorityConfig = {
				entityId: PARENT_ID,
				crypto,
				storage,
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${PARENT_ID}/federation_fetch`,
						federation_list_endpoint: `${PARENT_ID}/federation_list`,
					},
				},
			} as AuthorityConfig;
			return { server: await createAuthorityServer(cfg) };
		}

		test("Subordinate Statement payload has none of the EC-only top-level claims", async (t) => {
			const { server } = await setupParent();
			const httpHandler = (await server).handler();
			const res = await httpHandler(
				new Request(`${PARENT_ID}/federation_fetch?sub=${encodeURIComponent(CHILD_ID)}`),
			);
			t.equal(res.status, 200);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.ok(isOk(decoded));
			if (!isOk(decoded)) return;
			const p = decoded.value.payload as Record<string, unknown>;
			for (const claim of [
				"authority_hints",
				"trust_anchor_hints",
				"trust_marks",
				"trust_mark_issuers",
				"trust_mark_owners",
			]) {
				t.notOk(claim in p, `${claim} must not appear`);
			}
		});

		test("Subordinate Statement JWT header has no trust_chain or peer_trust_chain", async (t) => {
			const { server } = await setupParent();
			const httpHandler = (await server).handler();
			const res = await httpHandler(
				new Request(`${PARENT_ID}/federation_fetch?sub=${encodeURIComponent(CHILD_ID)}`),
			);
			t.equal(res.status, 200);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.ok(isOk(decoded));
			if (!isOk(decoded)) return;
			const h = decoded.value.header as Record<string, unknown>;
			t.notOk("trust_chain" in h);
			t.notOk("peer_trust_chain" in h);
		});

		test("Subordinate Statement JWT header is typ=entity-statement+jwt with kid", async (t) => {
			const { server } = await setupParent();
			const httpHandler = (await server).handler();
			const res = await httpHandler(
				new Request(`${PARENT_ID}/federation_fetch?sub=${encodeURIComponent(CHILD_ID)}`),
			);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.ok(isOk(decoded));
			if (!isOk(decoded)) return;
			t.equal(decoded.value.header.typ, JwtTyp.EntityStatement);
			t.ok(decoded.value.header.kid);
		});
	});

	// -------------------------------------------------------------------------
	// SubordinateStore — strict-by-default validation
	// -------------------------------------------------------------------------
	module("authority / SubordinateStore strict validation", () => {
		const SUB_ID = entityId("https://sub-strict.example");

		async function aRecord(metadata?: Record<string, unknown>): Promise<SubordinateRecord> {
			const { publicKey } = await generateSigningKey("ES256");
			return {
				entityId: SUB_ID,
				jwks: { keys: [{ ...publicKey, kid: "s1" }] },
				...(metadata !== undefined ? { metadata } : {}),
				entityTypes: ["federation_entity"],
				isIntermediate: false,
				createdAt: 1,
				updatedAt: 1,
			} as unknown as SubordinateRecord;
		}

		test("rejects records carrying federation_fetch_endpoint in federation_entity", async (t) => {
			const store = memoryStorage({ engine: testEngine }).subordinate;
			const rec = await aRecord({
				federation_entity: { federation_fetch_endpoint: `${SUB_ID}/federation_fetch` },
			});
			await t.rejects(store.register(rec), InvalidSubordinateRecord);
		});

		test("rejects records carrying federation_list_endpoint_auth_methods", async (t) => {
			const store = memoryStorage({ engine: testEngine }).subordinate;
			const rec = await aRecord({
				federation_entity: { federation_list_endpoint_auth_methods: ["private_key_jwt"] },
			});
			await t.rejects(store.register(rec), InvalidSubordinateRecord);
		});

		test("rejects records carrying endpoint_auth_signing_alg_values_supported in federation_entity", async (t) => {
			const store = memoryStorage({ engine: testEngine }).subordinate;
			const rec = await aRecord({
				federation_entity: { endpoint_auth_signing_alg_values_supported: ["ES256"] },
			});
			await t.rejects(store.register(rec), InvalidSubordinateRecord);
		});

		test("rejects records with a null metadata leaf", async (t) => {
			const store = memoryStorage({ engine: testEngine }).subordinate;
			const rec = await aRecord({
				openid_provider: { issuer: null as unknown as string },
			});
			await t.rejects(store.register(rec), InvalidSubordinateRecord);
		});

		test("preserves nested nulls through subordinate storage", async (t) => {
			const store = memoryStorage({ engine: testEngine }).subordinate;
			const metadata = { custom_entity: { display: [{ name: "Acme", logo: null }, null] } };
			const rec = await aRecord(metadata);
			await store.register(rec);
			t.deepEqual((await store.fetch(SUB_ID))?.metadata, metadata);
		});

		test("accepts clean records (organization_name only)", async (t) => {
			const store = memoryStorage({ engine: testEngine }).subordinate;
			const rec = await aRecord({ federation_entity: { organization_name: "Sub" } });
			await store.register(rec);
			const stored = await store.fetch(SUB_ID);
			t.ok(stored);
		});

		test("accepts records with no metadata claim at all", async (t) => {
			const store = memoryStorage({ engine: testEngine }).subordinate;
			const rec = await aRecord();
			await store.register(rec);
			const stored = await store.fetch(SUB_ID);
			t.ok(stored);
		});

		test("accepts records with openid_provider.federation_registration_endpoint", async (t) => {
			const store = memoryStorage({ engine: testEngine }).subordinate;
			const rec = await aRecord({
				openid_provider: {
					issuer: "https://op.example",
					federation_registration_endpoint: "https://op.example/fedreg",
				},
			});
			await store.register(rec);
			const stored = await store.fetch(SUB_ID);
			t.ok(stored);
		});

		test("still rejects duplicate entityIds", async (t) => {
			const store = memoryStorage({ engine: testEngine }).subordinate;
			const rec = await aRecord({ federation_entity: { organization_name: "Sub" } });
			await store.register(rec);
			await t.rejects(store.register(rec), /already exists/);
		});
	});

	// -------------------------------------------------------------------------
	// TrustAnchor and Intermediate Facades Direct Method Delegation Coverage
	// -------------------------------------------------------------------------
	module("authority / Facade method delegation coverage", () => {
		const TA_ID = entityId("https://ta-facade.example");
		const INT_ID = entityId("https://int-facade.example");
		const SUB_ID = entityId("https://sub-facade.example");
		const PARENT_ID = entityId("https://parent-facade.example");

		async function createFacadeConfigs() {
			const { privateKey } = await generateSigningKey("ES256");
			const signingKey = { ...privateKey, kid: "k1" };
			const crypto = new FixtureCrypto(createFederationSigningKey(signingKey));
			const storage = memoryStorage({ engine: testEngine, trustMarks: true });

			const taConfig: AuthorityConfig = {
				entityId: TA_ID,
				crypto,
				storage,
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${TA_ID}/federation_fetch`,
						federation_list_endpoint: `${TA_ID}/federation_list`,
						federation_trust_mark_endpoint: `${TA_ID}/federation_trust_mark`,
						federation_trust_mark_status_endpoint: `${TA_ID}/federation_trust_mark_status`,
						federation_trust_mark_list_endpoint: `${TA_ID}/federation_trust_mark_list`,
						federation_resolve_endpoint: `${TA_ID}/federation_resolve`,
						federation_historical_keys_endpoint: `${TA_ID}/federation_historical_keys`,
					},
				},
			};

			const intConfig: IntermediateConfig = {
				entityId: INT_ID,
				crypto,
				storage,
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${INT_ID}/federation_fetch`,
						federation_list_endpoint: `${INT_ID}/federation_list`,
						federation_trust_mark_endpoint: `${INT_ID}/federation_trust_mark`,
						federation_trust_mark_status_endpoint: `${INT_ID}/federation_trust_mark_status`,
						federation_trust_mark_list_endpoint: `${INT_ID}/federation_trust_mark_list`,
						federation_resolve_endpoint: `${INT_ID}/federation_resolve`,
						federation_historical_keys_endpoint: `${INT_ID}/federation_historical_keys`,
					},
				},
				authorityHints: [PARENT_ID],
			};

			return { taConfig, intConfig, storage, crypto };
		}

		test("exercises TrustAnchor and Intermediate delegation methods for full function coverage", async (t) => {
			const { taConfig, intConfig, storage, crypto } = await createFacadeConfigs();
			const ta = await TrustAnchor.create(fixtureHostConfig(taConfig));
			const intermediate = await Intermediate.create(fixtureHostConfig(intConfig));

			// Setup a subordinate in storage to prevent not found errors during get/resolve/etc.
			const { publicKey } = await generateSigningKey("ES256");
			const subRecord: SubordinateRecord = {
				entityId: SUB_ID,
				jwks: { keys: [{ ...publicKey, kid: "s1" }] },
				entityTypes: ["federation_entity"],
				isIntermediate: false,
				createdAt: 1,
				updatedAt: 1,
			};
			await storage.subordinate.register(subRecord);

			// 1. TrustAnchor resolveEntity (which delegates to server.resolveEntity)
			try {
				await ta.resolveEntity(SUB_ID);
			} catch (e) {
				t.ok(e, "resolveEntity throws as expected since the resolve handler is invoked");
			}

			// 2. Intermediate getEntityConfiguration
			const ec = await intermediate.getEntityConfiguration();
			t.ok(ec, "Intermediate getEntityConfiguration returns a string");

			// 3. Intermediate getSubordinateStatement
			const ss = await intermediate.getSubordinateStatement(SUB_ID);
			t.ok(ss, "Intermediate getSubordinateStatement returns a string");

			// 4. Intermediate listSubordinates
			const list = await intermediate.listSubordinates();
			t.deepEqual(list, [SUB_ID]);

			// 5. Intermediate listSubordinatesExtended
			const listExt = await intermediate.listSubordinatesExtended({ limit: 10 });
			t.true(isOk(listExt));

			// 6. Intermediate resolveEntity
			try {
				await intermediate.resolveEntity(SUB_ID);
			} catch (e) {
				t.ok(e);
			}

			// 7. Intermediate issueTrustMark / getTrustMarkStatus / listTrustMarkedEntities / issueTrustMarkDelegation
			const tmType = "https://trust.example.com/mark";
			const tmJwt = await intermediate.issueTrustMark(SUB_ID as string, tmType);
			t.ok(tmJwt);

			const tmStatus = await intermediate.getTrustMarkStatus(tmJwt);
			t.ok(tmStatus);

			const tmList = await intermediate.listTrustMarkedEntities(tmType);
			t.deepEqual(tmList, [SUB_ID]);

			const tmDelegation = await intermediate.issueTrustMarkDelegation(SUB_ID as string, tmType);
			t.ok(tmDelegation);

			// 8. Intermediate getHistoricalKeys
			const histKeys = await intermediate.getHistoricalKeys();
			t.ok(histKeys);

			// 9. Intermediate key provider rollover
			const { privateKey: newKey } = await generateSigningKey("ES256");
			const nextSigningKey = { ...newKey, kid: "k2" };
			await crypto.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey(nextSigningKey)),
			);
			await crypto.keyring.activate("federation", "k2");
			const keySet = await crypto.keyring.entry("federation");
			t.equal(keySet.signer.publicJwk.kid, "k2");

			// 10. Intermediate handleRequest
			const res = await intermediate.handleRequest(
				new Request(`${INT_ID}${WELL_KNOWN_OPENID_FEDERATION}`),
			);
			t.equal(res.status, 200);
		});
	});
};
