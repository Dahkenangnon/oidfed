import type { SubordinateRecord, SubordinateStore, TrustMarkStore } from "@oidfed/core";
import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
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
	EntityType,
	entityId,
	FederationEndpoint,
	FederationErrorCode,
	isOk,
	signEntityStatement,
	signTrustMarkDelegation,
	verifyEntityStatement,
	verifyResolveResponse,
	WELL_KNOWN_OPENID_FEDERATION,
} from "../../../../packages/core/src/index.js";
import { memoryStorage, storedTrustMarkToken } from "../../../storage-fixtures.js";
import { createMockFederation, LEAF_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	fixtureSigner,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { createAuthorityServer, createFederationSigningKey, testPublicJwk } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── server ───────────────────────────────────────────────────────
	{
		const SERVER_AUTHORITY_ID = entityId("https://authority.example.com");
		const SERVER_SUB1 = entityId("https://sub1.example.com");
		const SERVER_SUB2 = entityId("https://sub2.example.com");
		const SERVER_SUB3 = entityId("https://sub3.example.com");
		const SERVER_MARK_TYPE = "https://trust.example.com/mark-a";

		function makeServerRecord(
			id: ReturnType<typeof entityId>,
			overrides?: Partial<SubordinateRecord>,
		): SubordinateRecord {
			return {
				entityId: id,
				jwks: { keys: [testPublicJwk()] },
				createdAt: Date.now(),
				updatedAt: Date.now(),
				...overrides,
			};
		}

		function withFederationEntityMetadata(
			config: AuthorityConfig,
			federationEntity: Record<string, unknown>,
		): AuthorityConfig {
			return {
				...config,
				metadata: {
					...config.metadata,
					federation_entity: {
						...config.metadata.federation_entity,
						...federationEntity,
					},
				},
			};
		}

		function withOptionalServerEndpoints(config: AuthorityConfig): AuthorityConfig {
			return withFederationEntityMetadata(config, {
				federation_extended_list_endpoint: `${SERVER_AUTHORITY_ID}${FederationEndpoint.ExtendedList}`,
				federation_historical_keys_endpoint: `${SERVER_AUTHORITY_ID}${FederationEndpoint.HistoricalKeys}`,
				federation_resolve_endpoint: `${SERVER_AUTHORITY_ID}${FederationEndpoint.Resolve}`,
				federation_trust_mark_endpoint: `${SERVER_AUTHORITY_ID}${FederationEndpoint.TrustMark}`,
				federation_trust_mark_list_endpoint: `${SERVER_AUTHORITY_ID}${FederationEndpoint.TrustMarkList}`,
				federation_trust_mark_status_endpoint: `${SERVER_AUTHORITY_ID}${FederationEndpoint.TrustMarkStatus}`,
			});
		}

		module("authority / createAuthorityServer", (hooks) => {
			let srvStorage: ReturnType<typeof memoryStorage>;
			let srvKeyProvider: FixtureCrypto;
			let srvSubordinates: SubordinateStore;
			let srvConfig: AuthorityConfig;

			hooks.beforeEach(async () => {
				srvStorage = memoryStorage({ engine: testEngine, trustMarks: true });
				srvSubordinates = srvStorage.subordinate;

				const { privateKey } = await generateSigningKey("ES256");
				const signingKey = { ...privateKey, kid: "server-key-1" };
				srvKeyProvider = new FixtureCrypto(createFederationSigningKey(signingKey));

				srvConfig = {
					entityId: SERVER_AUTHORITY_ID,
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${SERVER_AUTHORITY_ID}/federation_fetch`,
							federation_list_endpoint: `${SERVER_AUTHORITY_ID}/federation_list`,
						},
					},
					storage: srvStorage,
					crypto: srvKeyProvider,
					trustMarkIssuers: { [SERVER_MARK_TYPE]: [SERVER_AUTHORITY_ID] },
				};
			});

			module("programmatic API", () => {
				test("both authority classes preserve fractional time filters and audit values", async (t) => {
					await srvSubordinates.register(
						makeServerRecord(SERVER_SUB1, { createdAt: -0.5, updatedAt: 1500.25 }),
					);
					await srvSubordinates.register(
						makeServerRecord(SERVER_SUB2, { createdAt: -0.5, updatedAt: 1500.5 }),
					);
					for (const authorityHints of [undefined, [entityId("https://superior.example.com")]]) {
						const config = withOptionalServerEndpoints({
							...srvConfig,
							...(authorityHints ? { authorityHints } : {}),
						});
						if (authorityHints) delete config.trustMarkIssuers;
						const server = await createAuthorityServer(config);
						const result = await (await server).listSubordinatesExtended({
							claims: [],
							updatedAfter: 1500.5,
							updatedBefore: 1500.5,
						});
						t.true(result.ok);
						if (result.ok)
							t.deepEqual(result.value.immediate_subordinate_entities, [
								{ id: SERVER_SUB2, registered: -0.5, updated: 1500.5 },
							]);
					}
				});
				test("extended listing preserves claims, mark filters and cursors on both authority classes", async (t) => {
					const alpha = "https://marks.example/alpha";
					const beta = "https://marks.example/beta";
					const metadata = { openid_relying_party: { client_name: "Example RP" } };
					for (const id of [SERVER_SUB1, SERVER_SUB2]) {
						await srvSubordinates.register(makeServerRecord(id, { metadata }));
						CorePublic.assertStorageCapabilities(srvStorage, ["trustMark:write"]);
						const record = {
							subject: id,
							trustMarkType: id === SERVER_SUB1 ? alpha : beta,

							issuedAt: 1000,
							active: true,
						};
						await srvStorage.trustMark.issue({ ...record, jwt: storedTrustMarkToken(record) });
					}
					for (const authorityHints of [undefined, [entityId("https://superior.example.com")]]) {
						const config = withOptionalServerEndpoints({
							...srvConfig,
							...(authorityHints ? { authorityHints } : {}),
						});
						if (authorityHints) delete config.trustMarkIssuers;
						const server = await createAuthorityServer(config);
						for (const claims of [undefined, [], ["metadata"], ["subordinate_statement"]]) {
							const result = await (await server).listSubordinatesExtended({
								...(claims === undefined ? {} : { claims }),
								trustMarkType: [alpha, beta],
							});
							t.true(result.ok);
							if (!result.ok) continue;
							t.deepEqual(
								result.value.immediate_subordinate_entities.map(({ id }) => id),
								[SERVER_SUB1, SERVER_SUB2],
							);
							for (const entry of result.value.immediate_subordinate_entities) {
								t.equal(
									typeof entry.subordinate_statement === "string",
									claims === undefined || claims.includes("subordinate_statement"),
								);
								if (claims?.includes("metadata")) t.deepEqual(entry.metadata, metadata);
							}
						}
						const first = await (await server).listSubordinatesExtended({ claims: [], limit: 1 });
						t.true(first.ok);
						if (!first.ok) continue;
						t.equal(typeof first.value.next, "string");
						const tail = await (await server).listSubordinatesExtended({
							from: first.value.next!,
							claims: [],
						});
						t.true(tail.ok);
						if (tail.ok) {
							t.deepEqual(tail.value.immediate_subordinate_entities, [{ id: SERVER_SUB2 }]);
							t.equal(tail.value.next, undefined);
						}
						const empty = await (await server).listSubordinatesExtended({
							claims: [],
							trustMarkType: "https://marks.example/missing",
						});
						t.true(empty.ok);
						if (empty.ok) t.deepEqual(empty.value, { immediate_subordinate_entities: [] });
						const missing = await (await server).listSubordinatesExtended({ from: "unknown +/=" });
						t.false(missing.ok);
						if (!missing.ok) {
							t.equal(missing.error.code, FederationErrorCode.PageNotFound);
							t.equal(missing.error.description, "Unknown continuation cursor");
						}
						const ec = decodeEntityStatement(await (await server).getEntityConfiguration());
						t.true(ec.ok);
						if (ec.ok)
							t.equal(
								ec.value.payload.metadata?.federation_entity?.federation_extended_list_endpoint,
								`${SERVER_AUTHORITY_ID}${FederationEndpoint.ExtendedList}`,
							);
					}
				});
				test("getEntityConfiguration returns signed JWT", async (t) => {
					const server = await createAuthorityServer(srvConfig);
					const jwt = await (await server).getEntityConfiguration();
					const decoded = decodeEntityStatement(jwt);
					t.true(isOk(decoded));
					if (!isOk(decoded)) return;
					t.equal(decoded.value.payload.iss, SERVER_AUTHORITY_ID);
					t.equal(decoded.value.payload.sub, SERVER_AUTHORITY_ID);
				});

				test("TrustAnchor preserves trailing slash for facade and Entity Configuration", async (t) => {
					const trustAnchor = await TrustAnchor.create(
						fixtureHostConfig({
							...srvConfig,
							entityId: `${SERVER_AUTHORITY_ID}/`,
						}),
					);
					t.equal(trustAnchor.entityId, `${SERVER_AUTHORITY_ID}/`);
					const jwt = await trustAnchor.getEntityConfiguration();
					const decoded = decodeEntityStatement(jwt);
					t.true(isOk(decoded));
					if (!isOk(decoded)) return;
					t.equal(decoded.value.payload.iss, `${SERVER_AUTHORITY_ID}/`);
					t.equal(decoded.value.payload.sub, `${SERVER_AUTHORITY_ID}/`);
				});

				test("Intermediate preserves trailing slash for facade and Entity Configuration", async (t) => {
					const parent = entityId("https://parent.example.com");
					const intermediateConfig: AuthorityConfig = {
						...srvConfig,
						entityId: `${SERVER_AUTHORITY_ID}/`,
						authorityHints: [parent],
					};
					delete intermediateConfig.trustMarkIssuers;
					const intermediate = await Intermediate.create(
						fixtureHostConfig(intermediateConfig) as IntermediateConfig,
					);
					t.equal(intermediate.entityId, `${SERVER_AUTHORITY_ID}/`);
					const jwt = await intermediate.getEntityConfiguration();
					const decoded = decodeEntityStatement(jwt);
					t.true(isOk(decoded));
					if (!isOk(decoded)) return;
					t.equal(decoded.value.payload.iss, `${SERVER_AUTHORITY_ID}/`);
					t.equal(decoded.value.payload.sub, `${SERVER_AUTHORITY_ID}/`);
					t.deepEqual(decoded.value.payload.authority_hints, [parent.toString()]);
				});

				test("getSubordinateStatement returns signed JWT", async (t) => {
					await srvSubordinates.register(makeServerRecord(SERVER_SUB1));
					const server = await createAuthorityServer(srvConfig);
					const jwt = await (await server).getSubordinateStatement(SERVER_SUB1);
					const decoded = decodeEntityStatement(jwt);
					t.true(isOk(decoded));
					if (!isOk(decoded)) return;
					t.equal(decoded.value.payload.iss, SERVER_AUTHORITY_ID);
					t.equal(decoded.value.payload.sub, SERVER_SUB1);
				});

				test("getSubordinateStatement throws for unknown entity", async (t) => {
					const server = await createAuthorityServer(srvConfig);
					try {
						await (await server).getSubordinateStatement(SERVER_SUB1);
						t.ok(false, "should have thrown");
					} catch (e: unknown) {
						t.true((e as Error).message.includes("not found"));
					}
				});

				test("listSubordinates returns entity IDs", async (t) => {
					await srvSubordinates.register(makeServerRecord(SERVER_SUB1));
					const server = await createAuthorityServer(srvConfig);
					const list = await (await server).listSubordinates();
					t.deepEqual(list, [SERVER_SUB1]);
				});

				test("listSubordinatesExtended returns Result.ok with immediate_subordinate_entities + paging", async (t) => {
					await srvSubordinates.register(makeServerRecord(SERVER_SUB1));
					await srvSubordinates.register(makeServerRecord(SERVER_SUB2));
					await srvSubordinates.register(makeServerRecord(SERVER_SUB3));
					const server = await createAuthorityServer(srvConfig);
					const sorted = [SERVER_SUB1, SERVER_SUB2, SERVER_SUB3].sort();
					const first = await (await server).listSubordinatesExtended({ limit: 2 });
					t.true(first.ok);
					if (!first.ok) return;
					t.equal(first.value.immediate_subordinate_entities.length, 2);
					t.equal(first.value.immediate_subordinate_entities[0]!.id, sorted[0]);
					t.equal(first.value.immediate_subordinate_entities[1]!.id, sorted[1]);
					t.equal(first.value.next, sorted[2]);
					const tail = await (await server).listSubordinatesExtended({
						limit: 2,
						from: first.value.next as string,
						auditTimestamps: true,
					});
					t.true(tail.ok);
					if (!tail.ok) return;
					t.equal(tail.value.immediate_subordinate_entities.length, 1);
					t.equal(tail.value.next, undefined);
					t.ok(
						Number.isInteger(tail.value.immediate_subordinate_entities[0]!.registered as number),
						"audit_timestamps round-trip includes registered",
					);
				});

				test("listSubordinatesExtended returns Result.err with page_not_found on unknown cursor", async (t) => {
					const server = await createAuthorityServer(srvConfig);
					const result = await (await server).listSubordinatesExtended({
						from: entityId("https://does-not-exist.example.com"),
					});
					t.false(result.ok);
					if (!result.ok) {
						t.equal(result.error.code, FederationErrorCode.PageNotFound);
					}
				});

				test("listSubordinatesExtended returns Result.err with unsupported_parameter on disabled audit_timestamps", async (t) => {
					const server = await createAuthorityServer({
						...srvConfig,
						extendedListing: { supportAuditTimestamps: false },
					});
					const result = await (await server).listSubordinatesExtended({ auditTimestamps: true });
					t.false(result.ok);
					if (!result.ok) {
						t.equal(result.error.code, FederationErrorCode.UnsupportedParameter);
					}
				});

				test("issueTrustMark returns signed JWT", async (t) => {
					const server = await createAuthorityServer(srvConfig);
					const jwt = await (await server).issueTrustMark(SERVER_SUB1, SERVER_MARK_TYPE);
					const decoded = decodeEntityStatement(jwt);
					t.true(isOk(decoded));
					if (!isOk(decoded)) return;
					const payload = decoded.value.payload as Record<string, unknown>;
					t.equal(payload.trust_mark_type, SERVER_MARK_TYPE);
					t.equal(payload.sub, SERVER_SUB1);
				});

				test("nested Trust Mark lifetimes override the authority TTL fallback", async (t) => {
					for (const authorityHints of [undefined, [entityId("https://superior.example.com")]]) {
						for (const scenario of [
							{ defaults: { noExpiry: true }, expectedTtl: undefined },
							{ defaults: { ttlSeconds: 200 }, expectedTtl: 200 },
							{ defaults: { ref: "https://trust.example.com/framework" }, expectedTtl: 100 },
							{ defaults: { noExpiry: false }, expectedTtl: 86400 },
							{
								defaults: { noExpiry: true },
								trustMarkDefaults: { [SERVER_MARK_TYPE]: { ttlSeconds: 300 } },
								expectedTtl: 300,
							},
							{
								defaults: { noExpiry: true },
								options: { ttlSeconds: 400 },
								expectedTtl: 400,
							},
						]) {
							const config = withOptionalServerEndpoints({
								...srvConfig,
								...(authorityHints ? { authorityHints } : {}),
								trustMarkTtlSeconds: 100,
								trustMarkIssuer: { defaults: scenario.defaults },
								trustMarkDefaults: scenario.trustMarkDefaults,
								options: { clock: { now: () => 1000 } },
							});
							if (authorityHints) delete config.trustMarkIssuers;
							const server = await createAuthorityServer(config);
							const jwt = await (await server).issueTrustMark(SERVER_SUB1, SERVER_MARK_TYPE, {
								renewal: "renew",
								...scenario.options,
							});
							const decoded = decodeEntityStatement(jwt);
							t.true(decoded.ok);
							if (!decoded.ok) continue;
							t.equal(decoded.value.payload.iat, 1000);
							t.strictEqual(
								decoded.value.payload.exp,
								scenario.expectedTtl === undefined ? undefined : 1000 + scenario.expectedTtl,
							);
							if (scenario.defaults.ref !== undefined)
								t.equal(decoded.value.payload.ref, scenario.defaults.ref);
						}
					}
				});

				test("conflicting nested Trust Mark lifetimes reject configuration", async (t) => {
					for (const authorityHints of [undefined, [entityId("https://superior.example.com")]]) {
						const config = withOptionalServerEndpoints({
							...srvConfig,
							...(authorityHints ? { authorityHints } : {}),
							trustMarkTtlSeconds: 100,
							trustMarkIssuer: { defaults: { noExpiry: true, ttlSeconds: 200 } },
						});
						if (authorityHints) delete config.trustMarkIssuers;
						await t.rejects(
							(async () => await createAuthorityServer(config))(),
							/noExpiry and ttlSeconds conflict/,
						);
					}
				});

				test("listTrustMarkedEntities returns entity IDs", async (t) => {
					const server = await createAuthorityServer(srvConfig);
					await (await server).issueTrustMark(SERVER_SUB1, SERVER_MARK_TYPE);
					const list = await (await server).listTrustMarkedEntities(SERVER_MARK_TYPE);
					t.true(list.includes(SERVER_SUB1));
				});

				test("getHistoricalKeys returns signed JWT", async (t) => {
					const server = await createAuthorityServer(srvConfig);
					const jwt = await (await server).getHistoricalKeys();
					t.ok(jwt);
					const decoded = decodeEntityStatement(jwt);
					t.true(isOk(decoded));
				});

				test("injected key provider owns signer rollover", async (t) => {
					const server = await createAuthorityServer(srvConfig);
					const { privateKey: newKey } = await generateSigningKey("ES256");
					await srvKeyProvider.keyring.publish(
						"federation",
						fixtureSigner(createFederationSigningKey({ ...newKey, kid: "server-key-2" })),
					);
					await srvKeyProvider.keyring.activate("federation", "server-key-2");
					const keySet = await srvKeyProvider.keyring.entry("federation");
					t.equal(keySet.signer.publicJwk.kid, "server-key-2");
					t.ok(await (await server).getEntityConfiguration());
				});
			});

			module("HTTP handler", () => {
				test("routes to entity configuration", async (t) => {
					const server = await createAuthorityServer(srvConfig);
					const handler = (await server).handler();
					const res = await handler(
						new Request(`${SERVER_AUTHORITY_ID}${WELL_KNOWN_OPENID_FEDERATION}`),
					);
					t.equal(res.status, 200);
					t.equal(res.headers.get("Content-Type"), "application/entity-statement+jwt");
				});

				test("serves path-based authority Entity Configuration at derived well-known path", async (t) => {
					const pathAuthorityId = entityId("https://authority.example.com/tenant");
					const server = await createAuthorityServer({
						...srvConfig,
						entityId: pathAuthorityId,
						metadata: {
							federation_entity: {
								federation_fetch_endpoint: `${pathAuthorityId}/federation_fetch`,
								federation_list_endpoint: `${pathAuthorityId}/federation_list`,
							},
						},
						trustMarkIssuers: { [SERVER_MARK_TYPE]: [pathAuthorityId] },
					});
					const handler = (await server).handler();
					const res = await handler(
						new Request(`${pathAuthorityId}${WELL_KNOWN_OPENID_FEDERATION}`),
					);
					t.equal(res.status, 200);
					const jwt = await res.text();
					const decoded = decodeEntityStatement(jwt);
					t.true(isOk(decoded));
					if (!isOk(decoded)) return;
					t.equal(decoded.value.payload.iss, pathAuthorityId);
					t.equal(decoded.value.payload.sub, pathAuthorityId);
				});

				test("does not serve path-based authority Entity Configuration at root well-known path", async (t) => {
					const pathAuthorityId = entityId("https://authority.example.com/tenant");
					const server = await createAuthorityServer({
						...srvConfig,
						entityId: pathAuthorityId,
						metadata: {
							federation_entity: {
								federation_fetch_endpoint: `${pathAuthorityId}/federation_fetch`,
								federation_list_endpoint: `${pathAuthorityId}/federation_list`,
							},
						},
						trustMarkIssuers: { [SERVER_MARK_TYPE]: [pathAuthorityId] },
					});
					const handler = (await server).handler();
					const res = await handler(
						new Request(`https://authority.example.com${WELL_KNOWN_OPENID_FEDERATION}`),
					);
					t.equal(res.status, 404);
				});

				test("routes to fetch endpoint", async (t) => {
					await srvSubordinates.register(makeServerRecord(SERVER_SUB1));
					const server = await createAuthorityServer(srvConfig);
					const handler = (await server).handler();
					const res = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}${FederationEndpoint.Fetch}?sub=${encodeURIComponent(SERVER_SUB1)}`,
						),
					);
					t.equal(res.status, 200);
				});

				test("routes to list endpoint", async (t) => {
					const server = await createAuthorityServer(srvConfig);
					const handler = (await server).handler();
					const res = await handler(
						new Request(`${SERVER_AUTHORITY_ID}${FederationEndpoint.List}`),
					);
					t.equal(res.status, 200);
					t.equal(res.headers.get("Content-Type"), "application/json");
				});

				test("routes fetch and list through advertised metadata paths", async (t) => {
					await srvSubordinates.register(makeServerRecord(SERVER_SUB1));
					const server = await createAuthorityServer(
						withFederationEntityMetadata(srvConfig, {
							federation_fetch_endpoint: `${SERVER_AUTHORITY_ID}/custom/fetch`,
							federation_list_endpoint: `${SERVER_AUTHORITY_ID}/custom/list`,
						}),
					);
					const handler = (await server).handler();
					const fetchRes = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}/custom/fetch?sub=${encodeURIComponent(SERVER_SUB1)}`,
						),
					);
					t.equal(fetchRes.status, 200);
					const listRes = await handler(new Request(`${SERVER_AUTHORITY_ID}/custom/list`));
					t.equal(listRes.status, 200);
					const oldFetchRes = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}${FederationEndpoint.Fetch}?sub=${encodeURIComponent(SERVER_SUB1)}`,
						),
					);
					t.equal(oldFetchRes.status, 404);
				});

				test("routes optional endpoints through advertised metadata paths", async (t) => {
					const server = await createAuthorityServer(
						withFederationEntityMetadata(srvConfig, {
							federation_resolve_endpoint: `${SERVER_AUTHORITY_ID}/custom/resolve`,
						}),
					);
					const handler = (await server).handler();
					const customRes = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}/custom/resolve?sub=${encodeURIComponent(SERVER_SUB1)}`,
						),
					);
					t.equal(customRes.status, 400);
					const fixedRes = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}${FederationEndpoint.Resolve}?sub=${encodeURIComponent(SERVER_SUB1)}`,
						),
					);
					t.equal(fixedRes.status, 404);
				});

				test("routes to historical keys endpoint", async (t) => {
					const server = await createAuthorityServer(withOptionalServerEndpoints(srvConfig));
					const handler = (await server).handler();
					const res = await handler(
						new Request(`${SERVER_AUTHORITY_ID}${FederationEndpoint.HistoricalKeys}`),
					);
					t.equal(res.status, 200);
					t.equal(res.headers.get("Content-Type"), "application/jwk-set+jwt");
				});

				test("routes to trust mark status endpoint", async (t) => {
					const server = await createAuthorityServer(withOptionalServerEndpoints(srvConfig));
					const handler = (await server).handler();
					const statusJwt = await (await server).issueTrustMark(SERVER_SUB1, SERVER_MARK_TYPE);
					const res = await handler(
						createFederationRequest(`${SERVER_AUTHORITY_ID}${FederationEndpoint.TrustMarkStatus}`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: new URLSearchParams({ trust_mark: statusJwt }),
						}),
					);
					t.equal(res.status, 200);
				});

				test("routes to trust mark list endpoint", async (t) => {
					const server = await createAuthorityServer(withOptionalServerEndpoints(srvConfig));
					const handler = (await server).handler();
					const res = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}${FederationEndpoint.TrustMarkList}?trust_mark_type=${encodeURIComponent(SERVER_MARK_TYPE)}`,
						),
					);
					t.equal(res.status, 200);
				});

				test("routes to trust mark endpoint — returns 404 when no trust mark exists", async (t) => {
					const server = await createAuthorityServer(withOptionalServerEndpoints(srvConfig));
					const handler = (await server).handler();
					const res = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}${FederationEndpoint.TrustMark}?trust_mark_type=${encodeURIComponent(SERVER_MARK_TYPE)}&sub=${encodeURIComponent(SERVER_SUB1)}`,
						),
					);
					t.equal(res.status, 404);
				});

				test("routes to trust mark endpoint — returns 200 when trust mark exists", async (t) => {
					const server = await createAuthorityServer(withOptionalServerEndpoints(srvConfig));
					await (await server).issueTrustMark(SERVER_SUB1, SERVER_MARK_TYPE);
					const handler = (await server).handler();
					const res = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}${FederationEndpoint.TrustMark}?trust_mark_type=${encodeURIComponent(SERVER_MARK_TYPE)}&sub=${encodeURIComponent(SERVER_SUB1)}`,
						),
					);
					t.equal(res.status, 200);
				});

				test("routes to resolve endpoint", async (t) => {
					const server = await createAuthorityServer(withOptionalServerEndpoints(srvConfig));
					const handler = (await server).handler();
					const res = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}${FederationEndpoint.Resolve}?sub=${encodeURIComponent(SERVER_SUB1)}`,
						),
					);
					t.equal(res.status, 400);
				});

				test("strips X-Authenticated-Entity header from incoming requests", async (t) => {
					await srvSubordinates.register(makeServerRecord(SERVER_SUB1));
					const server = await createAuthorityServer(srvConfig);
					const handler = (await server).handler();
					const res = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}${FederationEndpoint.Fetch}?sub=${encodeURIComponent(SERVER_SUB1)}`,
							{
								headers: { "X-Authenticated-Entity": "https://spoofed.example.com" },
							},
						),
					);
					t.equal(res.status, 200);
				});

				test("returns 404 for unknown paths", async (t) => {
					const server = await createAuthorityServer(srvConfig);
					const handler = (await server).handler();
					const res = await handler(new Request(`${SERVER_AUTHORITY_ID}/unknown-endpoint`));
					t.equal(res.status, 404);
					t.equal(res.headers.get("Cache-Control"), "no-store");
					const body = (await res.json()) as { error: string };
					t.equal(body.error, "not_found");
				});

				test("all responses include security headers", async (t) => {
					const server = await createAuthorityServer(srvConfig);
					const handler = (await server).handler();
					const res = await handler(
						new Request(`${SERVER_AUTHORITY_ID}${WELL_KNOWN_OPENID_FEDERATION}`),
					);
					t.equal(res.headers.get("Cache-Control"), "no-store");
					t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
					t.ok(res.headers.get("Strict-Transport-Security"));
				});
			});

			module("input validation", () => {
				test("rejects non-HTTPS entityId", async (t) => {
					try {
						await createAuthorityServer({
							...srvConfig,
							entityId: "http://insecure.example.com" as EntityId,
						});
						t.ok(false, "should have thrown");
					} catch (e: unknown) {
						t.true((e as Error).message.includes("entityId MUST be a valid HTTPS URL"));
					}
				});

				test("rejects entityId with query parameter", async (t) => {
					try {
						await createAuthorityServer({
							...srvConfig,
							entityId: "https://example.com?foo=bar" as EntityId,
						});
						t.ok(false, "should have thrown");
					} catch (e: unknown) {
						t.true((e as Error).message.includes("entityId MUST be a valid HTTPS URL"));
					}
				});

				test("rejects entityId with fragment", async (t) => {
					try {
						await createAuthorityServer({
							...srvConfig,
							entityId: "https://example.com#frag" as EntityId,
						});
						t.ok(false, "should have thrown");
					} catch (e: unknown) {
						t.true((e as Error).message.includes("entityId MUST be a valid HTTPS URL"));
					}
				});

				test("rejects zero entityConfigurationTtlSeconds", async (t) => {
					try {
						await createAuthorityServer({ ...srvConfig, entityConfigurationTtlSeconds: 0 });
						t.ok(false, "should have thrown");
					} catch (e: unknown) {
						t.true((e as Error).message.includes("entityConfigurationTtlSeconds must be positive"));
					}
				});

				test("rejects negative subordinateStatementTtlSeconds", async (t) => {
					try {
						await createAuthorityServer({ ...srvConfig, subordinateStatementTtlSeconds: -1 });
						t.ok(false, "should have thrown");
					} catch (e: unknown) {
						t.true(
							(e as Error).message.includes("subordinateStatementTtlSeconds must be positive"),
						);
					}
				});

				test("rejects negative trustMarkTtlSeconds", async (t) => {
					try {
						await createAuthorityServer({ ...srvConfig, trustMarkTtlSeconds: -5 });
						t.ok(false, "should have thrown");
					} catch (e: unknown) {
						t.true((e as Error).message.includes("trustMarkTtlSeconds must be positive"));
					}
				});

				test("accepts undefined TTL fields (uses defaults)", async (t) => {
					try {
						await createAuthorityServer(srvConfig);
						t.ok(true);
					} catch {
						t.ok(false, "should not have thrown");
					}
				});

				test("accepts positive TTL values", async (t) => {
					try {
						await createAuthorityServer({
							...srvConfig,
							entityConfigurationTtlSeconds: 3600,
							subordinateStatementTtlSeconds: 1800,
						});
						t.ok(true);
					} catch {
						t.ok(false, "should not have thrown");
					}
				});
			});

			module("client authentication wiring", () => {
				const CLIENT_ID = entityId("https://client.example.com");
				const JWT_BEARER_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

				async function setupAuthenticatedServer(authMethods: string[]) {
					const taStorage = memoryStorage({ engine: testEngine });
					const taSubStore = taStorage.subordinate;
					const { privateKey: taPrivKey } = await generateSigningKey("ES256");
					const taSigningKey = { ...taPrivKey, kid: "ta-key-1" };
					const taKeyProvider = new FixtureCrypto(createFederationSigningKey(taSigningKey));

					const { privateKey: clientPrivKey, publicKey: clientPubKey } =
						await generateSigningKey("ES256");
					const clientSigningKey = { ...clientPrivKey, kid: "client-key-1" };
					const clientPublicKey = { ...clientPubKey, kid: "client-key-1" };

					await taSubStore.register(makeServerRecord(SERVER_SUB1));
					await taSubStore.register(
						makeServerRecord(CLIENT_ID, {
							jwks: { keys: [clientPublicKey] },
						}),
					);

					const authConfig: AuthorityConfig = {
						entityId: SERVER_AUTHORITY_ID,
						metadata: {
							federation_entity: {
								federation_fetch_endpoint: `${SERVER_AUTHORITY_ID}${FederationEndpoint.Fetch}`,
								federation_list_endpoint: `${SERVER_AUTHORITY_ID}${FederationEndpoint.List}`,
								federation_fetch_endpoint_auth_methods: authMethods,
							},
						},
						storage: taStorage,
						crypto: taKeyProvider,
						options: {
							httpClient: async () => {
								throw new Error("discovery should not run for endpoint authentication");
							},
						},
					};

					const createAssertion = async () => {
						const now = Math.floor(Date.now() / 1000);
						return signEntityStatement(
							{
								iss: CLIENT_ID,
								sub: CLIENT_ID,
								aud: SERVER_AUTHORITY_ID,
								jti: globalThis.crypto.randomUUID(),
								iat: now,
								exp: now + 60,
							},
							new SigningEntryFixture(clientSigningKey),
							{ typ: "JWT" },
						);
					};

					return { config: authConfig, createAssertion, clientPublicKey };
				}

				test("server with private_key_jwt rejects unauthenticated GET on fetch", async (t) => {
					const { config: authConfig } = await setupAuthenticatedServer(["private_key_jwt"]);
					const server = await createAuthorityServer(authConfig);
					const handler = (await server).handler();
					const res = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}${FederationEndpoint.Fetch}?sub=${encodeURIComponent(SERVER_SUB1)}`,
						),
					);
					t.equal(res.status, 405);
				});

				test("authenticated Fetch requires the subject in the form and preserves fixed routing", async (t) => {
					const { config: authConfig, createAssertion } = await setupAuthenticatedServer([
						"private_key_jwt",
					]);
					const endpoint = `${SERVER_AUTHORITY_ID}${FederationEndpoint.Fetch}?version=1`;
					const server = await createAuthorityServer(
						withFederationEntityMetadata(authConfig, {
							federation_fetch_endpoint: endpoint,
						}),
					);
					const handler = (await server).handler();
					const assertion = await createAssertion();
					const request = (url: string, sub?: string) =>
						handler(
							createFederationRequest(url, {
								method: "POST",
								body: new URLSearchParams({
									client_assertion: assertion,
									client_assertion_type: JWT_BEARER_TYPE,
									...(sub ? { sub } : {}),
								}),
							}),
						);
					const query = `${endpoint}&sub=${encodeURIComponent(SERVER_SUB1)}`;
					for (const sub of [undefined, "https://other.example"]) {
						const invalid = await request(query, sub);
						t.equal(invalid.status, 400);
						t.equal(((await invalid.json()) as { error: string }).error, "invalid_request");
					}
					t.equal((await request(endpoint, SERVER_SUB1)).status, 200);
				});

				test("server with private_key_jwt rejects assertions outside endpoint algorithms", async (t) => {
					const { config: authConfig, createAssertion } = await setupAuthenticatedServer([
						"private_key_jwt",
					]);
					const server = await createAuthorityServer(
						withFederationEntityMetadata(authConfig, {
							endpoint_auth_signing_alg_values_supported: ["RS256"],
						}),
					);
					const handler = (await server).handler();
					const assertion = await createAssertion();
					const res = await handler(
						createFederationRequest(`${SERVER_AUTHORITY_ID}${FederationEndpoint.Fetch}`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=${encodeURIComponent(SERVER_SUB1)}&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 401);
					const body = (await res.json()) as Record<string, string>;
					t.equal(body.error, FederationErrorCode.InvalidClient);
					t.true((body.error_description ?? "").includes("not allowed"));
				});

				test("server authenticated POST resolve sets aud from verified client", async (t) => {
					const fed = await createMockFederation();
					const { config: authConfig, createAssertion } = await setupAuthenticatedServer([
						"private_key_jwt",
					]);
					const server = await createAuthorityServer({
						...withFederationEntityMetadata(authConfig, {
							federation_resolve_endpoint: `${SERVER_AUTHORITY_ID}${FederationEndpoint.Resolve}`,
							federation_resolve_endpoint_auth_methods: ["private_key_jwt"],
						}),
						options: fed.options,
						trustAnchors: fed.trustAnchors,
					});
					const handler = (await server).handler();
					const assertion = await createAssertion();
					const res = await handler(
						createFederationRequest(`${SERVER_AUTHORITY_ID}${FederationEndpoint.Resolve}`, {
							method: "POST",
							headers: {
								"Content-Type": "application/x-www-form-urlencoded",
								"X-Authenticated-Entity": "https://spoof.example.com",
							},
							body: `sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 200);
					const jwt = await res.text();
					const decoded = decodeEntityStatement(jwt);
					t.true(isOk(decoded));
					if (!isOk(decoded)) return;
					const payload = decoded.value.payload as Record<string, unknown>;
					t.equal(payload.aud, CLIENT_ID);
					const { publishedJwks: jwks } = await authConfig.crypto.keyring.entry("federation");
					t.true(
						(
							await verifyResolveResponse(jwt, jwks, {
								engine: testEngine,
								expectedIssuer: SERVER_AUTHORITY_ID,
								expectedSubject: LEAF_ID,
								expectedAudience: CLIENT_ID,
							})
						).ok,
					);
					t.false(
						(
							await verifyResolveResponse(jwt, jwks, {
								engine: testEngine,
								expectedIssuer: SERVER_AUTHORITY_ID,
								expectedSubject: LEAF_ID,
								expectedAudience: "https://other.example.com",
							})
						).ok,
					);
					t.false(
						(
							await verifyResolveResponse(jwt, jwks, {
								engine: testEngine,
								expectedIssuer: SERVER_AUTHORITY_ID,
								expectedSubject: LEAF_ID,
							})
						).ok,
					);
				});

				test("server with private_key_jwt accepts custom provider with empty client storage", async (t) => {
					const {
						config: authConfig,
						createAssertion,
						clientPublicKey,
					} = await setupAuthenticatedServer(["private_key_jwt"]);
					const storage = memoryStorage({ engine: testEngine });
					await storage.subordinate.register(makeServerRecord(SERVER_SUB1));
					let requestedEntityId: EntityId | undefined;
					const server = await createAuthorityServer({
						...authConfig,
						storage,
						clientKeyProvider: {
							async getClientFederationJwks(entityId) {
								requestedEntityId = entityId;
								return entityId === CLIENT_ID ? { keys: [clientPublicKey] } : undefined;
							},
						},
					});
					const handler = (await server).handler();
					const assertion = await createAssertion();
					const res = await handler(
						createFederationRequest(`${SERVER_AUTHORITY_ID}${FederationEndpoint.Fetch}`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=${encodeURIComponent(SERVER_SUB1)}&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 200);
					t.equal(requestedEntityId, CLIENT_ID);
				});

				test("server with private_key_jwt sanitizes storage-backed lookup failures", async (t) => {
					const { config: authConfig, createAssertion } = await setupAuthenticatedServer([
						"private_key_jwt",
					]);
					const storage = memoryStorage({ engine: testEngine });
					await storage.subordinate.register(makeServerRecord(SERVER_SUB1));
					const originalGet = storage.subordinate.fetch.bind(storage.subordinate);
					storage.subordinate.fetch = async (entityId) => {
						if (entityId === CLIENT_ID) {
							throw new Error("secret storage failure");
						}
						return originalGet(entityId);
					};
					const server = await createAuthorityServer({
						...authConfig,
						storage,
					});
					const handler = (await server).handler();
					const assertion = await createAssertion();
					const res = await handler(
						createFederationRequest(`${SERVER_AUTHORITY_ID}${FederationEndpoint.Fetch}`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=${encodeURIComponent(SERVER_SUB1)}&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(res.status, 500);
					const body = (await res.json()) as Record<string, string>;
					t.equal(body.error, FederationErrorCode.ServerError);
					t.false(body.error_description!.includes("secret storage failure"));
				});

				test("server without auth methods accepts unauthenticated GET", async (t) => {
					await srvSubordinates.register(makeServerRecord(SERVER_SUB1));
					const server = await createAuthorityServer(srvConfig);
					const handler = (await server).handler();
					const res = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}${FederationEndpoint.Fetch}?sub=${encodeURIComponent(SERVER_SUB1)}`,
						),
					);
					t.equal(res.status, 200);
				});

				test("server with ['none', 'private_key_jwt'] accepts both unauthenticated GET and authenticated POST", async (t) => {
					const { config: authConfig, createAssertion } = await setupAuthenticatedServer([
						"none",
						"private_key_jwt",
					]);
					const server = await createAuthorityServer(authConfig);
					const handler = (await server).handler();
					const getRes = await handler(
						new Request(
							`${SERVER_AUTHORITY_ID}${FederationEndpoint.Fetch}?sub=${encodeURIComponent(SERVER_SUB1)}`,
						),
					);
					t.equal(getRes.status, 200);
					const assertion = await createAssertion();
					const postRes = await handler(
						createFederationRequest(`${SERVER_AUTHORITY_ID}${FederationEndpoint.Fetch}`, {
							method: "POST",
							headers: { "Content-Type": "application/x-www-form-urlencoded" },
							body: `sub=${encodeURIComponent(SERVER_SUB1)}&client_assertion=${encodeURIComponent(assertion)}&client_assertion_type=${encodeURIComponent(JWT_BEARER_TYPE)}`,
						}),
					);
					t.equal(postRes.status, 200);
				});
			});
		});
	}

	// ── integration ──────────────────────────────────────────────────
	{
		const INT_AUTHORITY_ID = entityId("https://ta.example.com");
		const INT_INTERMEDIATE_ID = entityId("https://intermediate.example.com");
		const INT_LEAF_OP = entityId("https://op.example.com");
		const INT_LEAF_RP = entityId("https://rp.example.com");
		const INT_MARK_TYPE = "https://trust.example.com/certified";

		module("authority / integration", (hooks) => {
			let intStorage: ReturnType<typeof memoryStorage>;
			let intKeyProvider: FixtureCrypto;
			let intSubordinates: SubordinateStore;
			let intTrustMarks: TrustMarkStore;
			let intServer: Awaited<ReturnType<typeof createAuthorityServer>>;

			hooks.beforeEach(async () => {
				intStorage = memoryStorage({ engine: testEngine, trustMarks: true });
				intSubordinates = intStorage.subordinate;
				intTrustMarks = intStorage.trustMark as TrustMarkStore;

				const { privateKey, publicKey } = await generateSigningKey("ES256");
				const signingKey = { ...privateKey, kid: "ta-key-1" };
				intKeyProvider = new FixtureCrypto(createFederationSigningKey(signingKey));

				const config: AuthorityConfig = {
					entityId: INT_AUTHORITY_ID,
					metadata: {
						federation_entity: {
							organization_name: "Test Trust Anchor",
							federation_fetch_endpoint: `${INT_AUTHORITY_ID}${FederationEndpoint.Fetch}`,
							federation_list_endpoint: `${INT_AUTHORITY_ID}${FederationEndpoint.List}`,
							federation_trust_mark_status_endpoint: `${INT_AUTHORITY_ID}${FederationEndpoint.TrustMarkStatus}`,
							federation_trust_mark_list_endpoint: `${INT_AUTHORITY_ID}${FederationEndpoint.TrustMarkList}`,
							federation_trust_mark_endpoint: `${INT_AUTHORITY_ID}${FederationEndpoint.TrustMark}`,
							federation_historical_keys_endpoint: `${INT_AUTHORITY_ID}${FederationEndpoint.HistoricalKeys}`,
						},
					},
					storage: intStorage,
					crypto: intKeyProvider,
					trustMarkIssuers: { [INT_MARK_TYPE]: [INT_AUTHORITY_ID] },
					trustMarkDelegations: {
						[INT_MARK_TYPE]: await signTrustMarkDelegation({
							issuer: INT_AUTHORITY_ID,
							subject: INT_AUTHORITY_ID,
							trustMarkType: INT_MARK_TYPE,
							signer: new SigningEntryFixture({ ...privateKey, kid: "trust-owner-key-1" }),
						}),
					},
					trustMarkOwners: {
						[INT_MARK_TYPE]: {
							sub: INT_AUTHORITY_ID,
							jwks: { keys: [{ ...publicKey, kid: "trust-owner-key-1" }] },
						},
					},
				};

				intServer = await createAuthorityServer(config);
			});

			module("Entity Configuration lifecycle", () => {
				test("fetches EC via programmatic API and HTTP handler", async (t) => {
					const ecJwt = await (await intServer).getEntityConfiguration();
					const decoded = decodeEntityStatement(ecJwt);
					t.true(isOk(decoded));
					if (!isOk(decoded)) return;
					t.equal(decoded.value.payload.iss, INT_AUTHORITY_ID);
					t.equal(decoded.value.payload.sub, INT_AUTHORITY_ID);
					const payload = decoded.value.payload as Record<string, unknown>;
					t.ok(payload.metadata);
					t.ok(payload.jwks);
					t.deepEqual(payload.trust_mark_issuers, { [INT_MARK_TYPE]: [INT_AUTHORITY_ID] });
					t.ok(payload.trust_mark_owners);
					const httpHandler = (await intServer).handler();
					const httpRes = await httpHandler(
						new Request(`${INT_AUTHORITY_ID}${WELL_KNOWN_OPENID_FEDERATION}`),
					);
					t.equal(httpRes.status, 200);
					const keySet = await intKeyProvider.keyring.entry("federation");
					const verifyResult = await verifyEntityStatement(ecJwt, keySet.publishedJwks, {
						engine: testEngine,
					});
					t.true(isOk(verifyResult));
				});

				test("EC includes authority_hints for intermediates", async (t) => {
					const { privateKey: intKey } = await generateSigningKey("ES256");
					const intIntKeyProvider = new FixtureCrypto(
						createFederationSigningKey({ ...intKey, kid: "int-key-1" }),
					);

					const intIntServer = await createAuthorityServer({
						entityId: INT_INTERMEDIATE_ID,
						metadata: {
							federation_entity: {
								federation_fetch_endpoint: `${INT_INTERMEDIATE_ID}${FederationEndpoint.Fetch}`,
								federation_list_endpoint: `${INT_INTERMEDIATE_ID}${FederationEndpoint.List}`,
							},
						},
						storage: memoryStorage({ engine: testEngine }),
						crypto: intIntKeyProvider,
						authorityHints: [INT_AUTHORITY_ID],
					});

					const ecJwt = await (await intIntServer).getEntityConfiguration();
					const decoded = decodeEntityStatement(ecJwt);
					t.true(isOk(decoded));
					if (!isOk(decoded)) return;
					const payload = decoded.value.payload as Record<string, unknown>;
					t.deepEqual(payload.authority_hints, [INT_AUTHORITY_ID]);
				});
			});

			module("Subordinate management lifecycle", () => {
				test("adds subordinates, lists them, and fetches statements", async (t) => {
					const opRecord: SubordinateRecord = {
						entityId: INT_LEAF_OP,
						jwks: { keys: [testPublicJwk("op-key-1")] },
						metadata: { openid_provider: { issuer: INT_LEAF_OP } },
						entityTypes: [EntityType.OpenIDProvider],
						sourceEndpoint: `${INT_LEAF_OP}${FederationEndpoint.Fetch}`,
						createdAt: Date.now(),
						updatedAt: Date.now(),
					};
					const rpRecord: SubordinateRecord = {
						entityId: INT_LEAF_RP,
						jwks: { keys: [testPublicJwk("rp-key-1")] },
						metadata: { openid_relying_party: { client_name: "Test RP" } },
						entityTypes: [EntityType.OpenIDRelyingParty],
						createdAt: Date.now(),
						updatedAt: Date.now(),
					};
					await intSubordinates.register(opRecord);
					await intSubordinates.register(rpRecord);

					const allSubs = await (await intServer).listSubordinates();
					t.equal(allSubs.length, 2);
					t.true(allSubs.includes(INT_LEAF_OP));
					t.true(allSubs.includes(INT_LEAF_RP));

					const opOnly = await (await intServer).listSubordinates({
						entityTypes: [EntityType.OpenIDProvider],
					});
					t.deepEqual(opOnly, [INT_LEAF_OP]);

					const ssJwt = await (await intServer).getSubordinateStatement(INT_LEAF_OP);
					const decoded = decodeEntityStatement(ssJwt);
					t.true(isOk(decoded));
					if (!isOk(decoded)) return;
					t.equal(decoded.value.payload.iss, INT_AUTHORITY_ID);
					t.equal(decoded.value.payload.sub, INT_LEAF_OP);
					const payload = decoded.value.payload as Record<string, unknown>;
					t.equal(payload.source_endpoint, `${INT_LEAF_OP}${FederationEndpoint.Fetch}`);
					t.ok(payload.metadata);
				});

				test("fetches subordinate via HTTP handler", async (t) => {
					await intSubordinates.register({
						entityId: INT_LEAF_OP,
						jwks: { keys: [testPublicJwk("op-key-1")] },
						createdAt: Date.now(),
						updatedAt: Date.now(),
					});
					const httpHandler = (await intServer).handler();
					const res = await httpHandler(
						new Request(
							`${INT_AUTHORITY_ID}${FederationEndpoint.Fetch}?sub=${encodeURIComponent(INT_LEAF_OP)}`,
						),
					);
					t.equal(res.status, 200);
					t.equal(res.headers.get("Content-Type"), "application/entity-statement+jwt");
				});
			});

			module("Trust Mark lifecycle", () => {
				test("issues, lists, checks status, and revokes trust marks", async (t) => {
					const tmJwt = await (await intServer).issueTrustMark(INT_LEAF_OP, INT_MARK_TYPE);
					t.ok(tmJwt);
					const decoded = decodeEntityStatement(tmJwt);
					t.true(isOk(decoded));
					if (!isOk(decoded)) return;
					const payload = decoded.value.payload as Record<string, unknown>;
					t.equal(payload.iss, INT_AUTHORITY_ID);
					t.equal(payload.sub, INT_LEAF_OP);
					t.equal(payload.trust_mark_type, INT_MARK_TYPE);
					const entities = await (await intServer).listTrustMarkedEntities(INT_MARK_TYPE);
					t.true(entities.includes(INT_LEAF_OP));
					const status = await (await intServer).getTrustMarkStatus(tmJwt);
					t.equal(status.status, "active");
					await intTrustMarks.revoke(INT_MARK_TYPE, INT_LEAF_OP, Math.floor(Date.now() / 1000));
					const statusAfterRevoke = await (await intServer).getTrustMarkStatus(tmJwt);
					t.equal(statusAfterRevoke.status, "revoked");
					const entitiesAfterRevoke = await (await intServer).listTrustMarkedEntities(
						INT_MARK_TYPE,
					);
					t.false(entitiesAfterRevoke.includes(INT_LEAF_OP));
				});
			});

			module("Key rotation lifecycle", () => {
				test("rotates key and verifies historical keys", async (t) => {
					const activeKeysBefore = await intKeyProvider.keyring.entry("federation");
					t.equal(activeKeysBefore.publishedJwks.keys.length, 1);
					const { privateKey: newKey } = await generateSigningKey("ES256");
					const newSigningKey = createFederationSigningKey({ ...newKey, kid: "ta-key-2" });
					await intKeyProvider.keyring.publish("federation", fixtureSigner(newSigningKey));
					await intKeyProvider.keyring.activate("federation", "ta-key-2");
					await intKeyProvider.keyring.retire("federation", "ta-key-1");
					const signing = await intKeyProvider.keyring.entry("federation");
					t.equal(signing.signer.publicJwk.kid, "ta-key-2");
					t.equal(signing.publishedJwks.keys.length, 1);
					const historicalJwt = await (await intServer).getHistoricalKeys();
					const decoded = decodeEntityStatement(historicalJwt);
					t.true(isOk(decoded));
					if (!isOk(decoded)) return;
					const payload = decoded.value.payload as Record<string, unknown>;
					const keys = payload.keys as Array<Record<string, unknown>>;
					t.equal(keys.length, 1);
					const oldKey = keys.find((k) => k.kid === "ta-key-1");
					t.ok(oldKey);
					const ecAfterRotation = await (await intServer).getEntityConfiguration();
					const ecDecoded = decodeEntityStatement(ecAfterRotation);
					t.true(isOk(ecDecoded));
					if (!isOk(ecDecoded)) return;
					const ecPayload = ecDecoded.value.payload as Record<string, unknown>;
					const ecJwks = ecPayload.jwks as { keys: Array<Record<string, unknown>> };
					t.equal(ecJwks.keys.length, 1);
					const verifyResult = await verifyEntityStatement(ecAfterRotation, signing.publishedJwks, {
						engine: testEngine,
					});
					t.true(isOk(verifyResult));
				});
			});

			module("HTTP routing coverage", () => {
				test("all endpoints respond with security headers", async (t) => {
					const httpHandler = (await intServer).handler();
					const endpoints = [
						WELL_KNOWN_OPENID_FEDERATION,
						`${FederationEndpoint.List}`,
						`${FederationEndpoint.HistoricalKeys}`,
					];
					for (const endpoint of endpoints) {
						const res = await httpHandler(new Request(`${INT_AUTHORITY_ID}${endpoint}`));
						t.equal(res.headers.get("Cache-Control"), "no-store");
						t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
						t.ok(res.headers.get("Strict-Transport-Security"));
					}
				});

				test("404 for unknown paths", async (t) => {
					const httpHandler = (await intServer).handler();
					const res = await httpHandler(new Request(`${INT_AUTHORITY_ID}/nonexistent`));
					t.equal(res.status, 404);
					const body = (await res.json()) as { error: string };
					t.equal(body.error, "not_found");
				});
			});
		});
	}
};
