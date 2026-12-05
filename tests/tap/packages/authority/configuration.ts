import type { SubordinateRecord, SubordinateRecordUpdate, SubordinateStore } from "@oidfed/core";
import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import type { HandlerContext } from "../../../../packages/authority/src/endpoints/context.js";
import { createExtendedListHandler } from "../../../../packages/authority/src/endpoints/extended-list.js";
import { createFetchHandler } from "../../../../packages/authority/src/endpoints/fetch.js";
import {
	type AuthorityConfig,
	Intermediate,
	type IntermediateConfig,
	TrustAnchor,
} from "../../../../packages/authority/src/index.js";
import { createSubordinateLifecycle } from "../../../../packages/authority/src/subordinate-lifecycle.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	type FederationStorage,
	type HttpClient,
	JwtTyp,
	MediaType,
	signEntityStatement,
} from "../../../../packages/core/src/index.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import {
	createAuthorityServer,
	createFederationSigningKey,
	createResolveHandler,
	createTestContext,
	ENTITY_ID,
} from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("authority / configuration route boundaries", () => {
		async function config(id = "https://authority.example/tenant"): Promise<AuthorityConfig> {
			const key = await generateSigningKey("ES256");
			return {
				entityId: id,
				crypto: new FixtureCrypto(createFederationSigningKey(key.privateKey)),
				storage: memoryStorage({
					engine: testEngine,
					trustMarks: true,
					subordinateEvents: true,
				}),
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: "https://authority.example/fetch?tenant=academic",
						federation_list_endpoint: "https://authority.example/list",
					},
				},
			};
		}
		const handler = async () => new Response("role");
		const role = (path: string): CorePublic.EntityRole => ({
			type: "example_protocol",
			metadata: {},
			routes: new Map([[path, handler]]),
		});
		test("role routes cannot replace discovery, built-in endpoints or another role", async (t) => {
			const base = await config();
			for (const Host of [TrustAnchor, Intermediate]) {
				const make = async (overrides: Partial<AuthorityConfig> = {}) => {
					const config = { ...base, metadata: structuredClone(base.metadata), ...overrides };
					return Host === Intermediate
						? Intermediate.create(
								fixtureHostConfig({ ...config, authorityHints: [TA_ID] }) as IntermediateConfig,
							)
						: TrustAnchor.create(fixtureHostConfig(config));
				};
				for (const path of [
					"/tenant/.well-known/openid-federation",
					"https://authority.example/tenant/.well-known/openid-federation",
					"/fetch",
					"/list",
				])
					await t.rejects(
						(() => make({ roles: [role(path)] }))(),
						/conflict/,
						`${Host.name}: ${path}`,
					);
				await t.rejects(
					(() =>
						make({ roles: [role("/register"), role("https://authority.example/register")] }))(),
					/conflict/,
				);
				for (const field of [
					"extended_list",
					"historical_keys",
					"trust_mark_status",
					"trust_mark_list",
					"trust_mark",
					"resolve",
					"subordinate_events",
					"collection",
				] as const) {
					const endpoint = `https://authority.example/${field}?tenant=academic`;
					await t.rejects(
						(() =>
							make({
								metadata: {
									federation_entity: {
										...base.metadata.federation_entity,
										[`federation_${field}_endpoint`]: endpoint,
									},
								},
								...(field === "collection"
									? {
											collection: { trustAnchors: new Map() },
											storage: memoryStorage({ collections: true }),
										}
									: {}),
								roles: [role(`/${field}`)],
							}))(),
						/Role route.*conflicts/,
						`${Host.name}: ${field}`,
					);
				}
				// The reserved path comes from composed metadata, not just the original config.
				await t.rejects(
					(() =>
						make({
							roles: [
								{
									type: "federation_entity",
									metadata: { federation_fetch_endpoint: "https://authority.example/composed" },
								},
								role("/composed"),
							],
						}))(),
					/Role route.*conflicts/,
				);
				const host = make({ roles: [role("/tenant//register")] });
				t.equal(
					await (
						await (
							await host
						).handleRequest(new Request("https://authority.example/tenant//register"))
					).text(),
					"role",
				);
				t.equal(
					(
						await (
							await host
						).handleRequest(
							new Request("https://authority.example/tenant/.well-known/openid-federation", {
								method: "POST",
							}),
						)
					).status,
					405,
				);
			}
		});
		test("published authority identity stays consistent across roles, claims and discovery", async (t) => {
			const base = await config();
			for (const prefix of [
				"https://authority.example",
				"https://authority.example:8443/tenant%2Fname",
			])
				for (const trailing of [0, 1, 2, 3]) {
					const raw = prefix + "/".repeat(trailing);
					for (const Host of [TrustAnchor, Intermediate]) {
						let roleId: string | undefined;
						let initialized = 0;
						const config = fixtureHostConfig({
							...base,
							entityId: raw,
							metadata: structuredClone(base.metadata),
							roles: [
								{
									type: "example_protocol",
									metadata: {},
									initialize: (context: CorePublic.EntityContext) => {
										roleId = context.entityId;
										initialized++;
									},
								},
							],
						});
						const host =
							Host === Intermediate
								? await Intermediate.create({
										...config,
										authorityHints: [TA_ID],
									} as IntermediateConfig)
								: await TrustAnchor.create(config);
						t.equal(host.entityId, raw);
						t.equal(initialized, 1, "roles initialize once");
						t.strictEqual(host.constructor, Host);
						t.true(host instanceof Host);
						t.false(host instanceof (Host === TrustAnchor ? Intermediate : TrustAnchor));
						for (const name of [
							"assessEntity",
							"discoverEntity",
							"discoverEntityFromChain",
							"sanitizeSubordinateMetadata",
						])
							t.false(Object.hasOwn(Host, name), `${Host.name} leaves ${name} in Core`);
						t.equal(roleId, raw);
						const ec = decodeEntityStatement(await host.getEntityConfiguration());
						t.true(ec.ok);
						if (ec.ok) {
							t.equal(ec.value.payload.iss, raw);
							t.equal(ec.value.payload.sub, raw);
						}
						const result = await CorePublic.fetchEntityConfiguration(host.entityId, {
							engine: testEngine,
							httpClient: async (input) => host.handleRequest(new Request(String(input))),
						});
						t.true(result.ok, `${Host.name}: ${raw}`);
					}
				}
		});
	});
	module("authority / Resolve Trust Mark policy", () => {
		const c = CorePublic;
		async function fixture() {
			const issuer = "https://issuer.example",
				subject = "https://holder.example",
				type = "type",
				external = "https://external.example";
			const key = await generateSigningKey("ES256"),
				leaf = await generateSigningKey("ES256"),
				ext = await generateSigningKey("ES256");
			const provider = FixtureCrypto.fromJWK(key.privateKey),
				clock = { now: () => 1000 };
			const anchors = c.createTrustAnchorSet([
				{ entityId: issuer, jwks: { keys: [key.publicKey] } },
			]);
			let holderEc = "",
				status = "active",
				statusCalls = 0;
			const storage = memoryStorage({
				engine: testEngine,
				trustMarks: true,
				clock,
			});
			const metadata = {
				federation_entity: {
					federation_fetch_endpoint: `${issuer}/fetch`,
					federation_list_endpoint: `${issuer}/list`,
					federation_resolve_endpoint: `${issuer}/resolve`,
					federation_trust_mark_status_endpoint: `${issuer}/status`,
				},
			};
			let anchor: TrustAnchor;
			let externalJwt = "";
			const httpClient: CorePublic.HttpClient = async (input, init) => {
				const request = createFederationRequest(input, init);
				if (request.url === `${subject}/.well-known/openid-federation`)
					return new Response(holderEc, {
						headers: { "content-type": c.MediaType.EntityStatement },
					});
				if (request.url === `${external}/status`) {
					statusCalls++;
					return new Response(
						await c.signEntityStatement(
							{ iss: external, iat: 1000, trust_mark: externalJwt, status },
							new SigningEntryFixture(ext.privateKey),
							{ typ: c.JwtTyp.TrustMarkStatusResponse },
						),
						{ headers: { "content-type": c.MediaType.TrustMarkStatusResponse } },
					);
				}
				return anchor.handleRequest(request);
			};
			anchor = await TrustAnchor.create(
				fixtureHostConfig({
					entityId: issuer,
					crypto: provider,
					storage,
					trustAnchors: anchors,
					metadata,
					options: { clock, httpClient },
					trustMarkIssuers: { [type]: [issuer, external] },
					trustMarkStatusPolicy: () => ({ status }),
				}),
			);
			await anchor.registerSubordinate({
				entityId: c.entityId(subject),
				jwks: { keys: [leaf.publicKey] },
			});
			await anchor.registerSubordinate({
				entityId: c.entityId(external),
				jwks: { keys: [ext.publicKey] },
			});
			const local = await anchor.issueTrustMark(subject, type);
			externalJwt = await c.signTrustMark({
				issuer: external,
				subject,
				trustMarkType: type,
				signer: new SigningEntryFixture(ext.privateKey),
				clock,
				ttlSeconds: 200,
			});
			const externalEc = await c.signEntityStatement(
				{
					iss: external,
					sub: external,
					iat: 900,
					exp: 5000,
					jwks: { keys: [ext.publicKey] },
					authority_hints: [issuer],
					metadata: {
						federation_entity: { federation_trust_mark_status_endpoint: `${external}/status` },
					},
				},
				new SigningEntryFixture(ext.privateKey),
			);
			const proof = await c.establishTrustMarkIssuerTrust({
				issuer: external,
				trustMarkType: type,
				trustAnchors: anchors,
				trustChain: [
					externalEc,
					await anchor.getSubordinateStatement(c.entityId(external)),
					await anchor.getEntityConfiguration(),
				],
				options: { engine: testEngine, clock, offline: true },
			});
			if (!proof.ok) throw Error(proof.error.description);
			const publish = async (jwt: string) => {
				holderEc = await c.signEntityStatement(
					{
						iss: subject,
						sub: subject,
						iat: 900,
						exp: 5000,
						jwks: { keys: [leaf.publicKey] },
						authority_hints: [issuer],
						metadata: { federation_entity: {} },
						trust_marks: [{ trust_mark_type: type, trust_mark: jwt }],
					},
					new SigningEntryFixture(leaf.privateKey),
				);
			};
			const resolve = async (issuerEvidence?: CorePublic.TrustMarkIssuerContext[]) => {
				const root = c.decodeEntityStatement(await anchor.getEntityConfiguration());
				if (!root.ok) throw Error(root.error.description);
				const ctx: HandlerContext = {
					...(root.value.payload.trust_mark_owners
						? {
								trustMarkOwners: root.value.payload.trust_mark_owners,
							}
						: {}),
					entityId: c.entityId(issuer),
					crypto: provider,
					storage: {
						...storage,
						capabilities: storage.capabilities.filter((cap) => cap !== "cache"),
						cache: undefined,
					},
					trustAnchors: anchors,
					clientKeyProvider: { getClientFederationJwks: async () => undefined },
					metadata,
					trustMarkStatusPolicy: () => ({ status }),
					options: {
						clock,
						httpClient,
						...(issuerEvidence
							? { engine: testEngine, trustMarkVerification: { issuerEvidence } }
							: { engine: testEngine }),
					},
				};
				const response = await createResolveHandler(ctx)(
					new Request(
						issuer +
							"/resolve?sub=" +
							encodeURIComponent(subject) +
							"&trust_anchor=" +
							encodeURIComponent(issuer),
					),
					true,
				);
				if (response.status !== 200) throw Error(await response.text());
				const decoded = c.decodeEntityStatement(await response.text());
				if (!decoded.ok) throw Error(decoded.error.description);
				return decoded.value.payload;
			};
			return {
				issuer,
				subject,
				external,
				type,
				key,
				anchor,
				proof: proof.value,
				local,
				externalJwt,
				publish,
				resolve,
				statusCalls: () => statusCalls,
				setStatus: (value: string) => {
					status = value;
				},
			};
		}
		test("local Resolve includes active marks and excludes custom suspended status", async (t) => {
			const f = await fixture();
			await f.publish(f.local);
			t.equal((await f.resolve()).trust_marks?.length, 1);
			f.setStatus("suspended");
			t.equal((await f.anchor.getTrustMarkStatus(f.local)).status, "suspended");
			t.strictEqual((await f.resolve()).trust_marks, undefined);
		});
		test("external issuer evidence supplies status keys and endpoints without entering the holder chain", async (t) => {
			const f = await fixture();
			await f.publish(f.externalJwt);
			const payload = await f.resolve([f.proof]);
			t.equal(payload.trust_marks?.length, 1);
			t.equal(f.statusCalls(), 1);
			t.equal(payload.exp, 1200);
			f.setStatus("revoked");
			t.strictEqual((await f.resolve([f.proof])).trust_marks, undefined);
		});
		test("out-of-band evidence cannot bypass selected-anchor authorization or delegation", async (t) => {
			const f = await fixture();
			await f.publish(f.local);
			const context: CorePublic.TrustMarkIssuerContext = {
				kind: "out-of-band",
				issuer: f.issuer,
				allowedTrustMarkTypes: [f.type],
				keys: { keys: [f.key.publicKey] },
			};
			await f.anchor.setTrustMarkIssuers({ [f.type]: [f.external] });
			t.strictEqual((await f.resolve([context])).trust_marks, undefined);
			await f.anchor.setTrustMarkIssuers({});
			t.strictEqual((await f.resolve([context])).trust_marks, undefined);
			await f.anchor.setTrustMarkIssuers({ [f.type]: [] });
			t.equal((await f.resolve([context])).trust_marks?.length, 1, "open issuer list still works");
			await f.anchor.setTrustMarkOwners({
				[f.type]: { sub: f.issuer, jwks: { keys: [f.key.publicKey] } },
			});
			t.strictEqual(
				(await f.resolve([context])).trust_marks,
				undefined,
				"selected owner requires delegation",
			);
			const delegation = await f.anchor.issueTrustMarkDelegation(f.issuer, f.type);
			await f.anchor.setTrustMarkDelegations({ [f.type]: delegation });
			const delegated = await f.anchor.issueTrustMark(f.subject, f.type, { renewal: "renew" });
			await f.publish(delegated);
			t.equal(
				(
					await f.resolve([
						{
							...context,
							trustMarkOwners: { [f.type]: { sub: f.issuer, jwks: { keys: [f.key.publicKey] } } },
						},
					])
				).trust_marks?.length,
				1,
				"valid selected-owner delegation is accepted",
			);
		});
	});

	module("authority / critical extension publication", () => {
		test("both authority hosts detach their own EC extensions at construction", async (t) => {
			const f = await createTestContext();
			for (const intermediate of [false, true]) {
				const additionalClaims = { x_authority: { versions: [1] } };
				const crit = ["x_authority"];
				const config: AuthorityConfig = {
					entityId: f.ctx.entityId,
					crypto: f.crypto,
					storage: f.storage,
					metadata: f.ctx.metadata,
					additionalClaims,
					crit,
					...(intermediate ? { authorityHints: ["https://superior.example"] } : {}),
				};
				const authority = await createAuthorityServer(config);
				additionalClaims.x_authority.versions.push(2);
				crit.push("missing");
				const result = decodeEntityStatement(await (await authority).getEntityConfiguration());
				t.true(result.ok);
				if (result.ok) {
					t.deepEqual(result.value.payload.x_authority, { versions: [1] });
					t.deepEqual(result.value.payload.crit, ["x_authority"]);
				}
				await t.rejects(
					(async () => await createAuthorityServer({ ...config, additionalClaims: { exp: 1 } }))(),
					/reserved/,
				);
				await t.rejects(
					(async () => await createAuthorityServer({ ...config, crit: [] }))(),
					/crit/,
				);
			}
		});
		test("subordinate extensions survive registration, updates, Fetch and Extended Listing", async (t) => {
			const f = await createTestContext();
			const authority = await TrustAnchor.create(
				fixtureHostConfig({
					entityId: f.ctx.entityId,
					crypto: f.crypto,
					storage: f.storage,
					metadata: f.ctx.metadata,
				}),
			);
			const additionalClaims = { x_rules: { versions: [1] } };
			await authority.registerSubordinate({
				entityId: LEAF_ID,
				jwks: { keys: [f.publicKey] },
				additionalClaims,
				crit: ["x_rules"],
			});
			additionalClaims.x_rules.versions.push(99);
			const initial = decodeEntityStatement(await authority.getSubordinateStatement(LEAF_ID));
			t.true(initial.ok);
			if (initial.ok) t.deepEqual(initial.value.payload.x_rules, { versions: [1] });
			await t.rejects(
				authority.updateSubordinate(LEAF_ID, { additionalClaims: { x_other: true } }),
				/missing/,
			);
			await t.rejects(
				authority.updateSubordinate(LEAF_ID, { additionalClaims: { iss: "override" } }),
				/reserved/,
			);
			await authority.updateSubordinate(LEAF_ID, {
				additionalClaims: { x_rules: { versions: [2] } },
			});
			const listing = await authority.listSubordinatesExtended({
				claims: ["crit", "subordinate_statement"],
			});
			t.true(listing.ok);
			if (listing.ok) {
				const row = listing.value.immediate_subordinate_entities[0]!;
				t.deepEqual(row.crit, ["x_rules"]);
				const statement = decodeEntityStatement(row.subordinate_statement as string);
				t.true(statement.ok);
				if (statement.ok) t.deepEqual(statement.value.payload.x_rules, { versions: [2] });
			}
			await authority.updateSubordinate(LEAF_ID, { additionalClaims: {}, crit: undefined });
			const cleared = decodeEntityStatement(await authority.getSubordinateStatement(LEAF_ID));
			t.true(cleared.ok);
			if (cleared.ok) {
				t.false(Object.hasOwn(cleared.value.payload, "crit"));
				t.false(Object.hasOwn(cleared.value.payload, "x_rules"));
			}
		});
	});
	module("authority / subordinate publication validation", () => {
		const invalid = [
			{ metadataPolicyCrit: ["one_of"] },
			{ crit: ["iss"] },
			{ crit: ["missing"] },
			{ additionalClaims: { iss: "override" } },
			{ additionalClaims: { x_rules: undefined }, crit: ["x_rules"] },
			{
				metadataPolicy: {
					openid_relying_party: { client_name: { one_of: ["a"], subset_of: ["a"] } },
				},
			},
			{ metadataPolicy: { openid_relying_party: { client_name: 42 } } },
			{ constraints: { naming_constraints: { excluded: ["https://example.com"] } } },
		];
		test("direct store writes reject invalid declarations and preserve existing records", async (t) => {
			const f = await createTestContext();
			const record: SubordinateRecord = {
				entityId: LEAF_ID,
				jwks: { keys: [f.publicKey] },
				createdAt: 1,
				updatedAt: 1,
			};
			for (const patch of invalid)
				await t.rejects(
					f.storage.subordinate.register({ ...record, ...patch } as SubordinateRecord),
					/Invalid Subordinate Statement/,
				);
			t.strictEqual(await f.storage.subordinate.fetch(LEAF_ID), undefined);
			await f.storage.subordinate.register(record);
			for (const patch of invalid)
				await t.rejects(
					f.storage.subordinate.update(
						LEAF_ID,
						patch as SubordinateRecordUpdate,
						Math.floor(Date.now() / 1000),
					),
					/Invalid Subordinate Statement/,
				);
			t.deepEqual(await f.storage.subordinate.fetch(LEAF_ID), record);
		});
		test("authority lifecycle checks precede custom adapter writes and event creation", async (t) => {
			const f = await createTestContext();
			const backing = memoryStorage({ engine: testEngine, subordinateEvents: true });
			let adds = 0,
				updates = 0;
			const tracked = (repo: SubordinateStore): SubordinateStore => ({
				fetch: (id) => repo.fetch(id),
				list: (filter, options) => repo.list(filter, options),
				remove: (id) => repo.remove(id),
				async register(record) {
					adds++;
					await repo.register(record);
				},
				async update(id, patch, updatedAt) {
					updates++;
					await repo.update(id, patch, updatedAt);
				},
			});
			const storage: FederationStorage & { subordinate: SubordinateStore } = {
				...backing,
				subordinate: tracked(backing.subordinate),
				subordinateEvent: backing.subordinateEvent,
				transaction: (operation) =>
					backing.transaction((tx) =>
						operation({ ...tx, subordinate: tracked(tx.subordinate as SubordinateStore) }),
					),
			};
			const lifecycle = createSubordinateLifecycle({ ...f.ctx, storage });
			const record = { entityId: LEAF_ID, jwks: { keys: [f.publicKey] } };
			for (const patch of invalid)
				await t.rejects(
					lifecycle.registerSubordinate({ ...record, ...patch } as typeof record),
					/Invalid Subordinate Statement/,
				);
			t.equal(adds, 0);
			t.deepEqual(await backing.subordinateEvent!.history(f.ctx.entityId, LEAF_ID), []);
			await lifecycle.registerSubordinate(record);
			const saved = await backing.subordinate.fetch(LEAF_ID);
			for (const patch of invalid)
				await t.rejects(
					lifecycle.updateSubordinate(LEAF_ID, patch as SubordinateRecordUpdate),
					/Invalid Subordinate Statement/,
				);
			t.equal(adds, 1);
			t.equal(updates, 0);
			t.deepEqual(await backing.subordinate.fetch(LEAF_ID), saved);
			t.equal((await backing.subordinateEvent!.history(f.ctx.entityId, LEAF_ID)).length, 1);
		});
		test("legacy records are rejected by signed fetch and selected policy publication", async (t) => {
			const f = await createTestContext();
			for (const patch of invalid.filter((entry) => !entry.constraints)) {
				const record = {
					entityId: LEAF_ID,
					jwks: { keys: [f.publicKey] },
					createdAt: 1,
					updatedAt: 1,
					...patch,
				} as SubordinateRecord;
				const storage: FederationStorage & { subordinate: SubordinateStore } = {
					...f.storage,
					subordinate: {
						fetch: async () => record,
						list: async () => ({ items: [record] }),
						register: async () => {},
						update: async () => {},
						remove: async () => {},
					},
					transaction: f.storage.transaction.bind(f.storage),
				};
				const ctx = { ...f.ctx, storage };
				t.equal(
					(
						await createFetchHandler(ctx)(
							new Request(`${ENTITY_ID}/fetch?sub=${encodeURIComponent(LEAF_ID)}`),
						)
					).status,
					500,
				);
				const claim = patch.metadataPolicy
					? "metadata_policy"
					: patch.crit
						? "crit"
						: "metadata_policy_crit";
				t.equal(
					(await createExtendedListHandler(ctx)(new Request(`${ENTITY_ID}/list?claims=${claim}`)))
						.status,
					500,
				);
			}
		});
		test("legal policies preserve partial metadata and unknown extension constraints", async (t) => {
			const f = await createTestContext();
			const lifecycle = createSubordinateLifecycle(f.ctx);
			await lifecycle.registerSubordinate({
				entityId: LEAF_ID,
				jwks: { keys: [f.publicKey] },
				metadata: { openid_relying_party: {} },
				metadataPolicy: {
					openid_relying_party: {
						client_name: { essential: true, custom_extension: "configured" },
					},
				},
				metadataPolicyCrit: ["custom_extension"],
				constraints: { custom_constraint: { rule: "extension" } },
			});
			const response = await createFetchHandler(f.ctx)(
				new Request(`${ENTITY_ID}/fetch?sub=${encodeURIComponent(LEAF_ID)}`),
			);
			t.equal(response.status, 200);
			const decoded = decodeEntityStatement(await response.text());
			t.true(decoded.ok);
			if (decoded.ok) {
				t.deepEqual(decoded.value.payload.metadata_policy_crit, ["custom_extension"]);
				t.deepEqual(decoded.value.payload.constraints, {
					custom_constraint: { rule: "extension" },
				});
			}
		});
		test("resolve endpoint forwards registered custom constraints", async (t) => {
			const f = await createTestContext();
			const fed = await createMockFederation();
			const decoded = decodeEntityStatement(fed.taSubStatementForOp);
			if (!decoded.ok) throw Error("fixture");
			const ss = await signEntityStatement(
				{ ...decoded.value.payload, constraints: { custom: true } },
				new SigningEntryFixture(fed.taSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const httpClient: HttpClient = async (input, init) => {
				const url = new URL(String(input));
				return url.origin === TA_ID && url.searchParams.get("sub") === OP_ID
					? new Response(ss, { headers: { "content-type": MediaType.EntityStatement } })
					: fed.httpClient(input, init);
			};
			for (const accepted of [true, false]) {
				let calls = 0;
				const ctx = {
					...f.ctx,
					trustAnchors: fed.trustAnchors,
					options: {
						...fed.options,
						httpClient,
						customConstraintChecks: [
							{
								name: "custom",
								check() {
									calls++;
									return accepted
										? CorePublic.ok(undefined)
										: CorePublic.err({
												code: CorePublic.InternalErrorCode.ConstraintViolation,
												description: "denied",
											});
								},
							},
						],
					},
				};
				const response = await createResolveHandler(ctx)(
					new Request(
						`${ENTITY_ID}/resolve?sub=${encodeURIComponent(OP_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
					),
				);
				t.equal(response.status, accepted ? 200 : 400);
				t.true(calls > 0);
			}
		});
	});
};
