import { createFederationRequest } from "@oidfed/core";
import { encodeBase64url } from "@oidfed/crypto";
import type QUnit from "qunit";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	entityId,
	err,
	InternalErrorCode,
	JwtTyp,
	MediaType,
	ok,
	signEntityStatement,
} from "../../../../packages/core/src/index.js";
import { Leaf } from "../../../../packages/leaf/src/index.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	fixtureCryptoFromRead,
	fixtureHostConfig,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { createLeafConfig } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("leaf / critical extension publication", () => {
		test("only approved AKP members reach a published Entity Configuration", async (t) => {
			const { config } = await createLeafConfig();
			const key = {
				kty: "AKP",
				alg: "ML-DSA-44",
				pub: encodeBase64url(new Uint8Array(1312)),
				kid: "test",
			};
			const create = (extra: Record<string, string>) =>
				Leaf.create(
					fixtureHostConfig({
						...config,
						metadata: {
							openid_relying_party: {
								...config.metadata?.openid_relying_party,
								jwks: { keys: [{ ...key, ...extra }] },
							},
						},
					}),
				);
			const leaf = await create({});
			const result = decodeEntityStatement(await leaf.getEntityConfiguration());
			t.true(result.ok);
			if (result.ok)
				t.deepEqual(result.value.payload.metadata?.openid_relying_party?.jwks, { keys: [key] });
			await t.rejects(create({ seed: "unapproved-marker" }), /approved public fields/);
			await t.rejects(create({ priv: "private-marker" }), /public JWK/);
		});

		test("configured extensions are detached and survive EC refresh", async (t) => {
			const additionalClaims = { x_rules: { versions: [1] } };
			const crit = ["x_rules"];
			const { config } = await createLeafConfig({ additionalClaims, crit });
			const leaf = await Leaf.create(fixtureHostConfig(config));
			additionalClaims.x_rules.versions.push(2);
			crit.push("absent");
			for (const jwt of [
				await leaf.getEntityConfiguration(),
				await leaf.refreshEntityConfiguration(),
			]) {
				const result = decodeEntityStatement(jwt);
				t.true(result.ok);
				if (result.ok) {
					t.deepEqual(result.value.payload.x_rules, { versions: [1] });
					t.deepEqual(result.value.payload.crit, ["x_rules"]);
				}
			}
			for (const patch of [
				{ additionalClaims: { iss: "override" } },
				{ crit: ["missing"] },
				{ crit: [] },
			]) {
				await t.rejects(
					(async () =>
						await Leaf.create(
							fixtureHostConfig({ ...config, additionalClaims: {}, crit: undefined, ...patch }),
						))(),
					/reserved|crit/,
				);
			}
		});
	});
	module("leaf / configuration route boundaries", () => {
		test("role routes cannot replace discovery or another role", async (t) => {
			const { config } = await createLeafConfig({ entityId: "https://leaf.example/tenant" });
			const role = (path: string): CorePublic.EntityRole => ({
				type: "example_protocol",
				metadata: {},
				routes: new Map([[path, async () => new Response("role")]]),
			});
			for (const path of [
				"/tenant/.well-known/openid-federation",
				"https://leaf.example/tenant/.well-known/openid-federation",
			])
				await t.rejects(
					(async () => await Leaf.create(fixtureHostConfig({ ...config, roles: [role(path)] })))(),
					/Role route.*conflicts/,
				);
			await t.rejects(
				(async () =>
					await Leaf.create(
						fixtureHostConfig({
							...config,
							roles: [role("/register"), role("https://leaf.example/register")],
						}),
					))(),
				/Role route.*conflicts/,
			);
			const leaf = await Leaf.create(
				fixtureHostConfig({ ...config, roles: [role("/tenant//register")] }),
			);
			t.equal(
				await (
					await leaf.handleRequest(new Request("https://leaf.example/tenant//register"))
				).text(),
				"role",
			);
			t.equal(
				(
					await leaf.handleRequest(
						new Request("https://leaf.example/tenant/.well-known/openid-federation", {
							method: "POST",
						}),
					)
				).status,
				405,
			);
		});
		test("published leaf identity stays consistent across roles, claims and discovery", async (t) => {
			const { config } = await createLeafConfig();
			for (const prefix of ["https://leaf.example", "https://leaf.example:8443/tenant%2Fname"])
				for (const trailing of [0, 1, 2, 3]) {
					const raw = prefix + "/".repeat(trailing);
					let roleId: string | undefined;
					const leaf = await Leaf.create(
						fixtureHostConfig({
							...config,
							entityId: raw,
							roles: [
								{
									type: "example_protocol",
									metadata: {},
									initialize: (context) => {
										roleId = context.entityId;
									},
								},
							],
						}),
					);
					t.equal(leaf.entityId, raw);
					t.equal(roleId, raw);
					const result = await CorePublic.fetchEntityConfiguration(leaf.entityId, {
						engine: testEngine,
						httpClient: async (input) => leaf.handleRequest(new Request(String(input))),
					});
					t.true(result.ok, raw);
					if (result.ok) {
						const ec = decodeEntityStatement(result.value);
						t.true(ec.ok && ec.value.payload.iss === raw && ec.value.payload.sub === raw);
					}
				}
		});
	});
	module("leaf / managed Trust Mark lifecycle", () => {
		test("anonymous Trust Mark Status checks configured selectors and keeps locale in the URL", async (t) => {
			const { config } = await createLeafConfig();
			const endpoint = `${config.entityId}/status?locale=en&campus=north&campus=west&region=central`;
			let calls = 0;
			const leaf = await Leaf.create(
				fixtureHostConfig({
					...config,
					metadata: { federation_entity: { federation_trust_mark_status_endpoint: endpoint } },
					storage: memoryStorage({ trustMarks: true }),
					trustMarkIssuer: {
						authentication: { operationParameterNames: ["region"] },
						trustMarkRequestExtensions: {
							campus: (values) => {
								calls++;
								t.deepEqual(values, ["north", "west"]);
								return ok(undefined);
							},
						},
					},
				}),
			);
			const mark = await leaf.issueTrustMark(entityId("https://member.example"), "type");
			for (const [campuses, regions, expected] of [
				[[], ["central"], 400],
				[["west", "north"], ["central"], 400],
				[["north", "west"], [], 400],
				[["north", "west"], ["central"], 200],
			] as const) {
				const form = new URLSearchParams({ trust_mark: mark });
				for (const campus of campuses) form.append("campus", campus);
				for (const region of regions) form.append("region", region);
				const result = await leaf.handleRequest(
					createFederationRequest(endpoint, { method: "POST", body: form }),
				);
				t.equal(result.status, expected);
				await result.body?.cancel();
			}
			const jwks = (await config.crypto.keyring.entry("federation")).publishedJwks;
			const client = await CorePublic.fetchTrustMarkStatus(endpoint, mark, jwks, {
				expectedIssuer: config.entityId,
				engine: testEngine,
				additionalParameters: { campus: ["north", "west"], region: "central" },
				httpClient: (input, init) => {
					t.equal(String(input), endpoint);
					t.false(new URLSearchParams(String(init?.body)).has("locale"));
					return leaf.handleRequest(createFederationRequest(input, init));
				},
			});
			t.true(client.ok);
			t.equal(calls, 2);
		});

		test("Trust Mark endpoints enforce advertised and locally restricted authentication algorithms", async (t) => {
			const { config } = await createLeafConfig();
			const issuer = String(config.entityId),
				subject = entityId("https://member.example"),
				type = "type";
			const client = await generateSigningKey("ES256"),
				signer = new SigningEntryFixture(client.privateKey);
			for (const advertised of [["RS256"], ["RS256", "ES256"], undefined]) {
				const leaf = await Leaf.create(
					fixtureHostConfig({
						...config,
						metadata: {
							federation_entity: {
								federation_trust_mark_endpoint: `${issuer}/marks`,
								federation_trust_mark_endpoint_auth_methods: ["private_key_jwt"],
								federation_trust_mark_status_endpoint: `${issuer}/status`,
								federation_trust_mark_status_endpoint_auth_methods: ["private_key_jwt"],
								federation_trust_mark_list_endpoint: `${issuer}/list`,
								federation_trust_mark_list_endpoint_auth_methods: ["private_key_jwt"],
								...(advertised ? { endpoint_auth_signing_alg_values_supported: advertised } : {}),
							},
						},
						storage: memoryStorage({ trustMarks: true }),
						trustMarkIssuer: {
							authentication: {
								getClientFederationJwks: async () => ({ keys: [client.publicKey] }),
							},
						},
					}),
				);
				const jwt = await leaf.issueTrustMark(subject, type);
				const options = {
					httpClient: async (input: string | URL | Request, init?: RequestInit) =>
						leaf.handleRequest(createFederationRequest(input, init)),
					authentication: {
						method: "private_key_jwt" as const,
						audience: issuer,
						clientId: subject,
						signer,
					},
				};
				const fetched = await CorePublic.fetchTrustMark(
					`${issuer}/marks`,
					{ sub: subject, trustMarkType: type },
					{ ...options, engine: testEngine },
				);
				const listed = await CorePublic.fetchTrustMarkList(
					`${issuer}/list`,
					{ trustMarkType: type },
					{ ...options, engine: testEngine },
				);
				const keys = await config.crypto.keyring.entry("federation");
				const status = await CorePublic.fetchTrustMarkStatus(
					`${issuer}/status`,
					jwt,
					keys.publishedJwks,
					{ engine: testEngine, ...options, expectedIssuer: issuer },
				);
				for (const result of [fetched, listed, status])
					t.equal(result.ok, advertised?.includes("ES256") ?? true);
			}
			const build = async (allowedAlgorithms: readonly string[], advertisedAlgorithms: string[]) =>
				await Leaf.create(
					fixtureHostConfig({
						...config,
						metadata: {
							federation_entity: {
								federation_trust_mark_endpoint: `${issuer}/marks`,
								federation_trust_mark_endpoint_auth_methods: ["private_key_jwt"],
								endpoint_auth_signing_alg_values_supported: advertisedAlgorithms,
							},
						},
						storage: memoryStorage({ trustMarks: true }),
						trustMarkIssuer: {
							authentication: {
								allowedAlgorithms,
								getClientFederationJwks: async () => ({ keys: [client.publicKey] }),
							},
						},
					}),
				);
			await t.rejects(build(["PS256"], ["ES256", "RS256"]), /advertises unsupported/);
			await t.rejects(build(["RS256"], ["ES256", "RS256"]), /advertises unsupported/);
			const restricted = build(["RS256"], ["RS256"]);
			await (await restricted).issueTrustMark(subject, type);
			const response = await CorePublic.fetchTrustMark(
				`${issuer}/marks`,
				{ sub: subject, trustMarkType: type },
				{
					engine: testEngine,
					httpClient: async (input, init) =>
						(await restricted).handleRequest(createFederationRequest(input, init)),
					authentication: {
						method: "private_key_jwt",
						audience: issuer,
						clientId: subject,
						signer,
					},
				},
			);
			t.false(response.ok, "the local restriction is not broadened by metadata");
		});

		test("Leaf hosts issuer endpoints and authenticated retrieval without authority endpoints", async (t) => {
			const { config, publicKey } = await createLeafConfig();
			const issuer = String(config.entityId),
				subject = entityId("https://member.example"),
				type = "type";
			const leaf = await Leaf.create(
				fixtureHostConfig({
					...config,
					metadata: {
						federation_entity: {
							federation_trust_mark_endpoint: `${issuer}/marks`,
							federation_trust_mark_endpoint_auth_methods: ["example-auth"],
							federation_trust_mark_list_endpoint: `${issuer}/mark-list`,
							federation_trust_mark_status_endpoint: `${issuer}/mark-status`,
						},
					},
					storage: memoryStorage({ trustMarks: true }),
					trustMarkIssuer: {
						authentication: {
							extensions: {
								methods: {
									"example-auth": {
										parameters: ["proof"],
										authenticate: (input) =>
											input.parameters.proof?.[0] === "valid"
												? ok({ entityId: "https://caller.example" })
												: err({ code: "invalid_client", description: "invalid" }),
									},
								},
							},
						},
					},
				}),
			);
			const jwt = await leaf.issueTrustMark(subject, type, { noExpiry: true });
			const httpClient: CorePublic.HttpClient = async (url, init) =>
				leaf.handleRequest(createFederationRequest(url, init));
			const missing = await CorePublic.fetchTrustMark(
				`${issuer}/marks`,
				{ sub: subject, trustMarkType: type },
				{ engine: testEngine, httpClient },
			);
			t.false(missing.ok);
			const fetched = await CorePublic.fetchTrustMark(
				`${issuer}/marks`,
				{ sub: subject, trustMarkType: type },
				{
					engine: testEngine,
					httpClient,
					authentication: {
						method: "example-auth",
						audience: issuer,
						prepare: async () => ({ parameters: { proof: "valid" } }),
					},
				},
			);
			t.true(fetched.ok);
			if (fetched.ok) t.equal(fetched.value, jwt);
			const listed = await CorePublic.fetchTrustMarkList(
				`${issuer}/mark-list`,
				{ trustMarkType: type },
				{ engine: testEngine, httpClient },
			);
			t.true(listed.ok);
			if (listed.ok) t.deepEqual(listed.value, [subject]);
			const checked = await CorePublic.fetchTrustMarkStatus(
				`${issuer}/mark-status`,
				jwt,
				{ keys: [publicKey] },
				{ engine: testEngine, expectedIssuer: issuer, httpClient },
			);
			t.true(checked.ok);
			if (checked.ok) t.equal(checked.value.status, "active");
			await leaf.revokeTrustMark(type, subject);
			const revoked = await CorePublic.fetchTrustMarkStatus(
				`${issuer}/mark-status`,
				jwt,
				{ keys: [publicKey] },
				{ engine: testEngine, expectedIssuer: issuer, httpClient },
			);
			t.true(revoked.ok);
			if (revoked.ok) t.equal(revoked.value.status, "revoked");
			const ec = decodeEntityStatement(await leaf.getEntityConfiguration());
			t.true(ec.ok);
			if (ec.ok) {
				t.strictEqual(
					ec.value.payload.metadata?.federation_entity?.federation_fetch_endpoint,
					undefined,
				);
				t.strictEqual(
					ec.value.payload.metadata?.federation_entity?.federation_list_endpoint,
					undefined,
				);
			}
		});

		test("Trust Mark route selectors preserve exact extension ordering", async (t) => {
			const { config } = await createLeafConfig();
			const leaf = await Leaf.create(
				fixtureHostConfig({
					...config,
					metadata: {
						federation_entity: {
							federation_trust_mark_list_endpoint: `${config.entityId}/mark-list?extension=a&extension=b`,
						},
					},
					storage: memoryStorage({ trustMarks: true }),
					trustMarkIssuer: {},
				}),
			);
			const type = "urn:example:mark";
			for (const [query, expected] of [
				["extension=a&extension=b", 200],
				["extension=b&extension=a", 404],
				["extension=a&extension=b&extension=a", 404],
			] as const) {
				const response = await leaf.handleRequest(
					new Request(
						`${config.entityId}/mark-list?${query}&trust_mark_type=${encodeURIComponent(type)}`,
					),
				);
				t.equal(response.status, expected);
				await response.body?.cancel();
			}
		});
		test("holder attachment is validated, detached, deduplicated and rolls back when publication fails", async (t) => {
			const { config } = await createLeafConfig();
			let fail = false;
			const leaf = await Leaf.create(
				fixtureHostConfig({
					...config,
					crypto: fixtureCryptoFromRead(async () => {
						if (fail) throw new Error("signer unavailable");
						return config.crypto.keyring.entry("federation");
					}),
				}),
			);
			const key = await generateSigningKey("ES256"),
				issuer = "https://accreditor.example",
				type = "type";
			const issuerEvidence = {
				kind: "out-of-band" as const,
				issuer,
				allowedTrustMarkTypes: [type],
				keys: { keys: [key.publicKey] },
			};
			const jwt = await CorePublic.signTrustMark({
				issuer,
				subject: leaf.entityId,
				trustMarkType: type,
				signer: new SigningEntryFixture(key.privateKey),
			});
			const before = await leaf.getEntityConfiguration();
			fail = true;
			await t.rejects(
				leaf.attachTrustMark(jwt, {
					issuerEvidence,
					expectedTrustMarkType: type,
				}),
			);
			t.deepEqual(leaf.getTrustMarks(), []);
			t.equal(await leaf.getEntityConfiguration(), before);
			fail = false;
			await leaf.attachTrustMark(jwt, {
				issuerEvidence,
				expectedTrustMarkType: type,
				offline: true,
			});
			await leaf.attachTrustMark(jwt, {
				issuerEvidence,
				expectedTrustMarkType: type,
				offline: true,
			});
			t.equal(leaf.getTrustMarks().length, 1);
			leaf.getTrustMarks().pop();
			t.equal(leaf.getTrustMarks().length, 1);
			const updated = await leaf.getEntityConfiguration();
			fail = true;
			await t.rejects(leaf.removeTrustMark({ jwt }));
			t.equal(leaf.getTrustMarks().length, 1);
			t.equal(await leaf.getEntityConfiguration(), updated);
			fail = false;
			await leaf.removeTrustMark({ issuer, trustMarkType: type });
			t.deepEqual(leaf.getTrustMarks(), []);
		});
	});

	module("leaf / custom constraints", () => {
		test("discovery applies host-supplied constraint checks", async (t) => {
			const f = await createMockFederation();
			const decoded = decodeEntityStatement(f.taSubStatementForOp);
			if (!decoded.ok) throw Error("fixture");
			const ss = await signEntityStatement(
				{ ...decoded.value.payload, constraints: { custom: true } },
				new SigningEntryFixture(f.taSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const httpClient: typeof f.httpClient = async (input, init) => {
				const url = new URL(String(input));
				return url.origin === TA_ID && url.searchParams.get("sub") === OP_ID
					? new Response(ss, { headers: { "content-type": MediaType.EntityStatement } })
					: f.httpClient(input, init);
			};
			for (const accepted of [true, false]) {
				let calls = 0;
				const result = await CorePublic.discoverEntity(OP_ID, f.trustAnchors, {
					...f.options,
					httpClient,
					customConstraintChecks: [
						{
							name: "custom",
							check() {
								calls++;
								return accepted
									? ok(undefined)
									: err({ code: InternalErrorCode.ConstraintViolation, description: "denied" });
							},
						},
					],
				});
				t.equal(result.ok, accepted);
				t.true(calls > 0);
			}
		});
	});

	module("leaf / collection recommendation", () => {
		test("the Resolve recommendation follows successful composed publication and appears once", async (t) => {
			for (const resolve of [false, true])
				for (const throughRole of [false, true]) {
					const { config } = await createLeafConfig();
					const messages: string[] = [];
					let failing = false;
					const metadata = {
						federation_collection_endpoint: `${LEAF_ID}/collect`,
						...(resolve ? { federation_resolve_endpoint: `${LEAF_ID}/resolve` } : {}),
					};
					const leaf = await Leaf.create(
						fixtureHostConfig({
							...config,
							collection: { trustAnchors: new Map() },
							storage: memoryStorage({ collections: true }),
							metadata: {
								...config.metadata,
								...(!throughRole ? { federation_entity: metadata } : {}),
							},
							...(throughRole ? { roles: [{ type: "federation_entity", metadata }] } : {}),
							crypto: fixtureCryptoFromRead(async () => {
								if (failing) throw new Error("signing failed");
								return config.crypto.keyring.entry("federation");
							}),
							options: {
								logger: {
									debug() {},
									warn() {},
									error() {},
									info: (message) => {
										messages.push(message);
										throw new Error("Logger failed");
									},
								},
							},
						}),
					);
					failing = true;
					t.deepEqual(messages, []);
					await t.rejects(leaf.getEntityConfiguration());
					t.deepEqual(messages, []);
					failing = false;
					await leaf.getEntityConfiguration();
					await leaf.refreshEntityConfiguration();
					t.equal(
						messages.filter((message) => message.includes("SHOULD also publish")).length,
						resolve ? 0 : 1,
					);
				}
		});
	});
};
