import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	entityId,
	JwtTyp,
	MediaType,
	signEntityStatement,
	verifyEntityStatement,
	WELL_KNOWN_OPENID_FEDERATION,
} from "../../../../packages/core/src/index.js";
import { Leaf } from "../../../../packages/leaf/src/index.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	fixtureHostConfig,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { createLeafConfig, mockFn } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("leaf / federation endpoint publication", () => {
		test("warns once for a Resolve endpoint served by the application and accepts a role route", async (t) => {
			const { config } = await createLeafConfig();
			const endpoint = "https://resolve.example/resolve";
			const warn = mockFn<[string]>();
			const supplied = {
				...config,
				metadata: {
					federation_entity: {
						federation_resolve_endpoint: endpoint,
						federation_resolve_endpoint_auth_methods: ["private_key_jwt"],
					},
				},
				options: { logger: { debug() {}, info() {}, warn, error() {} } },
			};
			const external = await Leaf.create(supplied);
			const ec = decodeEntityStatement(await external.getEntityConfiguration());
			t.true(ec.ok);
			if (ec.ok) {
				t.equal(
					ec.value.payload.metadata?.federation_entity?.federation_resolve_endpoint,
					endpoint,
				);
				t.deepEqual(
					ec.value.payload.metadata?.federation_entity?.federation_resolve_endpoint_auth_methods,
					["private_key_jwt"],
				);
			}
			t.equal((await external.handleRequest(new Request(endpoint))).status, 404);
			t.equal(warn.callCount(), 1);
			t.true(warn.lastCall()[0].includes("Resolve endpoint without a local handler"));
			const withRoute = await Leaf.create({
				...supplied,
				roles: [
					{
						type: "example_role",
						metadata: {},
						routes: new Map([["/resolve", async () => new Response(null, { status: 204 })]]),
					},
				],
			});
			t.equal(
				(await withRoute.handleRequest(new Request(endpoint, { method: "POST" }))).status,
				204,
			);
			t.equal(warn.callCount(), 1);
		});

		test("rejects endpoint auth metadata without its endpoint", async (t) => {
			const { config } = await createLeafConfig();
			for (const name of [
				"resolve",
				"collection",
				"trust_mark",
				"trust_mark_status",
				"trust_mark_list",
				"historical_keys",
			]) {
				await t.rejects(
					Leaf.create({
						...config,
						metadata: {
							federation_entity: {
								[`federation_${name}_endpoint_auth_methods`]: ["private_key_jwt"],
							},
						},
					}),
					new RegExp(`requires federation_${name}_endpoint`),
				);
			}
		});

		test("validates federation endpoint metadata after role publication callbacks", async (t) => {
			const { config } = await createLeafConfig();
			const endpoint = `${config.entityId}/resolve`;
			let publication: Record<string, unknown> = {};
			const build = () =>
				Leaf.create({
					...config,
					resolver: {},
					roles: [
						{
							type: "federation_entity",
							metadata: { federation_resolve_endpoint: endpoint },
							publicationMetadata: async () => publication,
						},
					],
				});
			publication = { federation_fetch_endpoint: `${config.entityId}/fetch` };
			await t.rejects(build(), /MUST NOT publish federation_fetch_endpoint/);
			publication = {};
			const leaf = await build();
			publication = { federation_collection_endpoint_auth_methods: ["none"] };
			await t.rejects(leaf.getEntityConfiguration(), /requires federation_collection_endpoint/);
			publication = { federation_subordinate_events_endpoint: `${config.entityId}/events` };
			await t.rejects(
				leaf.getEntityConfiguration(),
				/cannot publish federation_subordinate_events_endpoint/,
			);
			publication = { federation_collection_endpoint: `${config.entityId}/collection` };
			await t.rejects(leaf.getEntityConfiguration(), /Collection URL must match the managed route/);
			publication = { federation_resolve_endpoint: `${endpoint}?tenant=elsewhere` };
			await t.rejects(leaf.getEntityConfiguration(), /Resolve URL must match the managed route/);
			publication = { federation_resolve_endpoint_auth_methods: ["private_key_jwt"] };
			await t.rejects(
				leaf.getEntityConfiguration(),
				/Resolve authentication must match the managed route/,
			);
			publication = {};
			t.true(decodeEntityStatement(await leaf.getEntityConfiguration()).ok);
		});

		test("rejects credential parameters in a managed Resolve URL", async (t) => {
			const { config } = await createLeafConfig();
			await t.rejects(
				Leaf.create({
					...config,
					resolver: {},
					metadata: {
						federation_entity: {
							federation_resolve_endpoint: `${config.entityId}/resolve?client_assertion_type=fixture`,
						},
					},
				}),
				/Resolve endpoint query must not contain credential parameters/,
			);
		});
	});

	module("leaf / supplied discovery and managed marks", () => {
		test("supplied-chain discovery uses configured anchors and permits per-call overrides without fetching", async (t) => {
			const f = await createMockFederation();
			const { config } = await createLeafConfig({
				trustAnchors: f.trustAnchors,
				options: {
					...f.options,
					maxTotalFetches: 0,
					httpClient: async () => {
						throw new Error("supplied evidence must not fetch");
					},
				},
			});
			const leaf = await Leaf.create(fixtureHostConfig(config));
			const chain = [f.opEcJwt, f.taSubStatementForOp, f.taEcJwt];
			const discovered = await leaf.discoverEntityFromChain(OP_ID, chain);
			t.true(discovered.ok, JSON.stringify(discovered));
			if (discovered.ok) {
				t.equal(discovered.value.entityId, OP_ID);
				t.equal(discovered.value.trustChain.trustAnchorId, TA_ID);
			}
			t.false((await leaf.discoverEntityFromChain(OP_ID, chain, { trustAnchors: new Map() })).ok);
			const unconfigured = await Leaf.create(
				fixtureHostConfig({ ...config, trustAnchors: undefined }),
			);
			t.false((await unconfigured.discoverEntityFromChain(OP_ID, chain)).ok);
			t.true(
				(await unconfigured.discoverEntityFromChain(OP_ID, chain, { trustAnchors: f.trustAnchors }))
					.ok,
			);
		});

		test("fetching a mark validates issuer trust and holder binding before publishing", async (t) => {
			const clock = { now: () => 1000 };
			const { config, publicKey } = await createLeafConfig({ options: { clock } });
			const leaf = await Leaf.create(fixtureHostConfig(config));
			const issuer = "https://accreditor.example";
			const type = "urn:example:accreditation";
			const key = await generateSigningKey("ES256");
			const signer = new SigningEntryFixture(key.privateKey);
			const jwks = { keys: [key.publicKey] };
			const ec = await signEntityStatement(
				{
					iss: issuer,
					sub: issuer,
					iat: 1000,
					exp: 2000,
					jwks,
					trust_mark_issuers: { [type]: [issuer] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${issuer}/fetch`,
							federation_list_endpoint: `${issuer}/list`,
							federation_trust_mark_endpoint: `${issuer}/marks`,
						},
					},
				},
				signer,
				{ typ: JwtTyp.EntityStatement },
			);
			const jwt = await CorePublic.signTrustMark({
				issuer,
				subject: leaf.entityId,
				trustMarkType: type,
				signer,
				clock,
				ttlSeconds: 100,
			});
			const wrongHolder = await CorePublic.signTrustMark({
				issuer,
				subject: "https://other.example",
				trustMarkType: type,
				signer,
				clock,
				ttlSeconds: 100,
			});
			let mode = "valid";
			const input = {
				issuer,
				trustMarkType: type,
				trustAnchors: CorePublic.createTrustAnchorSet([{ entityId: issuer, jwks }]),
				options: {
					clock,
					httpClient: async (url: Parameters<CorePublic.HttpClient>[0]) => {
						const target = new URL(String(url));
						if (target.pathname === WELL_KNOWN_OPENID_FEDERATION)
							return new Response(ec, { headers: { "content-type": MediaType.EntityStatement } });
						t.equal(target.pathname, "/marks");
						t.equal(target.searchParams.get("sub"), leaf.entityId);
						t.equal(target.searchParams.get("trust_mark_type"), type);
						return new Response(mode === "wrong-holder" ? wrongHolder : jwt, {
							status: mode === "unavailable" ? 503 : 200,
							headers: { "content-type": MediaType.TrustMark },
						});
					},
				},
			};
			await leaf.fetchAndAttachTrustMark(input);
			t.deepEqual(leaf.getTrustMarks(), [{ trust_mark_type: type, trust_mark: jwt }]);
			const published = await leaf.getEntityConfiguration();
			const checked = await verifyEntityStatement(
				published,
				{ keys: [publicKey] },
				{ engine: testEngine, clock },
			);
			t.true(checked.ok);
			if (checked.ok) t.deepEqual(checked.value.payload.trust_marks, leaf.getTrustMarks());
			for (mode of ["unavailable", "wrong-holder"]) {
				await t.rejects(leaf.fetchAndAttachTrustMark(input));
				t.equal(
					await leaf.getEntityConfiguration(),
					published,
					"failed retrieval preserves publication",
				);
				t.equal(leaf.getTrustMarks().length, 1);
			}
		});

		test("managed issuance lists eligible records and uses replaced owner delegations", async (t) => {
			const clock = { now: () => 1000 };
			const { config, publicKey } = await createLeafConfig({ options: { clock } });
			const owner = "https://owner.example";
			const ownerKey = await generateSigningKey("ES256");
			const type = "urn:example:accreditation";
			const subject = "https://member.example";
			const leaf = await Leaf.create(
				fixtureHostConfig({
					...config,
					storage: memoryStorage({ trustMarks: true }),
					trustMarkIssuer: {
						issuerEvidence: [
							{
								kind: "out-of-band",
								issuer: String(config.entityId),
								allowedTrustMarkTypes: [type],
								keys: { keys: [publicKey] },
								trustMarkOwners: { [type]: { sub: owner, jwks: { keys: [ownerKey.publicKey] } } },
							},
						],
					},
				}),
			);
			const delegate = (ttlSeconds: number) =>
				CorePublic.signTrustMarkDelegation({
					issuer: owner,
					subject: leaf.entityId,
					trustMarkType: type,
					signer: new SigningEntryFixture(ownerKey.privateKey),
					clock,
					ttlSeconds,
				});
			await t.rejects(leaf.issueTrustMark(subject, type), /delegation/i);
			const first = await delegate(100);
			const delegations = { [type]: first };
			await leaf.setTrustMarkDelegations(delegations);
			delegations[type] = "caller mutation";
			const jwt = await leaf.issueTrustMark(subject, type);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (decoded.ok) t.equal(decoded.value.payload.delegation, first);
			const records = await leaf.listTrustMarksForSubject(subject);
			t.equal(records.length, 1);
			t.equal(records[0]?.jwt, jwt);
			records.pop();
			t.equal((await leaf.listTrustMarksForSubject(subject)).length, 1);
			t.deepEqual(await leaf.listTrustMarkedEntities(type), [subject]);
			t.deepEqual(await leaf.listTrustMarkedEntities(type, "https://other.example"), []);
			await t.rejects(
				leaf.setTrustMarkDelegations({ [type]: 42 } as unknown as Record<string, string>),
				/Invalid Trust Mark delegations/,
			);
			const preserved = decodeEntityStatement(
				await leaf.issueTrustMark(subject, type, { renewal: "renew" }),
			);
			t.true(preserved.ok);
			if (preserved.ok) t.equal(preserved.value.payload.delegation, first);
			const replacement = await delegate(200);
			await leaf.setTrustMarkDelegations({ [type]: replacement });
			const renewed = decodeEntityStatement(
				await leaf.issueTrustMark(subject, type, { renewal: "renew" }),
			);
			t.true(renewed.ok);
			if (renewed.ok) t.equal(renewed.value.payload.delegation, replacement);
			await leaf.revokeTrustMark(type, subject);
			t.deepEqual(await leaf.listTrustMarksForSubject(subject), []);
			t.deepEqual(await leaf.listTrustMarkedEntities(type), []);
			const disabled = await Leaf.create(fixtureHostConfig(config));
			await t.rejects(disabled.listTrustMarksForSubject(subject), /not configured/);
			await t.rejects(disabled.listTrustMarkedEntities(type), /not configured/);
			await t.rejects(disabled.setTrustMarkDelegations({}), /not configured/);
		});
	});
	module("leaf / configurable trust establishment", () => {
		test("Leaf Collection matches its advertised routing query for GET and POST", async (t) => {
			const { config } = await createLeafConfig({
				metadata: {
					federation_entity: { federation_collection_endpoint: `${LEAF_ID}/collect?version=1` },
				},
				storage: memoryStorage({ collections: true }),
				collection: { trustAnchors: new Map() },
			});
			const leaf = await Leaf.create(fixtureHostConfig(config));
			for (const method of ["GET", "POST"]) {
				for (const [query, expected] of [
					["", 404],
					["?version=2", 404],
					["?version=1", 200],
				] as const) {
					const result = await leaf.handleRequest(
						createFederationRequest(`${LEAF_ID}/collect${query}`, {
							method,
							...(method === "POST" ? { body: new URLSearchParams() } : {}),
						}),
					);
					t.equal(result.status, expected);
					await result.body?.cancel();
				}
			}
		});

		test("authenticated Leaf Resolve validates the form and caches equivalent fixed anchor lists", async (t) => {
			const f = await createMockFederation();
			const client = await generateSigningKey("ES256");
			const endpoint = `${LEAF_ID}/resolve?tenant=academic&trust_anchor=${encodeURIComponent(TA_ID)}`;
			let keyLookups = 0;
			const { config } = await createLeafConfig({
				metadata: {
					federation_entity: {
						federation_resolve_endpoint: endpoint,
						federation_resolve_endpoint_auth_methods: ["none", "private_key_jwt"],
					},
				},
				storage: memoryStorage({}),
				trustAnchors: f.trustAnchors,
				options: { httpClient: f.httpClient },
				resolver: {
					authentication: {
						methods: ["none", "private_key_jwt"],
						getClientFederationJwks: async () => {
							keyLookups++;
							return { keys: [client.publicKey] };
						},
					},
				},
			});
			const leaf = await Leaf.create(fixtureHostConfig(config));
			const form = new URLSearchParams({
				client_assertion_type: CorePublic.JWT_BEARER_CLIENT_ASSERTION_TYPE,
				client_assertion: await CorePublic.createClientAssertion(
					entityId(OP_ID),
					entityId(LEAF_ID),
					new SigningEntryFixture(client.privateKey),
					{ engine: testEngine },
				),
			});
			const url = `${endpoint}&sub=${encodeURIComponent(OP_ID)}`;
			const missing = await leaf.handleRequest(
				createFederationRequest(url, { method: "POST", body: form }),
			);
			t.equal(missing.status, 400);
			t.equal(((await missing.json()) as { error: string }).error, "invalid_request");
			form.set("sub", OP_ID);
			form.set("trust_anchor", "https://wrong-anchor.example");
			const conflict = await leaf.handleRequest(
				createFederationRequest(url, { method: "POST", body: form }),
			);
			t.equal(conflict.status, 400);
			await conflict.body?.cancel();
			t.equal(keyLookups, 0);
			form.set("trust_anchor", TA_ID);
			form.append("trust_anchor", TA_ID);
			const matched = await leaf.handleRequest(
				createFederationRequest(url, { method: "POST", body: form }),
			);
			t.equal(matched.status, 200);
			const result = decodeEntityStatement(await matched.text());
			t.true(result.ok);
			if (result.ok) t.equal(result.value.payload.aud, OP_ID);
			t.equal(keyLookups, 1);
			t.equal((await leaf.handleRequest(new Request(url))).status, 404);
			await leaf.resolver?.primeAnonymousResolve({ subject: OP_ID, trustAnchor: TA_ID });
			const cached = await leaf.handleRequest(new Request(url));
			t.equal(cached.status, 200);
			const decoded = decodeEntityStatement(await cached.text());
			t.true(decoded.ok);
			if (decoded.ok) t.strictEqual(decoded.value.payload.aud, undefined);
		});

		test("Leaf hosts Resolve independently and forwards selection defaults", async (t) => {
			const f = await createMockFederation();
			let calls = 0;
			const { config } = await createLeafConfig({
				metadata: {
					federation_entity: { federation_resolve_endpoint: `${LEAF_ID}/resolve?tenant=academic` },
				},
				trustAnchors: f.trustAnchors,
				options: {
					httpClient: f.httpClient,
					chainSelection: (chains) => {
						calls++;
						return chains[0]!;
					},
				},
				resolver: { requireAuthForFreshResolution: false },
			});
			const leaf = await Leaf.create(fixtureHostConfig(config));
			const assessment = await leaf.assessEntity(OP_ID);
			t.true(assessment.ok, JSON.stringify(assessment));
			t.ok(calls > 0);
			calls = 0;
			const discovered = await leaf.discoverEntity(OP_ID, {
				chainSelection: (chains) => chains[0]!,
			});
			t.true(discovered.ok);
			t.strictEqual(calls, 0, "per-call selection overrides host defaults");
			const response = await leaf.handleRequest(
				new Request(
					`${LEAF_ID}/resolve?tenant=academic&sub=${encodeURIComponent(OP_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.strictEqual(response.status, 200, await response.clone().text());
			t.strictEqual(
				(await leaf.handleRequest(new Request(`${LEAF_ID}/resolve?tenant=other`))).status,
				404,
				"fixed route selectors are enforced",
			);
			const ec = decodeEntityStatement(await leaf.getEntityConfiguration());
			t.true(ec.ok);
			if (ec.ok)
				t.strictEqual(
					ec.value.payload.metadata?.federation_entity?.federation_fetch_endpoint,
					undefined,
				);
			const collision = {
				...config,
				metadata: {
					federation_entity: {
						federation_resolve_endpoint: `${LEAF_ID}/.well-known/openid-federation`,
					},
				},
			};
			await t.rejects((async () => await Leaf.create(fixtureHostConfig(collision)))(), /conflicts/);
			await t.rejects(
				(async () =>
					await Leaf.create(
						fixtureHostConfig({
							...config,
							storage: memoryStorage(),
							metadata: {
								federation_entity: {
									federation_resolve_endpoint: `${LEAF_ID}/resolve`,
									federation_resolve_endpoint_auth_methods: ["private_key_jwt"],
									endpoint_auth_signing_alg_values_supported: ["ES256"],
								},
							},
							resolver: {
								authentication: {
									methods: ["private_key_jwt"],
									allowedAlgorithms: ["RS256"],
									getClientFederationJwks: async () => ({ keys: [f.leafPublicKey] }),
								},
							},
						}),
					))(),
				/Resolve endpoint advertises unsupported private_key_jwt algorithms/,
				"published signing algorithms cannot be bypassed by service configuration",
			);
		});
	});
};
