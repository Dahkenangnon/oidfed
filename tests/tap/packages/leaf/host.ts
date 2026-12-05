import type QUnit from "qunit";
import {
	decodeEntityStatement,
	discoverEntity,
	type EntityId,
	entityId,
	isOk,
	MediaType,
	WELL_KNOWN_OPENID_FEDERATION,
} from "../../../../packages/core/src/index.js";
import { Leaf, type LeafConfig } from "../../../../packages/leaf/src/index.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureCryptoFailureAfterStartup,
	fixtureCryptoFromRead,
	fixtureHostConfig,
	fixtureSigner,
	generateSigningKey,
	instrumentSigningEntry,
	rawFixtureJwt,
	SigningEntryFixture,
} from "../../fixtures/software-crypto.js";
import { createFederationSigningKey, createLeafConfig, mockFn } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// Leaf — handleRequest
	// -------------------------------------------------------------------------
	module("leaf / Leaf / handleRequest", () => {
		test("responds 200 with entity-statement+jwt on /.well-known/openid-federation", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const request = new Request("https://rp.example.com/.well-known/openid-federation");
			const response = await entity.handleRequest(request);
			t.equal(response.status, 200);
			t.equal(response.headers.get("content-type"), "application/entity-statement+jwt");
			const body = await response.text();
			t.equal(body.split(".").length, 3);
		});

		test("serves descriptive federation entity metadata at the well-known endpoint", async (t) => {
			const descriptiveMetadata = {
				organization_name: "Leaf Federation Entity",
				contacts: ["ops@rp.example.com"],
				organization_uri: "https://rp.example.com/about",
			};
			const { config } = await createLeafConfig({
				metadata: {
					federation_entity: descriptiveMetadata,
				},
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			const response = await entity.handleRequest(
				new Request("https://rp.example.com/.well-known/openid-federation"),
			);
			t.equal(response.status, 200);
			t.equal(response.headers.get("content-type"), MediaType.EntityStatement);
			const decoded = decodeEntityStatement(await response.text());
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			t.deepEqual(decoded.value.payload.metadata?.federation_entity, descriptiveMetadata);
		});

		test("merges role metadata without mutating caller metadata", async (t) => {
			const inputMetadata = {
				federation_entity: { organization_name: "Leaf" },
			};
			const role = {
				type: "openid_relying_party",
				metadata: { client_name: "Role RP" },
			};
			const { config } = await createLeafConfig({
				metadata: inputMetadata,
				roles: [role],
			});
			const entity = await Leaf.create(fixtureHostConfig(config));

			t.false(Object.hasOwn(inputMetadata, "openid_relying_party"));
			const jwt = await entity.getEntityConfiguration();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			t.deepEqual(decoded.value.payload.metadata?.federation_entity, {
				organization_name: "Leaf",
			});
			t.deepEqual(decoded.value.payload.metadata?.openid_relying_party, {
				client_name: "Role RP",
			});
		});

		test("serves path-based Entity Identifier at derived well-known path", async (t) => {
			const pathEntityId = entityId("https://rp.example.com/tenant");
			const { config } = await createLeafConfig({ entityId: pathEntityId });
			const entity = await Leaf.create(fixtureHostConfig(config));
			const response = await entity.handleRequest(
				new Request(`${pathEntityId}${WELL_KNOWN_OPENID_FEDERATION}`),
			);
			t.equal(response.status, 200);
			const jwt = await response.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			t.equal(decoded.value.payload.iss, pathEntityId);
			t.equal(decoded.value.payload.sub, pathEntityId);
		});

		test("preserves port and path when serving the well-known endpoint", async (t) => {
			const { config } = await createLeafConfig({
				entityId: "https://rp.example.com:8443/tenant/" as EntityId,
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			t.equal(entity.entityId, "https://rp.example.com:8443/tenant/");
			const response = await entity.handleRequest(
				new Request("https://rp.example.com:8443/tenant/.well-known/openid-federation"),
			);
			t.equal(response.status, 200);
			const decoded = decodeEntityStatement(await response.text());
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			t.equal(decoded.value.payload.iss, "https://rp.example.com:8443/tenant/");
			t.equal(decoded.value.payload.sub, "https://rp.example.com:8443/tenant/");
		});

		test("preserves the identifier and removes the slash from the well-known route", async (t) => {
			const { config } = await createLeafConfig({
				entityId: "https://rp.example.com/tenant/" as EntityId,
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			t.equal(entity.entityId, "https://rp.example.com/tenant/");
			const response = await entity.handleRequest(
				new Request("https://rp.example.com/tenant/.well-known/openid-federation"),
			);
			t.equal(response.status, 200);
			const rootResponse = await entity.handleRequest(
				new Request("https://rp.example.com/.well-known/openid-federation"),
			);
			t.equal(rootResponse.status, 404);
		});

		test("returns 405 for POST to well-known path", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const response = await entity.handleRequest(
				new Request(`${LEAF_ID}${WELL_KNOWN_OPENID_FEDERATION}`, { method: "POST" }),
			);
			t.equal(response.status, 405);
		});

		test("returns 404 for unknown paths", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const response = await entity.handleRequest(new Request(`${LEAF_ID}/unknown-path`));
			t.equal(response.status, 404);
		});

		test("returns 500 when getEntityConfiguration throws", async (t) => {
			const originalError = new Error("signing failure");
			const { config } = await createLeafConfig({
				crypto: await fixtureCryptoFailureAfterStartup(originalError),
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			const response = await entity.handleRequest(
				new Request(`${LEAF_ID}${WELL_KNOWN_OPENID_FEDERATION}`),
			);
			t.equal(response.status, 500);
			const body = (await response.json()) as Record<string, unknown>;
			t.equal(body.error, "server_error");
		});

		test("500 body does NOT contain internal error message (no info leak)", async (t) => {
			const secretMessage = "database password is hunter2";
			const { config } = await createLeafConfig({
				crypto: await fixtureCryptoFailureAfterStartup(new Error(secretMessage)),
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			const response = await entity.handleRequest(
				new Request(`${LEAF_ID}${WELL_KNOWN_OPENID_FEDERATION}`),
			);
			const text = await response.text();
			t.notOk(text.includes(secretMessage), "secret not in response");
		});

		test("logs a safe error message on 500", async (t) => {
			const originalError = new Error("signing failure");
			const errorFn = mockFn<[string, Record<string, unknown>]>();
			const { config } = await createLeafConfig({
				crypto: await fixtureCryptoFailureAfterStartup(originalError),
				options: {
					logger: {
						debug: mockFn(),
						info: mockFn(),
						warn: mockFn(),
						error: errorFn,
					},
				},
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			await entity.handleRequest(new Request(`${LEAF_ID}${WELL_KNOWN_OPENID_FEDERATION}`));
			t.equal(errorFn.callCount(), 1);
			const [msg, ctx] = errorFn.lastCall();
			t.equal(msg, "Failed to serve entity configuration");
			t.equal(ctx, undefined, "error objects are not logged");
		});

		test("404 response has error and error_description fields", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const response = await entity.handleRequest(new Request(`${LEAF_ID}/unknown`));
			const body = (await response.json()) as Record<string, unknown>;
			t.equal(body.error, "not_found");
			t.equal(body.error_description, "Unknown endpoint");
		});

		test("405 response has error field", async (t) => {
			const { config } = await createLeafConfig();
			const entity = await Leaf.create(fixtureHostConfig(config));
			const response = await entity.handleRequest(
				new Request(`${LEAF_ID}${WELL_KNOWN_OPENID_FEDERATION}`, { method: "POST" }),
			);
			const body = (await response.json()) as Record<string, unknown>;
			t.equal(body.error, "method_not_allowed");
		});

		test("500 response has error and error_description fields", async (t) => {
			const { config } = await createLeafConfig({
				crypto: await fixtureCryptoFailureAfterStartup(new Error("fail")),
			});
			const entity = await Leaf.create(fixtureHostConfig(config));
			const response = await entity.handleRequest(
				new Request(`${LEAF_ID}${WELL_KNOWN_OPENID_FEDERATION}`),
			);
			const body = (await response.json()) as Record<string, unknown>;
			t.equal(body.error, "server_error");
			t.equal(body.error_description, "An internal error occurred");
		});
	});

	// -------------------------------------------------------------------------
	// integration
	// -------------------------------------------------------------------------
	module("leaf / integration", () => {
		test("end-to-end: EC generation + handler serving", async (t) => {
			const fed = await createMockFederation();
			const config: LeafConfig = {
				entityId: LEAF_ID,
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
				authorityHints: [TA_ID],
				metadata: {
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/callback"],
						response_types: ["code"],
						client_registration_types: ["automatic"],
					},
				},
			};
			const entity = await Leaf.create(fixtureHostConfig(config));
			const response = await entity.handleRequest(
				new Request(`${LEAF_ID}${WELL_KNOWN_OPENID_FEDERATION}`),
			);
			t.equal(response.status, 200);
			t.equal(response.headers.get("Content-Type"), MediaType.EntityStatement);
			const jwt = await response.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iss, LEAF_ID);
			t.equal(decoded.value.payload.sub, LEAF_ID);
			const p = decoded.value.payload as Record<string, unknown>;
			t.deepEqual(p.authority_hints, [TA_ID]);
		});

		test("end-to-end: discover OP through mock federation", async (t) => {
			const fed = await createMockFederation();
			const config: LeafConfig = {
				entityId: LEAF_ID,
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
				authorityHints: [TA_ID],
				metadata: {
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/callback"],
						response_types: ["code"],
					},
				},
			};
			await Leaf.create(fixtureHostConfig(config));
			const discovery = await discoverEntity(OP_ID, fed.trustAnchors, fed.options);
			t.true(isOk(discovery));
			if (isOk(discovery)) {
				t.equal(discovery.value.entityId, OP_ID);
				t.ok(discovery.value.resolvedMetadata.openid_provider, "openid_provider present");
				t.equal(discovery.value.trustChain.trustAnchorId, TA_ID);
			}
		});

		test("EC caching and refresh cycle", async (t) => {
			const fed = await createMockFederation();
			const config: LeafConfig = {
				entityId: LEAF_ID,
				crypto: new FixtureCrypto(createFederationSigningKey(fed.leafSigningKey)),
				authorityHints: [TA_ID],
				metadata: {
					openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] },
				},
			};
			const entity = await Leaf.create(fixtureHostConfig(config));
			t.true(entity.isEntityConfigurationExpired());
			const ec1 = await entity.getEntityConfiguration();
			t.false(entity.isEntityConfigurationExpired());
			const ec2 = await entity.getEntityConfiguration();
			t.equal(ec1, ec2);
			const ec3 = await entity.refreshEntityConfiguration();
			t.equal(typeof ec3, "string");
			const ec4 = await entity.getEntityConfiguration();
			t.equal(ec4, ec3);
		});
	});
	module("leaf / overlapping configuration refresh", () => {
		test("explicit refresh publishes provider changes through every rollover stage", async (t) => {
			let nowMs = 1000000;
			const original = await generateSigningKey("ES256");
			const next = await generateSigningKey("ES256");
			const provider = FixtureCrypto.fromJWK(original.privateKey, {
				nowMs: () => nowMs,
			});
			const { config } = await createLeafConfig({
				crypto: provider,
				options: { clock: { now: () => Math.floor(nowMs / 1000) } },
			});
			const leaf = await Leaf.create(fixtureHostConfig(config));
			let cached = await leaf.getEntityConfiguration();
			await provider.keyring.publish(
				"federation",
				fixtureSigner(createFederationSigningKey(next.privateKey)),
			);
			t.equal(await leaf.getEntityConfiguration(), cached);
			cached = await leaf.refreshEntityConfiguration();
			let decoded = decodeEntityStatement(cached);
			t.true(decoded.ok);
			if (decoded.ok) {
				t.equal(decoded.value.header.kid, original.publicKey.kid);
				t.equal(decoded.value.payload.jwks?.keys.length, 2);
			}
			await provider.keyring.activate("federation", next.privateKey.kid!);
			t.equal(await leaf.getEntityConfiguration(), cached);
			cached = await leaf.refreshEntityConfiguration();
			decoded = decodeEntityStatement(cached);
			t.true(decoded.ok);
			if (decoded.ok) {
				t.equal(decoded.value.header.kid, next.publicKey.kid);
				t.equal(decoded.value.payload.jwks?.keys.length, 2);
			}
			nowMs += 1000;
			await provider.keyring.retire("federation", original.privateKey.kid!);
			t.equal(await leaf.getEntityConfiguration(), cached);
			decoded = decodeEntityStatement(await leaf.refreshEntityConfiguration());
			t.true(decoded.ok);
			if (decoded.ok)
				t.deepEqual(
					decoded.value.payload.jwks?.keys.map((key) => key.kid),
					[next.publicKey.kid],
				);
		});

		test("an older build cannot overwrite the refreshed configuration", async (t) => {
			const { config } = await createLeafConfig();
			const old = await config.crypto.keyring.entry("federation");
			const next = await generateSigningKey("ES256");
			let entered!: () => void, release!: () => void;
			const started = new Promise<void>((r) => {
				entered = r;
			});
			const gate = new Promise<void>((r) => {
				release = r;
			});
			let current = {
				...old,
				signer: instrumentSigningEntry(
					old.signer,
					async (...args: [payload: Uint8Array, header: Readonly<Record<string, unknown>>]) => {
						entered();
						await gate;
						return rawFixtureJwt(old.signer, ...args);
					},
				).signer,
			};
			const leaf = await Leaf.create(
				fixtureHostConfig({
					...config,
					crypto: fixtureCryptoFromRead(async () => current),
				}),
			);
			const pending = leaf.getEntityConfiguration();
			await started;
			current = {
				signer: new SigningEntryFixture(next.privateKey).signer,
				publishedJwks: { keys: [next.publicKey] },
			};
			const refreshed = await leaf.refreshEntityConfiguration();
			release();
			await pending;
			t.equal(await leaf.getEntityConfiguration(), refreshed);
			const decoded = decodeEntityStatement(refreshed);
			t.true(decoded.ok);
			if (decoded.ok) t.equal(decoded.value.header.kid, next.publicKey.kid);
		});
		test("old failures cannot clear the current in-flight refresh", async (t) => {
			const { config } = await createLeafConfig();
			const set = await config.crypto.keyring.entry("federation");
			let failOld!: () => void, releaseNew!: () => void, started!: () => void;
			const oldGate = new Promise<void>((_, reject) => {
				failOld = () => reject(new Error("old signing failed"));
			});
			const newGate = new Promise<void>((r) => {
				releaseNew = r;
			});
			const entered = new Promise<void>((r) => {
				started = r;
			});
			let calls = 0;
			const leaf = await Leaf.create(
				fixtureHostConfig({
					...config,
					crypto: fixtureCryptoFromRead(async () => ({
						...set,
						signer: instrumentSigningEntry(
							set.signer,
							async (...args: [payload: Uint8Array, header: Readonly<Record<string, unknown>>]) => {
								calls++;
								if (calls === 1) {
									started();
									await oldGate;
								} else await newGate;
								return rawFixtureJwt(set.signer, ...args);
							},
						).signer,
					})),
				}),
			);
			const old = leaf.getEntityConfiguration();
			const rejected = t.rejects(old, /old signing failed/);
			await entered;
			const refreshed = leaf.refreshEntityConfiguration();
			failOld();
			await rejected;
			const concurrent = leaf.getEntityConfiguration();
			releaseNew();
			t.equal(await concurrent, await refreshed);
			t.equal(calls, 2, "get reuses the current refresh rather than starting another build");
		});
	});
};
