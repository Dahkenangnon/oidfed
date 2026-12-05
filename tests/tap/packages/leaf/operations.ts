import type QUnit from "qunit";
import {
	decodeEntityStatement,
	discoverEntity,
	entityId,
	isErr,
	isOk,
	WELL_KNOWN_OPENID_FEDERATION,
} from "../../../../packages/core/src/index.js";
import * as LeafPublic from "../../../../packages/leaf/src/index.js";
import { Leaf } from "../../../../packages/leaf/src/index.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import {
	createMockFederation,
	createMockTrustAnchors,
	LEAF_ID,
	OP_ID,
	TA_ID,
} from "../../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureCryptoFailureAfterStartup,
	fixtureCryptoFromRead,
	fixtureHostConfig,
	generateSigningKey,
	instrumentSigningEntry,
	rawFixtureJwt,
} from "../../fixtures/software-crypto.js";
import { createLeafConfig } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("leaf / injected logging", () => {
		test("concurrent generations report returned results while only the newest updates the cache", async (t) => {
			function gate() {
				let release!: () => void;
				const promise = new Promise<void>((resolve) => {
					release = resolve;
				});
				return { promise, release };
			}
			const { config } = await createLeafConfig();
			const firstKeys = await config.crypto.keyring.entry("federation");
			const replacement = await generateSigningKey("ES256");
			const secondKeys = await FixtureCrypto.fromJWK(replacement.privateKey).keyring.entry(
				"federation",
			);
			for (const newestFirst of [false, true])
				for (const throwingLogger of [false, true]) {
					const ready = [gate(), gate()];
					const finish = [gate(), gate()];
					const messages: unknown[][] = [];
					let calls = 0;
					let initialized = false;
					const leaf = await Leaf.create(
						fixtureHostConfig({
							...config,
							collection: { trustAnchors: new Map() },
							storage: memoryStorage({ collections: true }),
							metadata: {
								...config.metadata,
								federation_entity: { federation_collection_endpoint: `${LEAF_ID}/collect` },
							},
							crypto: fixtureCryptoFromRead(async () => {
								if (!initialized) return firstKeys;
								const index = calls++;
								const keys = index === 0 ? firstKeys : secondKeys;
								return {
									...keys,
									signer: instrumentSigningEntry(
										keys.signer,
										async (
											...args: [payload: Uint8Array, header: Readonly<Record<string, unknown>>]
										) => {
											const jwt = await rawFixtureJwt(keys.signer, ...args);
											ready[index]!.release();
											await finish[index]!.promise;
											return jwt;
										},
									).signer,
								};
							}),
							options: {
								logger: {
									debug() {},
									warn() {},
									error() {},
									info: (...args: unknown[]) => {
										messages.push(args);
										if (throwingLogger) throw new Error("Private sink error");
									},
								},
							},
						}),
					);
					initialized = true;
					try {
						const older = leaf.handleRequest(
							new Request(`${LEAF_ID}${WELL_KNOWN_OPENID_FEDERATION}`),
						);
						await ready[0]!.promise;
						const newer = leaf.refreshEntityConfiguration();
						await ready[1]!.promise;
						let oldResponse: Response;
						let current: string;
						if (newestFirst) {
							finish[1]!.release();
							current = await newer;
							t.equal(
								messages.filter((args) => args[0] === "Entity Configuration generated").length,
								1,
							);
							finish[0]!.release();
							oldResponse = await older;
						} else {
							finish[0]!.release();
							oldResponse = await older;
							t.equal(
								messages.filter((args) => args[0] === "Entity Configuration generated").length,
								1,
							);
							finish[1]!.release();
							current = await newer;
						}
						t.equal(oldResponse.status, 200);
						const previous = await oldResponse.text();
						t.notEqual(
							previous,
							current,
							"the older caller receives its own generated configuration",
						);
						t.equal(
							await leaf.getEntityConfiguration(),
							current,
							"only the latest generation is cached",
						);
						t.equal(calls, 2);
						t.equal(
							messages.filter((args) => args[0] === "Entity Configuration generated").length,
							2,
						);
						t.equal(
							messages.filter((args) => String(args[0]).includes("SHOULD also publish")).length,
							1,
						);
						t.true(messages.every((args) => args.length === 1));
					} finally {
						for (const pending of finish) pending.release();
					}
				}
		});

		test("publication logs messages and a throwing logger cannot change HTTP responses", async (t) => {
			const messages: unknown[][] = [];
			const record = (...args: unknown[]) => {
				messages.push(args);
			};
			const logger = { debug: record, info: record, warn: record, error: record };
			const { config } = await createLeafConfig({ options: { logger } });
			const leaf = await Leaf.create(fixtureHostConfig(config));
			t.equal(
				(await leaf.handleRequest(new Request(`${LEAF_ID}${WELL_KNOWN_OPENID_FEDERATION}`))).status,
				200,
			);
			t.true(messages.some((args) => args[0] === "Entity Configuration generated"));
			t.true(messages.every((args) => args.length === 1));
			const fail = () => {
				throw new Error("Logger failed");
			};
			const options = { logger: { debug: fail, info: fail, warn: fail, error: fail } };
			const healthy = await Leaf.create(fixtureHostConfig({ ...config, options }));
			t.equal(
				(await healthy.handleRequest(new Request(`${LEAF_ID}${WELL_KNOWN_OPENID_FEDERATION}`)))
					.status,
				200,
			);
			const broken = await Leaf.create(
				fixtureHostConfig({
					...config,
					options,
					crypto: await fixtureCryptoFailureAfterStartup(new Error("Private signing error")),
				}),
			);
			const response = await broken.handleRequest(
				new Request(`${LEAF_ID}${WELL_KNOWN_OPENID_FEDERATION}`),
			);
			t.equal(response.status, 500);
			t.false((await response.text()).includes("Private signing error"));
		});
	});

	test("leaf rejects authentication companions for forbidden endpoints", async (t) => {
		const { config } = await createLeafConfig();
		for (const endpoint of ["fetch", "list", "extended_list"]) {
			await t.rejects(
				(async () =>
					await Leaf.create(
						fixtureHostConfig({
							...config,
							metadata: {
								federation_entity: { [`federation_${endpoint}_endpoint_auth_methods`]: ["none"] },
							},
						}),
					))(),
				/cannot publish/,
			);
		}
	});

	module("leaf / inline metadata key publication", () => {
		test("requires use only for mixed signing and encryption sets and preserves extensions", async (t) => {
			const { config, publicKey } = await createLeafConfig();
			const other = await generateSigningKey("ES256");
			const { use: _sigUse, ...sig } = publicKey;
			const { use: _encUse, ...enc } = other.publicKey;
			const signing = { ...sig, alg: "ES256", key_ops: ["verify"] };
			const encryption = { ...enc, alg: "ECDH-ES", key_ops: ["deriveKey"] };
			const labelled = [
				{ ...signing, use: "sig" },
				{ ...encryption, use: "enc" },
			];
			for (const scenario of [
				{ keys: [signing, encryption], valid: false },
				{ keys: [{ ...signing, use: "sig" }, encryption], valid: false },
				{
					keys: [
						{ ...signing, use: "" },
						{ ...encryption, use: "enc" },
					],
					valid: false,
				},
				{ keys: labelled, valid: true },
				{
					keys: [...labelled, { ...signing, kid: "extra", use: "urn:example:other-use" }],
					valid: true,
				},
				{ keys: [signing], valid: true },
				{ keys: [encryption], valid: true },
			]) {
				const jwks = { keys: scenario.keys };
				const configured = { ...config, metadata: { openid_relying_party: { jwks } } };
				if (!scenario.valid) {
					await t.rejects(
						(async () => await Leaf.create(fixtureHostConfig(configured)))(),
						/'use'/,
					);
					continue;
				}
				const leaf = await Leaf.create(fixtureHostConfig(configured));
				const published = decodeEntityStatement(await leaf.getEntityConfiguration());
				t.true(published.ok);
				if (published.ok)
					t.deepEqual(published.value.payload.metadata?.openid_relying_party?.jwks, jwks);
			}
		});
		test("allows superiors to complete an explicit-registration endpoint", async (t) => {
			const { config } = await createLeafConfig();
			const metadata = {
				openid_provider: { issuer: LEAF_ID, client_registration_types_supported: ["explicit"] },
			};
			const leaf = await Leaf.create(fixtureHostConfig({ ...config, metadata }));
			const published = decodeEntityStatement(await leaf.getEntityConfiguration());
			t.true(published.ok);
			if (published.ok) t.deepEqual(published.value.payload.metadata, metadata);
		});
	});
	module("leaf / public root exports", () => {
		test("exports only the leaf class as a runtime entrypoint", (t) => {
			t.equal(LeafPublic.Leaf, Leaf);
			t.false("discoverEntity" in LeafPublic.Leaf);
			t.false("discoverEntity" in LeafPublic);
			t.false("createFederationSigningKey" in LeafPublic);
		});
	});

	// -------------------------------------------------------------------------
	// discovery
	// -------------------------------------------------------------------------
	module("leaf / discoverEntity", () => {
		test("returns correct entityId from valid discovery", async (t) => {
			const fed = await createMockFederation();
			const result = await discoverEntity(OP_ID, fed.trustAnchors, fed.options);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(result.value.entityId, OP_ID);
			}
		});

		test("returns resolvedMetadata from valid discovery", async (t) => {
			const fed = await createMockFederation();
			const result = await discoverEntity(OP_ID, fed.trustAnchors, fed.options);
			t.true(isOk(result));
			if (isOk(result)) {
				t.ok(result.value.resolvedMetadata, "resolvedMetadata defined");
				t.ok(result.value.resolvedMetadata.openid_provider, "openid_provider defined");
			}
		});

		test("returns trustChain from valid discovery", async (t) => {
			const fed = await createMockFederation();
			const result = await discoverEntity(OP_ID, fed.trustAnchors, fed.options);
			t.true(isOk(result));
			if (isOk(result)) {
				t.ok(result.value.trustChain, "trustChain defined");
				t.equal(result.value.trustChain.entityId, OP_ID);
				t.equal(result.value.trustChain.trustAnchorId, TA_ID);
				t.ok(result.value.trustChain.statements.length >= 2, "at least 2 statements");
			}
		});

		test("returns empty trustMarks array when none present", async (t) => {
			const fed = await createMockFederation();
			const result = await discoverEntity(OP_ID, fed.trustAnchors, fed.options);
			t.true(isOk(result));
			if (isOk(result)) {
				t.deepEqual(result.value.trustMarks, []);
			}
		});

		test("fails when no trust chain can be resolved", async (t) => {
			const fed = await createMockFederation();
			const unknownEntity = entityId("https://unknown.example.com");
			const result = await discoverEntity(unknownEntity, fed.trustAnchors, fed.options);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(
					result.error.description.includes("No trust chains resolved"),
					result.error.description,
				);
			}
		});

		test("error message includes chain resolution details when no chains resolve", async (t) => {
			const fed = await createMockFederation();
			const unknownEntity = entityId("https://unknown.example.com");
			const result = await discoverEntity(unknownEntity, fed.trustAnchors, fed.options);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(
					/No trust chains resolved for entity/.test(result.error.description),
					result.error.description,
				);
			}
		});

		test("fails with validation details when all chains fail validation", async (t) => {
			const fed = await createMockFederation();
			const wrongTrustAnchors = createMockTrustAnchors(TA_ID, fed.opPublicKey);
			const result = await discoverEntity(OP_ID, wrongTrustAnchors, fed.options);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(
					/No valid trust chains for entity:/.test(result.error.description),
					result.error.description,
				);
			}
		});

		test("discovers leaf entity through federation", async (t) => {
			const fed = await createMockFederation();
			const result = await discoverEntity(LEAF_ID, fed.trustAnchors, fed.options);
			t.true(isOk(result));
			if (isOk(result)) {
				t.equal(result.value.entityId, LEAF_ID);
				t.equal(result.value.trustChain.trustAnchorId, TA_ID);
			}
		});

		test("selects shortest chain when multiple valid chains exist", async (t) => {
			const fed = await createMockFederation();
			const result = await discoverEntity(OP_ID, fed.trustAnchors, fed.options);
			t.true(isOk(result));
			if (isOk(result)) {
				t.ok(result.value.trustChain.statements.length >= 2, "at least 2 statements");
			}
		});
	});
};
