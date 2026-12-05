import type QUnit from "qunit";
import { InternalErrorCode } from "../../../../packages/core/src/constants.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { decodeEntityStatement } from "../../../../packages/core/src/jose/verify.js";
import { TrustChainConstraintsSchema } from "../../../../packages/core/src/schemas/constraints.js";
import { MemoryCache } from "../../../../packages/core/src/storage/cache.js";
import {
	validateEntityConfigurationPublication,
	validateTrustChain,
	validateTrustChainStructure,
} from "../../../../packages/core/src/trust-chain/validate.js";
import type { HttpClient } from "../../../../packages/core/src/types.js";
import { entityId } from "../../../../packages/core/src/types.js";
import { cacheStorage } from "../../../storage-fixtures.js";
import { createMockFederation, OP_ID } from "../../fixtures/index.js";
import {
	fixtureCryptoFromRead,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { anchorKeyPaths, trustChainPaths } from "../../fixtures/trust-chain-paths.js";
import { walletFederation, walletQuery } from "../../fixtures/wallet.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("core / anchor self-signature", () => {
		test("rejects a missing signing key and a matching kid with different material", async (t) => {
			const f = await anchorKeyPaths();
			for (const publication of ["missing-signer", "wrong-material"] as const) {
				const chain = await f.anchorKeyChain(publication);
				for (const bothPinned of [false, true]) {
					const anchors = new Map([
						[
							f.ids.anchor,
							{
								jwks: {
									keys: bothPinned
										? [f.keys.anchor.publicKey, f.keys.b.publicKey]
										: [f.keys.anchor.publicKey],
								},
							},
						],
					]);
					const result = await validateTrustChain(chain, anchors, {
						...f.options,
					});
					t.false(result.valid, `${publication}, both pinned: ${bothPinned}`);
					t.deepEqual(
						result.errors.map(({ code, statementIndex, field, checkNumber }) => ({
							code,
							statementIndex,
							field,
							checkNumber,
						})),
						[
							{
								code: InternalErrorCode.SignatureInvalid,
								statementIndex: 2,
								field: "jwks",
								checkNumber: 15,
							},
						],
					);
					const quiet = await validateTrustChain(chain, anchors, {
						...f.options,
						verboseErrors: false,
					});
					t.deepEqual(quiet.errors, [
						{ code: InternalErrorCode.TrustChainInvalid, message: "Trust chain validation failed" },
					]);
				}
			}
		});
		test("rejects inconsistent anchors across collection, prepared and registration validation", async (t) => {
			const f = await anchorKeyPaths();
			for (const publication of ["overlap", "missing-signer", "wrong-material"] as const) {
				const chain = await f.anchorKeyChain(publication);
				const expected = publication === "overlap";
				t.equal(
					(
						await validateTrustChainStructure(chain, f.anchors, {
							...f.options,
						})
					).valid,
					expected,
				);
				const prepared = await CorePublic.prepareTrustChainValidation(chain, f.anchors, {
					...f.options,
					deferredClaims: [],
				});
				t.equal(prepared.ok, expected);
				if (prepared.ok) t.true((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
				else t.true(prepared.error.description.includes("TA EC self-signature invalid"));
				const request = await f.sign("subject", "subject", {
					authority_hints: [f.ids.anchor],
					aud: "https://op.example",
				});
				const registered = await validateTrustChain(chain, f.anchors, {
					...f.options,
					explicitRegistrationRequest: { jwt: request, audience: "https://op.example" },
				});
				t.equal(registered.valid, expected);
				if (!expected)
					t.true(registered.errors.some((e) => e.field === "jwks" && e.statementIndex === 2));
			}
		});
		test("preserves rollover overlap, direct anchors and anchors with superiors", async (t) => {
			const f = await anchorKeyPaths();
			for (const claims of [
				{},
				{
					authority_hints: ["https://superior.example"],
					trust_anchor_hints: ["https://superior.example"],
				},
			]) {
				const chain = await f.anchorKeyChain("overlap", {}, claims);
				for (const path of [chain, [chain[2]!]]) {
					const result = await validateTrustChain(path, f.anchors, {
						...f.options,
					});
					t.true(result.valid, JSON.stringify(result.errors));
				}
			}
			const inconsistent = await f.anchorKeyChain("missing-signer");
			t.false(
				(
					await validateTrustChain([inconsistent[2]!], f.anchors, {
						...f.options,
					})
				).valid,
			);
		});
		test("retains configured-key checks and omitted anchor EC validation", async (t) => {
			const f = await anchorKeyPaths();
			const ordinary = await f.chain(["subject", "anchor"]);
			const untrusted = new Map([[f.ids.anchor, { jwks: { keys: [f.keys.b.publicKey] } }]]);
			for (const chain of [ordinary, ordinary.slice(0, -1)]) {
				t.true((await validateTrustChain(chain, f.anchors, { ...f.options })).valid);
				const rejected = await validateTrustChain(chain, untrusted, {
					...f.options,
				});
				t.false(rejected.valid);
				t.true(
					rejected.errors.some((e) => e.message.startsWith("TA signature verification failed")),
				);
			}
		});
	});
	module("core / chain loops", () => {
		test("rejects repeated Entities with and without a trailing anchor EC", async (t) => {
			const f = await trustChainPaths();
			const cases = [
				{ path: ["subject", "a", "b", "a", "anchor"], index: 3 },
				{ path: ["subject", "a", "subject", "b", "anchor"], index: 2 },
				{ path: ["subject", "anchor", "a", "anchor"], index: 3 },
			] as const;
			for (const { path, index } of cases)
				for (const includeAnchorEc of [true, false]) {
					const chain = await f.chain(path, { includeAnchorEc });
					const checked = await validateTrustChain(chain, f.anchors, {
						...f.options,
					});
					t.false(checked.valid, `${path.join(" → ")}, anchor EC: ${includeAnchorEc}`);
					t.deepEqual(
						checked.errors.map(({ code, statementIndex, field }) => ({
							code,
							statementIndex,
							field,
						})),
						[{ code: InternalErrorCode.LoopDetected, statementIndex: index, field: "iss" }],
					);
					const quiet = await validateTrustChain(chain, f.anchors, {
						...f.options,
						verboseErrors: false,
					});
					t.deepEqual(quiet.errors, [
						{ code: InternalErrorCode.TrustChainInvalid, message: "Trust chain validation failed" },
					]);
				}
		});
		test("rejects duplicate anchor ECs without treating the closing EC as a hop", async (t) => {
			const f = await trustChainPaths();
			const direct = await f.chain(["anchor"]);
			const ordinary = await f.chain(["subject", "a", "anchor"]);
			for (const { chain, code } of [
				{ chain: [...direct, ...direct], code: InternalErrorCode.LoopDetected },
				{ chain: [...ordinary, ordinary.at(-1)!], code: InternalErrorCode.TrustChainInvalid },
			]) {
				const checked = await validateTrustChain(chain, f.anchors, {
					...f.options,
				});
				t.false(checked.valid);
				t.equal(checked.errors[0]?.code, code);
			}
			for (const chain of [direct, ordinary])
				t.true((await validateTrustChain(chain, f.anchors, { ...f.options })).valid);
		});
		test("shares rejection across collection, prepared, and registration validation", async (t) => {
			const f = await trustChainPaths();
			for (const cyclic of [false, true]) {
				const chain = await f.chain(
					cyclic ? ["subject", "a", "b", "a", "anchor"] : ["subject", "a", "b", "anchor"],
				);
				const structure = await validateTrustChainStructure(chain, f.anchors, {
					...f.options,
				});
				t.equal(structure.valid, !cyclic);
				const prepared = await CorePublic.prepareTrustChainValidation(chain, f.anchors, {
					...f.options,
					deferredClaims: [],
				});
				t.equal(prepared.ok, !cyclic);
				if (!prepared.ok) t.true(prepared.error.description.includes("Loop detected"));
				const request = await f.sign("subject", "subject", {
					authority_hints: [f.ids.a],
					aud: "https://op.example",
				});
				const registered = await validateTrustChain(chain, f.anchors, {
					...f.options,
					explicitRegistrationRequest: { jwt: request, audience: entityId("https://op.example") },
				});
				t.equal(registered.valid, !cyclic);
				if (cyclic) t.equal(registered.errors[0]?.code, InternalErrorCode.LoopDetected);
			}
		});
		test("compares Entity Identifiers as exact strings", async (t) => {
			const f = await trustChainPaths({}, true);
			f.ids.b = entityId(`${f.ids.a}/`);
			const chain = await f.chain(["subject", "a", "b", "anchor"]);
			const checked = await validateTrustChain(chain, f.anchors, {
				...f.options,
			});
			t.true(checked.valid, JSON.stringify(checked.errors));
		});
		test("preserves alternate paths, intermediate subjects, shared keys and anchors with superiors", async (t) => {
			const f = await trustChainPaths({}, true);
			for (const includeAnchorEc of [true, false])
				for (const path of [
					["subject", "a", "b", "anchor"],
					["subject", "b", "a", "anchor"],
					["a", "b", "anchor"],
					["anchor"],
				] as const) {
					const chain = await f.chain(path, {
						includeAnchorEc,
						anchorClaims: {
							authority_hints: ["https://other.example"],
							trust_anchor_hints: ["https://other.example"],
						},
					});
					const checked = await validateTrustChain(chain, f.anchors, {
						...f.options,
					});
					t.true(checked.valid, JSON.stringify(checked.errors));
					t.true(
						(
							await validateEntityConfigurationPublication(chain[0]!, {
								...f.options,
							})
						).valid,
					);
				}
			const chain = await f.chain(["subject", "a", "anchor"]);
			chain[1] = await signEntityStatement(
				{
					iss: f.ids.a,
					sub: f.ids.subject,
					jwks: { keys: [f.keys.subject.publicKey] },
					iat: 1000,
					exp: 5000,
				},
				new SigningEntryFixture(f.keys.subject.privateKey),
			);
			const forged = await validateTrustChain(chain, f.anchors, {
				...f.options,
			});
			t.false(forged.valid);
			t.true(forged.errors.some((e) => e.code === InternalErrorCode.SignatureInvalid));
		});
	});
	module("core / subordinate relationships", () => {
		async function fixture() {
			const f = await trustChainPaths({ federation_entity: {} });
			const configurations = new Map([
				[f.ids.a, await f.sign("a", "a", { authority_hints: [f.ids.b] })],
				[f.ids.b, await f.sign("b", "b", { authority_hints: [f.ids.anchor] })],
			]);
			return { ...f, configurations };
		}

		test("rejects a superior not declared by an intermediate across validation entry points", async (t) => {
			const f = await fixture();
			f.configurations.set(f.ids.a, await f.sign("a", "a", { authority_hints: [f.ids.anchor] }));
			const chain = await f.chain(["subject", "a", "b", "anchor"]);
			const options = { ...f.options, entityConfigurations: f.configurations };
			for (const validate of [validateTrustChain, validateTrustChainStructure]) {
				const checked = await validate(chain, f.anchors, { ...options });
				t.false(checked.valid);
				t.true(checked.errors.some((e) => e.statementIndex === 2 && e.field === "authority_hints"));
			}
			t.false(
				(
					await CorePublic.prepareTrustChainValidation(chain, f.anchors, {
						...options,
						deferredClaims: [],
					})
				).ok,
			);
			const audience = entityId("https://op.example");
			const request = await f.sign("subject", "subject", {
				authority_hints: [f.ids.a],
				aud: audience,
			});
			t.false(
				(
					await validateTrustChain(chain, f.anchors, {
						...options,
						explicitRegistrationRequest: { jwt: request, audience },
					})
				).valid,
			);
			const quiet = await validateTrustChain(chain, f.anchors, {
				...options,
				verboseErrors: false,
			});
			t.deepEqual(quiet.errors, [
				{ code: InternalErrorCode.TrustChainInvalid, message: "Trust chain validation failed" },
			]);
		});

		test("validates multi-hop chains offline with supplied ECs and either anchor representation", async (t) => {
			const f = await fixture();
			for (const includeAnchorEc of [true, false]) {
				const chain = await f.chain(["subject", "a", "b", "anchor"], { includeAnchorEc });
				const options = {
					...f.options,
					entityConfigurations: f.configurations,
					maxTotalFetches: 0,
				};
				const checked = await validateTrustChain(chain, f.anchors, {
					...options,
				});
				t.true(checked.valid, JSON.stringify(checked.errors));
				const prepared = await CorePublic.prepareTrustChainValidation(chain, f.anchors, {
					...options,
					deferredClaims: [],
				});
				t.true(prepared.ok);
				if (prepared.ok) t.true((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
			}
		});

		test("checks a later intermediate's superior using its fetched EC", async (t) => {
			const f = await fixture();
			f.configurations.set(f.ids.b, await f.sign("b", "b", { authority_hints: [f.ids.a] }));
			const requests: string[] = [];
			const chain = await f.chain(["subject", "a", "b", "anchor"]);
			const checked = await validateTrustChain(chain, f.anchors, {
				...f.options,
				entityConfigurations: undefined,
				httpClient: async (input) => {
					const id = String(input).replace("/.well-known/openid-federation", "");
					requests.push(id);
					return new Response(f.configurations.get(entityId(id)), {
						headers: { "content-type": "application/entity-statement+jwt" },
					});
				},
			});
			t.false(checked.valid);
			t.true(checked.errors.some((e) => e.statementIndex === 3 && e.field === "authority_hints"));
			t.deepEqual(requests, [f.ids.a, f.ids.b]);
		});

		test("reuses partial EC context, enforces the fetch budget and stops after cancellation", async (t) => {
			const f = await fixture();
			const chain = await f.chain(["subject", "a", "b", "anchor"]);
			const requests: string[] = [];
			const httpClient: HttpClient = async (input) => {
				const id = String(input).replace("/.well-known/openid-federation", "");
				requests.push(id);
				return new Response(f.configurations.get(entityId(id)), {
					headers: { "content-type": "application/entity-statement+jwt" },
				});
			};
			const options = { ...f.options, httpClient, maxTotalFetches: 1 };
			const partial = new Map([[f.ids.a, f.configurations.get(f.ids.a)!]]);
			t.true(
				(
					await validateTrustChain(chain, f.anchors, {
						...options,
						entityConfigurations: partial,
					})
				).valid,
			);
			t.deepEqual(requests, [f.ids.b]);
			requests.length = 0;
			const exhausted = await validateTrustChain(chain, f.anchors, {
				...options,
				entityConfigurations: undefined,
			});
			t.false(exhausted.valid);
			t.true(exhausted.errors.some((e) => e.message.includes("fetch budget exhausted")));
			t.deepEqual(requests, [f.ids.a]);
			requests.length = 0;
			const controller = new AbortController();
			const cancelled = await validateTrustChain(chain, f.anchors, {
				...options,
				entityConfigurations: undefined,
				signal: controller.signal,
				httpClient: async (input, init) => {
					const response = await httpClient(input, init);
					controller.abort();
					return response;
				},
			});
			t.false(cancelled.valid);
			t.deepEqual(requests, [f.ids.a]);
		});

		test("retains fetched ECs for prepared completion and tailored registration", async (t) => {
			const f = await fixture();
			const chain = await f.chain(["subject", "a", "b", "anchor"]);
			let requests = 0;
			const options = {
				...f.options,
				entityConfigurations: undefined,
				httpClient: async (input: string | URL | Request) => {
					requests++;
					const id = entityId(String(input).replace("/.well-known/openid-federation", ""));
					return new Response(f.configurations.get(id), {
						headers: { "content-type": "application/entity-statement+jwt" },
					});
				},
			};
			const audience = entityId("https://op.example");
			const request = await f.sign("subject", "subject", {
				authority_hints: [f.ids.a],
				aud: audience,
			});
			const registration = await validateTrustChain(chain, f.anchors, {
				...options,
				explicitRegistrationRequest: { jwt: request, audience },
			});
			t.true(registration.valid, JSON.stringify(registration.errors));
			t.equal(requests, 2, "the evidence and tailored request share EC retrievals");
			requests = 0;
			const prepared = await CorePublic.prepareTrustChainValidation(chain, f.anchors, {
				...options,
				deferredClaims: [],
			});
			t.true(prepared.ok);
			t.equal(requests, 2);
			f.configurations.clear();
			if (prepared.ok) t.true((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
			t.equal(requests, 2, "completion rechecks the original signed ECs without refetching");
		});

		test("fetches only missing intermediate ECs and reuses the HTTP cache", async (t) => {
			const f = await fixture();
			const requests: string[] = [];
			const options = {
				...f.options,
				entityConfigurations: undefined,
				storage: cacheStorage(new MemoryCache({ clock: f.options.clock })),
				httpClient: async (input: string | URL | Request) => {
					const url = String(input);
					requests.push(url);
					const jwt = [...f.configurations].find(
						([id]) => `${id}/.well-known/openid-federation` === url,
					)?.[1];
					return new Response(jwt ?? "", {
						status: jwt ? 200 : 404,
						headers: { "content-type": "application/entity-statement+jwt" },
					});
				},
			};
			const chain = await f.chain(["subject", "a", "b", "anchor"]);
			t.true((await validateTrustChain(chain, f.anchors, { ...options })).valid);
			t.deepEqual(
				requests,
				[f.ids.a, f.ids.b].map((id) => `${id}/.well-known/openid-federation`),
			);
			requests.length = 0;
			t.true(
				(
					await validateTrustChain(chain, f.anchors, {
						...options,
						maxTotalFetches: 0,
					})
				).valid,
			);
			t.equal(requests.length, 0);
		});

		test("rejects missing, invalid and unauthenticated subject ECs", async (t) => {
			const f = await fixture();
			const chain = await f.chain(["subject", "a", "b", "anchor"]);
			const cases: Record<string, unknown>[] = [
				{ authority_hints: undefined },
				{ authority_hints: [] },
				{ authority_hints: [f.ids.anchor] },
				{ authority_hints: [`${f.ids.b}/`] },
				{ exp: 1400 },
				{ iat: 1600 },
				{ iss: f.ids.b, sub: f.ids.b },
				{ sub: f.ids.subject },
				{ crit: ["unknown"], unknown: true },
				{ jwks: { keys: [f.keys.b.publicKey] } },
			];
			for (const claims of cases) {
				const jwt = await f.sign("a", "a", { authority_hints: [f.ids.b], ...claims });
				const configurations = new Map(f.configurations).set(f.ids.a, jwt);
				const checked = await validateTrustChain(chain, f.anchors, {
					...f.options,
					entityConfigurations: configurations,
				});
				t.false(checked.valid, JSON.stringify(claims));
			}
			// A valid self-signature alone must not authenticate unrelated key material.
			const unrelated = await f.sign("b", "b", {
				iss: f.ids.a,
				sub: f.ids.a,
				authority_hints: [f.ids.b],
			});
			const checked = await validateTrustChain(chain, f.anchors, {
				...f.options,
				entityConfigurations: new Map(f.configurations).set(f.ids.a, unrelated),
			});
			t.false(checked.valid);
		});

		test("fails closed on unavailable ECs, exhausted budgets and cancellation", async (t) => {
			const f = await fixture();
			const chain = await f.chain(["subject", "a", "b", "anchor"]);
			let requests = 0;
			const options = {
				...f.options,
				entityConfigurations: undefined,
				httpClient: async () => {
					requests++;
					return new Response("", { status: 404 });
				},
			};
			t.false((await validateTrustChain(chain, f.anchors, { ...options })).valid);
			t.equal(requests, 1);
			requests = 0;
			t.false(
				(
					await validateTrustChain(chain, f.anchors, {
						...options,
						maxTotalFetches: 0,
					})
				).valid,
			);
			t.equal(requests, 0);
			const controller = new AbortController();
			controller.abort();
			t.false(
				(
					await validateTrustChain(chain, f.anchors, {
						...options,
						signal: controller.signal,
					})
				).valid,
			);
			t.equal(requests, 0);
		});

		test("does not fetch ECs for an unauthenticated chain", async (t) => {
			const f = await fixture();
			const chain = await f.chain(["subject", "a", "b", "anchor"]);
			let requests = 0;
			const options = {
				...f.options,
				entityConfigurations: undefined,
				httpClient: async () => {
					requests++;
					throw new Error("Unexpected retrieval");
				},
			};
			t.false((await validateTrustChain(chain, new Map(), { ...options })).valid);
			const decoded = decodeEntityStatement(chain[1]!);
			if (!decoded.ok) throw new Error("Invalid fixture");
			chain[1] = await f.sign("b", "subject", { ...decoded.value.payload });
			t.false((await validateTrustChain(chain, f.anchors, { ...options })).valid);
			t.equal(requests, 0);
		});

		test("limits validation reuse to supporting EC expiry and snapshots prepared ECs", async (t) => {
			const f = await fixture();
			f.configurations.set(
				f.ids.a,
				await f.sign("a", "a", { authority_hints: [f.ids.b], exp: 1600 }),
			);
			let now = 1500;
			const options = {
				...f.options,
				clock: { now: () => now },
				entityConfigurations: f.configurations,
			};
			const chain = await f.chain(["subject", "a", "b", "anchor"]);
			const checked = await validateTrustChain(chain, f.anchors, {
				...options,
			});
			t.true(checked.valid);
			if (checked.valid) t.equal(checked.chain.expiresAt, 1600);
			const prepared = await CorePublic.prepareTrustChainValidation(chain, f.anchors, {
				...options,
				deferredClaims: [],
			});
			t.true(prepared.ok);
			f.configurations.set(f.ids.a, await f.sign("a", "a", { authority_hints: [f.ids.anchor] }));
			if (prepared.ok) {
				t.true((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
				now = 1600;
				t.false((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
			}
		});
	});
	module("core / resolved metadata invariants", () => {
		async function fixture() {
			const fed = await createMockFederation();
			const leaf = decodeEntityStatement(fed.opEcJwt);
			const superior = decodeEntityStatement(fed.taSubStatementForOp);
			if (!leaf.ok || !superior.ok) throw new Error("Invalid fixture statements");
			const chain = async (
				metadata: Record<string, Record<string, unknown>>,
				claims: Record<string, unknown> = {},
			) => [
				await signEntityStatement(
					{ ...leaf.value.payload, metadata },
					new SigningEntryFixture(fed.opSigningKey),
				),
				await signEntityStatement(
					{ ...superior.value.payload, ...claims },
					new SigningEntryFixture(fed.taSigningKey),
				),
				fed.taEcJwt,
			];
			return { ...fed, chain };
		}
		for (const type of ["openid_provider", "oauth_authorization_server"] as const)
			test(`binds policy-derived ${type}.issuer to the subject across validation paths`, async (t) => {
				const f = await fixture();
				for (const operator of ["value", "default"]) {
					const metadata = { [type]: operator === "value" ? { issuer: OP_ID } : {} };
					const invalid = await f.chain(metadata, {
						metadata_policy: { [type]: { issuer: { [operator]: "https://other.example" } } },
					});
					for (const withAnchor of [true, false]) {
						const statements = withAnchor ? invalid : invalid.slice(0, -1);
						for (const validate of [validateTrustChain, validateTrustChainStructure]) {
							const result = await validate(statements, f.trustAnchors, {
								engine: testEngine,
								verboseErrors: true,
							});
							t.false(result.valid, `${operator}, anchor EC: ${withAnchor}`);
							t.true(
								result.errors.some(
									(error) =>
										error.code === InternalErrorCode.MetadataPolicyViolation &&
										error.field === `metadata.${type}.issuer`,
								),
							);
						}
						t.false(
							(
								await CorePublic.prepareTrustChainValidation(statements, f.trustAnchors, {
									engine: testEngine,
									deferredClaims: [],
								})
							).ok,
						);
					}
					const valid = await f.chain(metadata, {
						metadata_policy: { [type]: { issuer: { [operator]: OP_ID } } },
					});
					const result = await validateTrustChain(valid, f.trustAnchors, { engine: testEngine });
					t.true(result.valid, JSON.stringify(result.errors));
					if (result.valid) t.equal(result.chain.resolvedMetadata[type]?.issuer, OP_ID);
					const prepared = await CorePublic.prepareTrustChainValidation(valid, f.trustAnchors, {
						engine: testEngine,
						deferredClaims: [],
					});
					t.true(prepared.ok);
					if (prepared.ok)
						t.true((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
				}
				const supplied = await f.chain({ [type]: {} }, { metadata: { [type]: { issuer: OP_ID } } });
				t.true(
					(await validateTrustChain(supplied, f.trustAnchors, { engine: testEngine })).valid,
					"a superior may supply a missing issuer",
				);
			});

		test("requires an explicit-registration endpoint only on the resolved OP metadata", async (t) => {
			const f = await fixture();
			const endpoint = `${OP_ID}/register?tenant=one`;
			const metadata = {
				openid_provider: { issuer: OP_ID, client_registration_types_supported: ["explicit"] },
			};
			const cases = [
				{ name: "missing", claims: {}, valid: false },
				{
					name: "superior completion",
					claims: { metadata: { openid_provider: { federation_registration_endpoint: endpoint } } },
					valid: true,
				},
				...[
					endpoint,
					"http://op.example/register",
					"https://op.example/register#",
					"https://op.example/register#fragment",
					"",
					42,
				].map((value) => ({
					name: `policy endpoint ${JSON.stringify(value)}`,
					claims: {
						metadata_policy: { openid_provider: { federation_registration_endpoint: { value } } },
					},
					valid: value === endpoint,
				})),
			];
			for (const config of cases) {
				const chain = await f.chain(metadata, config.claims);
				for (const validate of [validateTrustChain, validateTrustChainStructure]) {
					const result = await validate(chain, f.trustAnchors, {
						engine: testEngine,
						verboseErrors: true,
					});
					t.equal(result.valid, config.valid, config.name);
					if (!config.valid)
						t.true(
							result.errors.some(
								(error) =>
									error.field === "metadata.openid_provider.federation_registration_endpoint",
							),
							JSON.stringify(result.errors),
						);
				}
				const prepared = await CorePublic.prepareTrustChainValidation(chain, f.trustAnchors, {
					engine: testEngine,
					deferredClaims: [],
				});
				t.equal(prepared.ok, config.valid, config.name);
				if (prepared.ok) t.true((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
			}
			for (const methods of [["automatic"], ["custom_registration"]]) {
				const chain = await f.chain({
					openid_provider: { issuer: OP_ID, client_registration_types_supported: methods },
				});
				t.true((await validateTrustChain(chain, f.trustAnchors, { engine: testEngine })).valid);
				const policy = await f.chain(
					{ openid_provider: { issuer: OP_ID } },
					{
						metadata_policy: {
							openid_provider: { client_registration_types_supported: { value: methods } },
						},
					},
				);
				t.true((await validateTrustChain(policy, f.trustAnchors, { engine: testEngine })).valid);
			}
			const introduced = await f.chain(
				{ openid_provider: { issuer: OP_ID } },
				{
					metadata_policy: {
						openid_provider: { client_registration_types_supported: { value: ["explicit"] } },
					},
				},
			);
			t.false(
				(await validateTrustChain(introduced, f.trustAnchors, { engine: testEngine })).valid,
				"policy cannot introduce explicit support without an endpoint",
			);
		});

		test("validates supplied registration endpoint URL shape without explicit support", async (t) => {
			const f = await fixture();
			const claim = {
				entityType: "openid_provider",
				parameter: "federation_registration_endpoint",
			};
			for (const methods of [["automatic"], ["custom_registration"], undefined]) {
				const base = {
					issuer: OP_ID,
					...(methods ? { client_registration_types_supported: methods } : {}),
				};
				for (const endpoint of [
					undefined,
					42,
					{},
					"",
					"not a URL",
					"/relative",
					`${OP_ID}/register?tenant=one`,
					"http://op.example/register#fragment",
				]) {
					const valid =
						endpoint === undefined || (typeof endpoint === "string" && endpoint.startsWith("http"));
					const value =
						endpoint === undefined ? {} : { federation_registration_endpoint: endpoint };
					for (const source of ["raw", "superior", "value", "default"]) {
						const metadata = { openid_provider: { ...base, ...(source === "raw" ? value : {}) } };
						const claims =
							source === "superior"
								? { metadata: { openid_provider: value } }
								: source !== "raw" && endpoint !== undefined
									? {
											metadata_policy: {
												openid_provider: {
													federation_registration_endpoint: { [source]: endpoint },
												},
											},
										}
									: {};
						const chain = await f.chain(metadata, claims);
						const label = `${methods ?? "omitted types"}: ${source} ${JSON.stringify(endpoint)}`;
						for (const validate of [validateTrustChain, validateTrustChainStructure]) {
							const result = await validate(chain, f.trustAnchors, {
								engine: testEngine,
								verboseErrors: true,
							});
							t.equal(result.valid, valid, label);
							if (!valid)
								t.true(
									result.errors.some(
										(error) =>
											error.code === InternalErrorCode.MetadataPolicyViolation &&
											error.field === "metadata.openid_provider.federation_registration_endpoint",
									),
									JSON.stringify(result.errors),
								);
						}
						const prepared = await CorePublic.prepareTrustChainValidation(chain, f.trustAnchors, {
							engine: testEngine,
							deferredClaims: source === "raw" || source === "superior" ? [claim] : [],
						});
						t.equal(prepared.ok, valid, label);
						if (prepared.ok)
							t.true((await CorePublic.completeTrustChainValidation(prepared.value)).ok, label);
					}
				}
			}
			const chain = await f.chain(
				{ openid_provider: { issuer: OP_ID, client_registration_types_supported: ["automatic"] } },
				{
					metadata_policy: {
						openid_provider: { federation_registration_endpoint: { essential: true } },
					},
				},
			);
			const prepared = await CorePublic.prepareTrustChainValidation(chain, f.trustAnchors, {
				engine: testEngine,
				deferredClaims: [claim],
			});
			t.true(prepared.ok);
			if (prepared.ok) {
				t.deepEqual(prepared.value.pendingClaims, [claim]);
				t.false((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
				for (const endpoint of [42, "not a URL", "http://op.example/register#fragment"]) {
					const completed = await CorePublic.completeTrustChainValidation(prepared.value, {
						openid_provider: { federation_registration_endpoint: endpoint },
					});
					t.equal(completed.ok, typeof endpoint === "string" && endpoint.startsWith("http"));
				}
			}
		});

		test("checks deferred endpoint and issuer values when completing metadata", async (t) => {
			const f = await fixture();
			const claim = {
				entityType: "openid_provider",
				parameter: "federation_registration_endpoint",
			};
			const metadata = {
				openid_provider: { issuer: OP_ID, client_registration_types_supported: ["explicit"] },
			};
			const policy = {
				metadata_policy: {
					openid_provider: { federation_registration_endpoint: { essential: true } },
				},
			};
			const chain = await f.chain(metadata, policy);
			const prepared = await CorePublic.prepareTrustChainValidation(chain, f.trustAnchors, {
				engine: testEngine,
				deferredClaims: [claim],
			});
			t.true(prepared.ok, JSON.stringify(prepared));
			if (!prepared.ok) return;
			t.deepEqual(prepared.value.pendingClaims, [claim]);
			t.false((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
			for (const endpoint of [
				"http://op.example/register",
				"https://op.example/register#bad",
				"",
			]) {
				t.false(
					(
						await CorePublic.completeTrustChainValidation(prepared.value, {
							openid_provider: { federation_registration_endpoint: endpoint },
						})
					).ok,
				);
				const supplied = await f.chain(
					{
						openid_provider: {
							...metadata.openid_provider,
							federation_registration_endpoint: endpoint,
						},
					},
					policy,
				);
				t.false(
					(
						await CorePublic.prepareTrustChainValidation(supplied, f.trustAnchors, {
							engine: testEngine,
							deferredClaims: [claim],
						})
					).ok,
					"an invalid supplied value cannot be deferred",
				);
			}
			t.true(
				(
					await CorePublic.completeTrustChainValidation(prepared.value, {
						openid_provider: { federation_registration_endpoint: `${OP_ID}/register` },
					})
				).ok,
			);
			const issuerChain = await f.chain(
				{ openid_provider: {} },
				{ metadata_policy: { openid_provider: { issuer: { essential: true } } } },
			);
			const issuer = await CorePublic.prepareTrustChainValidation(issuerChain, f.trustAnchors, {
				engine: testEngine,
				deferredClaims: [{ entityType: "openid_provider", parameter: "issuer" }],
			});
			t.true(issuer.ok);
			if (issuer.ok) {
				t.false(
					(
						await CorePublic.completeTrustChainValidation(issuer.value, {
							openid_provider: { issuer: "https://other.example" },
						})
					).ok,
				);
				t.true(
					(
						await CorePublic.completeTrustChainValidation(issuer.value, {
							openid_provider: { issuer: OP_ID },
						})
					).ok,
				);
			}
		});

		test("validates policy-derived inline key sets while preserving received extensions", async (t) => {
			const f = await fixture();
			const { use: _sigUse, ...sig } = f.leafProtocolPublicKey;
			const { use: _encUse, ...enc } = f.opPublicKey;
			const signing = { ...sig, alg: "ES256", key_ops: ["verify"] };
			const encryption = { ...enc, alg: "ECDH-ES", key_ops: ["deriveKey"] };
			const labelled = [
				{ ...signing, use: "sig" },
				{ ...encryption, use: "enc" },
			];
			const cases = [
				{ name: "missing use", jwks: { keys: [signing, encryption] }, valid: false },
				{
					name: "empty use",
					jwks: {
						keys: [
							{ ...signing, use: "" },
							{ ...encryption, use: "enc" },
						],
					},
					valid: false,
				},
				{ name: "labelled", jwks: { keys: labelled }, valid: true },
				{
					name: "unknown type and use",
					jwks: {
						keys: [...labelled, { kty: "FUTURE", kid: "extension", use: "urn:example:other-use" }],
					},
					valid: true,
				},
				{ name: "signing only", jwks: { keys: [signing] }, valid: true },
				{ name: "encryption only", jwks: { keys: [encryption] }, valid: true },
				{ name: "malformed key", jwks: { keys: [null] }, valid: false },
				{ name: "empty set", jwks: { keys: [] }, valid: true },
				{ name: "private key", jwks: { keys: [f.leafProtocolSigningKey] }, valid: false },
			];
			for (const config of cases) {
				const chain = await f.chain(
					{ openid_relying_party: {} },
					{ metadata_policy: { openid_relying_party: { jwks: { value: config.jwks } } } },
				);
				for (const validate of [validateTrustChain, validateTrustChainStructure]) {
					const result = await validate(chain, f.trustAnchors, {
						engine: testEngine,
						verboseErrors: true,
					});
					t.equal(result.valid, config.valid, config.name);
					if (!config.valid)
						t.true(
							result.errors.some((error) =>
								error.field?.startsWith("metadata.openid_relying_party.jwks"),
							),
							JSON.stringify(result.errors),
						);
				}
				const prepared = await CorePublic.prepareTrustChainValidation(chain, f.trustAnchors, {
					engine: testEngine,
					deferredClaims: [],
				});
				t.equal(prepared.ok, config.valid, config.name);
				if (prepared.ok) t.true((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
			}
			const deferredChain = await f.chain(
				{ openid_relying_party: {} },
				{ metadata_policy: { openid_relying_party: { jwks: { essential: true } } } },
			);
			const deferred = await CorePublic.prepareTrustChainValidation(deferredChain, f.trustAnchors, {
				engine: testEngine,
				deferredClaims: [{ entityType: "openid_relying_party", parameter: "jwks" }],
			});
			t.true(deferred.ok);
			if (deferred.ok) {
				t.false(
					(
						await CorePublic.completeTrustChainValidation(deferred.value, {
							openid_relying_party: { jwks: { keys: [signing, encryption] } },
						})
					).ok,
				);
				t.true(
					(
						await CorePublic.completeTrustChainValidation(deferred.value, {
							openid_relying_party: { jwks: { keys: labelled } },
						})
					).ok,
				);
			}
		});
	});
	module("core / contextual chain validation", () => {
		test("preserves wallet claim-path wildcards in statement builders and chain validation", async (t) => {
			const f = await walletFederation({
				issuerMetadata: {
					credential_configurations_supported: {
						one: {
							format: "mso_mdoc",
							doctype: "example.id",
							credential_metadata: { claims: [{ path: ["namespace", "entries", null, "name"] }] },
						},
					},
				},
				verifierMetadata: {
					dcql_queries: [
						{
							credentials: [
								{ ...walletQuery.credentials[0]!, claims: [{ path: ["names", null, "given"] }] },
							],
						},
					],
				},
			});
			for (const name of ["issuer", "verifier"] as const) {
				const chain = f.chains.get(f.ids[name])!;
				const decoded = CorePublic.decodeEntityStatement(chain[0]!);
				t.true(decoded.ok);
				if (!decoded.ok) continue;
				t.true(
					CorePublic.validateEntityStatementClaims(decoded.value.payload, {
						kind: "entity-configuration",
					}).ok,
				);
				const payload = CorePublic.buildEntityConfigurationPayload({
					entityId: f.ids[name],
					jwks: { keys: [f.keys[name].publicKey] },
					metadata: f.metadata[name],
					authorityHints: [f.ids.anchor],
					issuedAt: 1000,
					ttlSeconds: 4000,
				});
				t.deepEqual(payload.metadata, f.metadata[name]);
				const attested = CorePublic.buildSubordinateStatementPayload({
					issuer: f.ids.anchor,
					subject: f.ids[name],
					jwks: { keys: [f.keys[name].publicKey] },
					metadata: f.metadata[name],
					issuedAt: 1000,
					ttlSeconds: 4000,
				});
				const withAttestation = [...chain];
				withAttestation[1] = await CorePublic.signEntityStatement(
					attested,
					new SigningEntryFixture(f.keys.anchor.privateKey),
				);
				const checked = await CorePublic.validateTrustChain(withAttestation, f.anchors, {
					...f.options,
				});
				t.true(checked.valid, JSON.stringify(checked));
			}
		});
		test("wallet entity types can be constrained without removing permitted metadata", async (t) => {
			for (const type of [
				"openid_wallet_provider",
				"openid_credential_issuer",
				"openid_credential_verifier",
			])
				t.true(
					TrustChainConstraintsSchema.safeParse({ allowed_entity_types: [type] }).success,
					type,
				);
			const f = await walletFederation();
			const chain = [...f.chains.get(f.ids.verifier)!];
			const original = CorePublic.decodeEntityStatement(chain[1]!);
			if (!original.ok) {
				t.true(original.ok);
				return;
			}
			chain[1] = await CorePublic.signEntityStatement(
				{
					...original.value.payload,
					constraints: { allowed_entity_types: ["openid_credential_verifier"] },
				},
				new SigningEntryFixture(f.keys.anchor.privateKey),
			);
			const result = await validateTrustChain(chain, f.anchors, {
				...f.options,
			});
			t.true(result.valid, JSON.stringify(result));
			if (result.valid) t.ok(result.chain.resolvedMetadata.openid_credential_verifier);
		});
		test("role validation receives detached composed metadata and rejects missing role blocks", async (t) => {
			const f = await walletFederation();
			const metadata = { custom: { nested: { value: "published" } } };
			const context = {
				options: { engine: testEngine },
				entityId: f.ids.provider,
				crypto: fixtureCryptoFromRead(async () => ({
					signer: new SigningEntryFixture(f.keys.provider.privateKey),
					jwks: { keys: [f.keys.provider.publicKey] },
				})),
			};
			const role = {
				type: "custom",
				metadata: {},
				validateMetadata: (block: Readonly<Record<string, unknown>>) => {
					(block.nested as Record<string, unknown>).value = "changed by validator";
				},
			};
			CorePublic.validateRoleMetadata([role], metadata, context);
			t.equal(metadata.custom.nested.value, "published");
			t.throws(() => CorePublic.validateRoleMetadata([role], {}, context), /must be an object/);
		});
		test("preserves strict validation and completes only reserved absent policy inputs", async (t) => {
			const f = await walletFederation({ policy: { dcql_queries: { essential: true } } });
			const chain = f.chains.get(f.ids.verifier)!;
			t.false((await validateTrustChain(chain, f.anchors, { ...f.options })).valid);
			const prepared = await CorePublic.prepareTrustChainValidation(chain, f.anchors, {
				...f.options,
				deferredClaims: [{ entityType: "openid_credential_verifier", parameter: "dcql_queries" }],
			});
			t.true(prepared.ok, JSON.stringify(prepared));
			if (!prepared.ok) return;
			t.equal(prepared.value.pendingClaims.length, 1);
			t.false((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
			t.false(
				(
					await CorePublic.completeTrustChainValidation(prepared.value, {
						openid_credential_verifier: { jwks: {} },
					})
				).ok,
			);
			const completed = await CorePublic.completeTrustChainValidation(prepared.value, {
				openid_credential_verifier: { dcql_queries: [walletQuery] },
			});
			t.true(completed.ok, JSON.stringify(completed));
			if (completed.ok) {
				t.deepEqual(completed.value.resolvedMetadata.openid_credential_verifier?.dcql_queries, [
					walletQuery,
				]);
				t.strictEqual(
					completed.value.statements[0]?.payload.metadata?.openid_credential_verifier?.dcql_queries,
					undefined,
					"Context never changes signed metadata",
				);
			}
			t.false(
				(await validateTrustChain(chain, f.anchors, { ...f.options })).valid,
				"Preparation does not weaken subsequent normal validation",
			);
		});
		test("retains signed source metadata while applying superior replacements", async (t) => {
			const f = await walletFederation({
				verifierOverride: { request_uris: ["https://verifier.example/approved"] },
			});
			const checked = await validateTrustChain(f.chains.get(f.ids.verifier)!, f.anchors, {
				...f.options,
			});
			t.true(checked.valid, JSON.stringify(checked));
			if (!checked.valid) return;
			t.deepEqual(
				checked.chain.statements[0]?.payload.metadata?.openid_credential_verifier?.request_uris,
				["https://verifier.example/request"],
			);
			t.deepEqual(checked.chain.resolvedMetadata.openid_credential_verifier?.request_uris, [
				"https://verifier.example/approved",
			]);
		});
		test("cannot defer published values or unrelated required policies", async (t) => {
			const f = await walletFederation({
				policy: { dcql_queries: { essential: true }, required_endpoint: { essential: true } },
			});
			const result = await CorePublic.prepareTrustChainValidation(
				f.chains.get(f.ids.verifier)!,
				f.anchors,
				{
					...f.options,
					deferredClaims: [{ entityType: "openid_credential_verifier", parameter: "dcql_queries" }],
				},
			);
			t.false(result.ok);
			const other = await walletFederation({
				verifierMetadata: { dcql_queries: "invalid" },
				policy: { dcql_queries: { subset_of: [walletQuery] } },
			});
			t.false(
				(
					await CorePublic.prepareTrustChainValidation(
						other.chains.get(other.ids.verifier)!,
						other.anchors,
						{
							...other.options,
							deferredClaims: [
								{ entityType: "openid_credential_verifier", parameter: "dcql_queries" },
							],
						},
					)
				).ok,
			);
		});
		test("preparation snapshots anchors and rejects fabrication, expiry, and cancellation", async (t) => {
			const f = await walletFederation();
			const controller = new AbortController();
			const prepared = await CorePublic.prepareTrustChainValidation(
				f.chains.get(f.ids.verifier)!,
				f.anchors,
				{ ...f.options, signal: controller.signal, deferredClaims: [] },
			);
			t.true(prepared.ok);
			if (!prepared.ok) return;
			t.true(Object.isFrozen(prepared.value.resolvedMetadata));
			t.false(
				(await CorePublic.completeTrustChainValidation({ ...prepared.value })).ok,
				"A copied handle is not authenticated preparation state",
			);
			(f.anchors.get(f.ids.anchor)!.jwks.keys[0] as Record<string, unknown>).kid =
				"changed-after-preparation";
			t.true(
				(await CorePublic.completeTrustChainValidation(prepared.value)).ok,
				"Pinned evidence was snapshotted",
			);
			f.setTime(5000);
			t.false((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
			f.setTime(1500);
			controller.abort();
			t.false((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
			t.false(
				(
					await CorePublic.prepareTrustChainValidation(f.chains.get(f.ids.verifier)!, f.anchors, {
						...f.options,
						signal: controller.signal,
						deferredClaims: [],
					})
				).ok,
			);
		});
	});
};
