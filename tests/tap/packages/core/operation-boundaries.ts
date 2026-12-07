import type QUnit from "qunit";
import { InternalErrorCode, JwtTyp, MediaType } from "../../../../packages/core/src/constants.js";
import { checkNamingConstraints } from "../../../../packages/core/src/constraints/index.js";
import { federationError } from "../../../../packages/core/src/errors.js";
import {
	fetchFailure,
	isAvailabilityFailure,
} from "../../../../packages/core/src/http/fetch-failure.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { decodeEntityStatement } from "../../../../packages/core/src/jose/verify.js";
import { fetchSignedJwkSet } from "../../../../packages/core/src/jwks/signed-jwks-uri.js";
import { applyMetadataPolicy } from "../../../../packages/core/src/metadata-policy/apply.js";
import {
	ecCacheKey,
	esCacheKey,
	MemoryCache,
} from "../../../../packages/core/src/storage/cache.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import { resolveTrustChains } from "../../../../packages/core/src/trust-chain/resolve.js";
import {
	validateTrustChain,
	validateTrustChainStructure,
} from "../../../../packages/core/src/trust-chain/validate.js";
import type { EntityId } from "../../../../packages/core/src/types.js";
import { cacheStorage, collectionOptions } from "../../../storage-fixtures.js";
import { createMockFederation, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { trustChainPaths } from "../../fixtures/trust-chain-paths.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("core / shared authorization server metadata", () => {
		const valid = {
			issuer: "https://as.example",
			authorization_endpoint: "https://as.example/authorize",
			token_endpoint: "https://as.example/token",
			response_types_supported: ["code"],
		};
		test("independent parsers preserve extensions and do not insert defaults", (t) => {
			const input = {
				...valid,
				custom: { future: [1, 2] },
				require_signed_request_object: true,
				mtls_endpoint_aliases: { token_endpoint: "https://as.example/mtls/token" },
				authorization_details_types_supported: ["openid_credential"],
			};
			const parsed = CorePublic.parseOAuthAuthorizationServerMetadata(input);
			t.true(parsed.success);
			if (parsed.success) t.deepEqual(parsed.data, input);
			t.true(CorePublic.parseOAuthAuthorizationServerPublicationMetadata({}).success);
			t.false(CorePublic.parseOAuthAuthorizationServerMetadata({}).success);
			t.false(
				CorePublic.parseOAuthAuthorizationServerPublicationMetadata({
					mtls_endpoint_aliases: { token_endpoint: 17 },
				}).success,
			);
		});
		test("required endpoints follow grants including implicit and pre-authorized flows", (t) => {
			t.true(CorePublic.parseOAuthAuthorizationServerMetadata(valid).success);
			const { authorization_endpoint: _authorization, token_endpoint: _token, ...base } = valid;
			t.false(CorePublic.parseOAuthAuthorizationServerMetadata(base).success);
			t.true(
				CorePublic.parseOAuthAuthorizationServerMetadata({
					...base,
					grant_types_supported: ["implicit"],
					authorization_endpoint: valid.authorization_endpoint,
				}).success,
			);
			t.false(
				CorePublic.parseOAuthAuthorizationServerMetadata({
					...base,
					grant_types_supported: ["implicit"],
				}).success,
			);
			t.true(
				CorePublic.parseOAuthAuthorizationServerMetadata({
					...base,
					grant_types_supported: ["urn:ietf:params:oauth:grant-type:pre-authorized_code"],
					token_endpoint: valid.token_endpoint,
				}).success,
			);
			t.false(
				CorePublic.parseOAuthAuthorizationServerMetadata({
					...base,
					grant_types_supported: ["client_credentials"],
				}).success,
			);
		});
		test("known malformed fields are rejected without throwing and optional extensions remain optional", (t) => {
			for (const patch of [
				{ issuer: "bad" },
				{ issuer: "https://as.example?" },
				{ issuer: "https://as.example#" },
				{ token_endpoint: 17 },
				{ token_endpoint: "http://as.example/token" },
				{ require_signed_request_object: 1 },
				{ authorization_details_types_supported: 42 },
				{ introspection_signing_alg_values_supported: ["none"] },
				{ tls_client_certificate_bound_access_tokens: "yes" },
			])
				t.false(
					CorePublic.parseOAuthAuthorizationServerMetadata({ ...valid, ...patch }).success,
					JSON.stringify(patch),
				);
			t.true(
				CorePublic.parseOAuthAuthorizationServerMetadata({
					...valid,
					client_registration_types_supported: ["automatic", "future"],
					federation_registration_endpoint: "http://as.example/unused#fragment",
				}).success,
			);
			t.false(
				CorePublic.parseOAuthAuthorizationServerMetadata({
					...valid,
					client_registration_types_supported: ["explicit"],
				}).success,
			);
			t.true(
				CorePublic.parseOAuthAuthorizationServerPublicationMetadata({
					client_registration_types_supported: ["explicit"],
				}).success,
			);
			t.false(
				CorePublic.parseOAuthAuthorizationServerPublicationMetadata({
					client_registration_types_supported: ["explicit"],
					federation_registration_endpoint: "http://as.example/register",
				}).success,
			);
		});
		test("CIBA metadata checks declared delivery modes and DPoP excludes MAC algorithms", (t) => {
			const ciba = {
				...valid,
				grant_types_supported: ["urn:openid:params:grant-type:ciba"],
				backchannel_token_delivery_modes_supported: ["poll"],
				backchannel_authentication_endpoint: "https://as.example/backchannel",
			};
			t.true(CorePublic.parseOAuthAuthorizationServerMetadata(ciba).success);
			for (const patch of [
				{ backchannel_token_delivery_modes_supported: undefined },
				{ backchannel_token_delivery_modes_supported: ["unknown"] },
				{ backchannel_authentication_endpoint: undefined },
				{ grant_types_supported: ["authorization_code"] },
			])
				t.false(
					CorePublic.parseOAuthAuthorizationServerMetadata({ ...ciba, ...patch }).success,
					JSON.stringify(patch),
				);
			t.true(
				CorePublic.parseOAuthAuthorizationServerPublicationMetadata({
					backchannel_token_delivery_modes_supported: ["poll"],
				}).success,
			);
			for (const alg of ["none", "HS256", "HS384", "HS512"])
				t.false(
					CorePublic.parseOAuthAuthorizationServerMetadata({
						...valid,
						dpop_signing_alg_values_supported: [alg],
					}).success,
					alg,
				);
			t.true(
				CorePublic.parseOAuthAuthorizationServerMetadata({
					...valid,
					dpop_signing_alg_values_supported: ["ES256", "future-asymmetric-alg"],
				}).success,
			);
		});

		test("both independent parsers check mixed inline key usage", (t) => {
			const jwks = {
				keys: [
					{ kty: "RSA", alg: "RS256" },
					{ kty: "RSA", alg: "RSA-OAEP" },
				],
			};
			t.false(CorePublic.parseOAuthAuthorizationServerMetadata({ ...valid, jwks }).success);
			t.false(CorePublic.parseOAuthAuthorizationServerPublicationMetadata({ jwks }).success);
			t.true(
				CorePublic.parseOAuthAuthorizationServerPublicationMetadata({
					jwks: { keys: jwks.keys.map((key, i) => ({ ...key, use: i ? "enc" : "sig" })) },
				}).success,
			);
		});
	});

	module("core / independent collection logging", () => {
		test("an independent collection service does not receive Federation Entity publication recommendations", async (t) => {
			const notices: string[] = [];
			const service = new CorePublic.EntityCollectionService({
				trustAnchors: new Map(),
				options: collectionOptions({
					engine: testEngine,
					logger: {
						debug() {},
						warn() {},
						error() {},
						info: (message) => {
							notices.push(message);
						},
					},
				}),
			});
			const response = await service.handleRequest(
				new Request("https://collection.example/collect"),
			);
			t.equal(response.status, 400);
			t.false(notices.some((message) => message.includes("SHOULD also publish")));
		});
	});
	module("core / cache failure logging", () => {
		test("cache failures identify the operation and preserve the original exception", async (t) => {
			const f = await createMockFederation();
			const expired = await signEntityStatement(
				{ iss: TA_ID, sub: TA_ID, iat: 1, exp: 2, jwks: { keys: [f.taPublicKey] } },
				new SigningEntryFixture(f.taSigningKey),
			);
			for (const statement of [false, true])
				for (const operation of ["get", "set", "delete"] as const)
					for (const throwingLogger of [false, true]) {
						const clock = { now: () => 1500 };
						const base = new MemoryCache({ clock });
						const key = statement
							? await esCacheKey(TA_ID, OP_ID, testEngine)
							: await ecCacheKey(TA_ID, testEngine);
						if (operation === "delete") await base.set(key, expired, 3600);
						const original = new Error("private-cache-data");
						let failing = true;
						const cache = new Proxy(base, {
							get(target, property) {
								if (property === operation && failing)
									return async () => {
										throw original;
									};
								const value = Reflect.get(target, property);
								return typeof value === "function" ? value.bind(target) : value;
							},
						});
						const errors: unknown[][] = [];
						const logger = {
							debug() {},
							info() {},
							warn() {},
							error: (...args: unknown[]) => {
								errors.push(args);
								if (throwingLogger) throw new Error("Logger failed");
							},
						};
						const options = {
							clock,
							storage: cacheStorage(cache),
							logger,
							issuer: TA_ID,
							httpClient: async () =>
								new Response(statement ? f.taSubStatementForOp : f.taEcJwt, {
									headers: { "content-type": MediaType.EntityStatement },
								}),
						};
						const fetch = () =>
							statement
								? CorePublic.fetchSubordinateStatement(`${TA_ID}/fetch`, OP_ID, {
										...options,
										engine: testEngine,
									})
								: CorePublic.fetchEntityConfiguration(TA_ID, { ...options, engine: testEngine });
						await t.rejects(fetch(), (error: unknown) => error === original);
						t.deepEqual(errors, [
							[
								operation === "get"
									? "Failed to read the federation cache"
									: operation === "set"
										? "Failed to write the federation cache"
										: "Failed to delete an expired federation cache entry",
							],
						]);
						failing = false;
						t.true((await fetch()).ok, `${operation}: recovery remains possible`);
						t.false(JSON.stringify(errors).includes("private-cache-data"));
						t.false(JSON.stringify(errors).includes(key));
					}
		});
	});

	module("core / injected logging and key retrieval", () => {
		test("sync, async and thenable sinks cannot escape logger protection", async (t) => {
			for (const behavior of [
				"sync",
				"throw",
				"resolve",
				"reject",
				"thenable-resolve",
				"thenable-reject",
			] as const) {
				function emit(this: { calls: string[] }, message: string) {
					this.calls.push(message);
					if (behavior === "throw") throw new Error("Private sink error");
					if (behavior === "resolve") return Promise.resolve();
					if (behavior === "reject") return Promise.reject(new Error("Private sink error"));
					if (behavior === "thenable-resolve" || behavior === "thenable-reject")
						return {
							// biome-ignore lint/suspicious/noThenProperty: Exercise logger sinks returning thenables.
							then(resolve: () => void, reject: (reason: Error) => void) {
								if (behavior === "thenable-reject") reject(new Error("Private sink error"));
								else resolve();
							},
						};
				}
				const sink = { calls: [] as string[], debug: emit, info: emit, warn: emit, error: emit };
				const guarded = CorePublic.safeLogger(sink)!;
				for (const level of ["debug", "info", "warn", "error"] as const)
					t.strictEqual(guarded[level](level), undefined);
				await new Promise((resolve) => setTimeout(resolve, 0));
				t.deepEqual(
					sink.calls,
					["debug", "info", "warn", "error"],
					`${behavior}: receiver preserved and each method called once`,
				);
				t.strictEqual(CorePublic.safeLogger(sink), guarded);
			}
		});
		test("pending async logging does not delay validation or change rejection", async (t) => {
			const f = await createMockFederation();
			for (const rejecting of [false, true]) {
				let finish!: () => void;
				let sinkSettled = false;
				let calls = 0;
				const pending = new Promise<void>((resolve, reject) => {
					finish = () => {
						sinkSettled = true;
						if (rejecting) reject(new Error("Private sink error"));
						else resolve();
					};
				});
				const emit = async () => {
					calls++;
					await pending;
				};
				const logger: CorePublic.Logger = { debug: emit, info: emit, warn: emit, error: emit };
				let timeout: ReturnType<typeof setTimeout> | undefined;
				try {
					const operation = Promise.all([
						validateTrustChain([f.opEcJwt, f.taSubStatementForOp, f.taEcJwt], f.trustAnchors, {
							...f.options,
							logger,
						}),
						validateTrustChain(["malformed"], f.trustAnchors, { ...f.options, logger }),
					]);
					const results = await Promise.race([
						operation,
						new Promise<never>((_, reject) => {
							timeout = setTimeout(
								() => reject(new Error("Validation waited for the logger")),
								1000,
							);
						}),
					]);
					t.true(results[0].valid);
					t.false(results[1].valid);
					t.true(calls > 0);
					t.false(sinkSettled, "both protocol outcomes settle while the logger is still pending");
				} finally {
					if (timeout !== undefined) clearTimeout(timeout);
					finish();
				}
				await new Promise((resolve) => setTimeout(resolve, 0));
			}
		});
		test("a shared invalid authority warns once per resolution and retains every path error", async (t) => {
			const f = await trustChainPaths();
			const subject = await f.sign("subject", "subject", { authority_hints: [f.ids.a, f.ids.b] });
			const a = await f.sign("a", "a", { authority_hints: [f.ids.anchor] });
			const b = await f.sign("b", "b", { authority_hints: [f.ids.anchor] });
			const anchor = await f.sign("anchor", "anchor", {
				metadata: { federation_entity: { federation_list_endpoint: undefined } },
			});
			const documents = new Map([
				[`${f.ids.subject}/.well-known/openid-federation`, subject],
				[`${f.ids.a}/.well-known/openid-federation`, a],
				[`${f.ids.b}/.well-known/openid-federation`, b],
				[`${f.ids.anchor}/.well-known/openid-federation`, anchor],
				[`${f.ids.a}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, await f.sign("a", "subject")],
				[`${f.ids.b}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, await f.sign("b", "subject")],
			]);
			const warnings: unknown[][] = [];
			const options = {
				...f.options,
				logger: {
					debug() {},
					info() {},
					error() {},
					warn: (...args: unknown[]) => {
						warnings.push(args);
					},
				},
				httpClient: async (input: string | URL | Request) =>
					new Response(documents.get(String(input)) ?? "Not found", {
						status: documents.has(String(input)) ? 200 : 404,
						headers: { "content-type": MediaType.EntityStatement },
					}),
			};
			for (let run = 0; run < 2; run++) {
				warnings.length = 0;
				const resolved = await resolveTrustChains(f.ids.subject, f.anchors, {
					...options,
				});
				t.equal(resolved.chains.length, 0);
				t.equal(
					resolved.errors.filter((error) =>
						error.description.includes("MUST publish federation_list_endpoint"),
					).length,
					2,
					"both candidate paths retain rejection errors",
				);
				t.deepEqual(
					warnings.filter(
						(args) =>
							args[0] === "Trust Anchors and Intermediates MUST publish fetch and list endpoints",
					),
					[["Trust Anchors and Intermediates MUST publish fetch and list endpoints"]],
				);
				t.true(warnings.every((args) => args.length === 1));
			}
			const directSubject = await f.sign("subject", "subject", { authority_hints: [f.ids.anchor] });
			for (let run = 0; run < 2; run++) {
				warnings.length = 0;
				const result = await validateTrustChain(
					[directSubject, await f.sign("anchor", "subject"), anchor],
					f.anchors,
					{ ...f.options, logger: options.logger },
				);
				t.false(result.valid);
				t.equal(
					result.errors.filter(
						(error) => error.field === "metadata.federation_entity.federation_list_endpoint",
					).length,
					1,
				);
				t.equal(
					warnings.filter(
						(args) =>
							args[0] === "Trust Anchors and Intermediates MUST publish fetch and list endpoints",
					).length,
					1,
				);
			}
		});
		test("warnings identify the failed constraints or metadata stage", async (t) => {
			const f = await createMockFederation();
			const original = decodeEntityStatement(f.taSubStatementForOp);
			if (!original.ok) throw new Error("fixture");
			const scenarios = [
				{
					name: "constraints",
					claims: { constraints: { naming_constraints: { excluded: [".example.com"] } } },
					message: "Trust Chain constraints validation failed",
					code: InternalErrorCode.ConstraintViolation,
				},
				{
					name: "policy-resolution",
					claims: {
						metadata_policy: { openid_provider: { issuer: { value: OP_ID, subset_of: [OP_ID] } } },
					},
					message: "Metadata Policy resolution failed",
					code: InternalErrorCode.MetadataPolicyError,
				},
				{
					name: "policy-application",
					claims: { metadata_policy: { openid_provider: { issuer: { one_of: [TA_ID] } } } },
					message: "Metadata Policy application failed",
					code: InternalErrorCode.MetadataPolicyViolation,
				},
				{
					name: "resolved-metadata",
					claims: { metadata_policy: { openid_provider: { issuer: { value: TA_ID } } } },
					message: "Resolved metadata validation failed",
					code: InternalErrorCode.MetadataPolicyViolation,
				},
				{
					name: "first-stage",
					claims: {
						constraints: { naming_constraints: { excluded: [".example.com"] } },
						metadata_policy: { openid_provider: { issuer: { value: OP_ID, subset_of: [OP_ID] } } },
					},
					message: "Trust Chain constraints validation failed",
					code: InternalErrorCode.ConstraintViolation,
				},
			];
			for (const scenario of scenarios)
				for (const throwingLogger of [false, true]) {
					const warnings: unknown[][] = [];
					const statement = await signEntityStatement(
						{ ...original.value.payload, ...scenario.claims },
						new SigningEntryFixture(f.taSigningKey),
					);
					const chain = [f.opEcJwt, statement, f.taEcJwt];
					const expected = await validateTrustChain(chain, f.trustAnchors, {
						...f.options,
						verboseErrors: true,
					});
					const result = await validateTrustChain(chain, f.trustAnchors, {
						...f.options,
						verboseErrors: true,
						logger: {
							debug() {},
							info() {},
							error() {},
							warn: (...args: unknown[]) => {
								warnings.push(args);
								if (throwingLogger) throw new Error("Private sink error");
							},
						},
					});
					t.false(result.valid, scenario.name);
					t.deepEqual(result, expected);
					t.true(
						result.errors.some((error) => error.code === scenario.code),
						scenario.name,
					);
					t.deepEqual(warnings, [[scenario.message]], scenario.name);
					if (scenario.name === "first-stage")
						t.true(
							result.errors.some((error) => error.code === InternalErrorCode.MetadataPolicyError),
							"later errors remain in the result",
						);
				}
		});
		test("copied or unclassified fetch errors cannot enable fallback", (t) => {
			for (const classification of [
				{ kind: "transport" },
				{ kind: "timeout" },
				{ kind: "http", status: 503 },
			] as const) {
				const original = fetchFailure(
					federationError(InternalErrorCode.Network, "Unavailable"),
					classification,
				);
				t.true(isAvailabilityFailure(original));
				t.false(isAvailabilityFailure({ ...original }));
				t.false(isAvailabilityFailure(structuredClone(original)));
				t.false(isAvailabilityFailure(JSON.parse(JSON.stringify(original))));
			}
			t.false(isAvailabilityFailure(federationError(InternalErrorCode.Network, "Unclassified")));
			for (const kind of ["response", "cancelled"] as const)
				t.false(
					isAvailabilityFailure(
						fetchFailure(federationError(InternalErrorCode.Network, "Rejected"), { kind }),
					),
				);
		});

		test("logging uses messages only and cannot change operation results", async (t) => {
			const messages: unknown[][] = [];
			const logger: CorePublic.Logger = {
				debug: (...args) => {
					messages.push(args);
				},
				info: (...args) => {
					messages.push(args);
				},
				warn: (...args) => {
					messages.push(args);
				},
				error: (...args) => {
					messages.push(args);
				},
			};
			for (const level of ["debug", "info", "warn", "error"] as const)
				CorePublic.safeLogger(logger)?.[level]("A useful message");
			t.deepEqual(
				messages,
				Array.from({ length: 4 }, () => ["A useful message"]),
			);
			t.strictEqual(CorePublic.safeLogger(logger), CorePublic.safeLogger(logger));
			t.strictEqual(CorePublic.safeLogger(undefined), undefined);
			const fail = () => {
				throw new Error("Host logger failed");
			};
			const throwing = { debug: fail, info: fail, warn: fail, error: fail };
			const f = await createMockFederation();
			const chain = [f.opEcJwt, f.taSubStatementForOp, f.taEcJwt];
			t.true(
				(await validateTrustChain(chain, f.trustAnchors, { ...f.options, logger: throwing })).valid,
			);
			t.false(
				(
					await validateTrustChain(["malformed"], f.trustAnchors, {
						engine: testEngine,
						logger: throwing,
					})
				).valid,
			);
		});

		test("known authorities require both endpoints without requiring an anchor EC", async (t) => {
			const f = await createMockFederation();
			const decoded = decodeEntityStatement(f.taEcJwt);
			if (!decoded.ok) throw new Error("fixture");
			for (const missing of [
				["federation_fetch_endpoint"],
				["federation_list_endpoint"],
				["federation_fetch_endpoint", "federation_list_endpoint"],
			]) {
				const metadata = structuredClone(decoded.value.payload.metadata!);
				for (const field of missing) delete metadata.federation_entity![field];
				const jwt = await signEntityStatement(
					{ ...decoded.value.payload, metadata },
					new SigningEntryFixture(f.taSigningKey),
				);
				for (const chain of [[jwt], [f.opEcJwt, f.taSubStatementForOp, jwt]]) {
					for (const validate of [validateTrustChain, validateTrustChainStructure]) {
						const result = await validate(chain, f.trustAnchors, {
							...f.options,
							verboseErrors: true,
						});
						t.false(result.valid);
						for (const field of missing)
							t.true(
								result.errors.some(
									(error) => error.field === `metadata.federation_entity.${field}`,
								),
							);
					}
					t.false(
						(
							await CorePublic.prepareTrustChainValidation(chain, f.trustAnchors, {
								...f.options,
								deferredClaims: [],
							})
						).ok,
					);
				}
				const warnings: unknown[][] = [];
				const resolved = await resolveTrustChains(OP_ID, f.trustAnchors, {
					...f.options,
					logger: {
						debug() {},
						info() {},
						error() {},
						warn: (...args) => {
							warnings.push(args);
						},
					},
					httpClient: async (input, init) =>
						String(input).startsWith(TA_ID) && String(input).includes(".well-known")
							? new Response(jwt, { headers: { "content-type": MediaType.EntityStatement } })
							: f.httpClient(input, init),
				});
				t.equal(resolved.chains.length, 0);
				t.true(warnings.some((args) => String(args[0]).includes("MUST publish")));
				t.true(warnings.every((args) => args.length === 1));
			}
			t.true(
				(await validateTrustChain([f.opEcJwt, f.taSubStatementForOp], f.trustAnchors, f.options))
					.valid,
			);
			const paths = await trustChainPaths();
			const chain = await paths.chain(["subject", "a", "anchor"]);
			const middle = decodeEntityStatement(paths.options.entityConfigurations.get(paths.ids.a)!);
			if (!middle.ok) throw new Error("fixture");
			const metadata = structuredClone(middle.value.payload.metadata!);
			delete metadata.federation_entity!.federation_list_endpoint;
			paths.options.entityConfigurations.set(
				paths.ids.a,
				await signEntityStatement(
					{ ...middle.value.payload, metadata },
					new SigningEntryFixture(paths.keys.a.privateKey),
				),
			);
			const result = await validateTrustChain(chain, paths.anchors, {
				...paths.options,
			});
			t.false(result.valid);
			t.true(
				result.errors.some(
					(error) => error.field === "metadata.federation_entity.federation_list_endpoint",
				),
			);
		});

		test("signed JWK Set success requires exactly HTTP 200", async (t) => {
			const f = await createMockFederation();
			const jwt = await signEntityStatement(
				{ iss: OP_ID, sub: OP_ID, keys: [f.opPublicKey] },
				new SigningEntryFixture(f.opSigningKey),
				{ typ: JwtTyp.JwkSet },
			);
			for (const status of [200, 201, 202, 206]) {
				const result = await fetchSignedJwkSet(
					`${OP_ID}/keys`,
					{ keys: [f.opPublicKey] },
					{
						engine: testEngine,
						expectedIssuer: OP_ID,
						expectedOwner: OP_ID,
						httpClient: async () =>
							new Response(jwt, { status, headers: { "content-type": MediaType.JwkSet } }),
					},
				);
				t.equal(result.ok, status === 200, `HTTP ${status}`);
			}
		});

		test("key fallback is limited to availability failures", async (t) => {
			const f = await createMockFederation();
			const signer = new SigningEntryFixture(f.opSigningKey);
			const payload = { iss: OP_ID, sub: OP_ID, keys: [f.opPublicKey] };
			const signed = await signEntityStatement(payload, signer, { typ: JwtTyp.JwkSet });
			const rogue = await generateSigningKey();
			const forged = await signEntityStatement(
				payload,
				new SigningEntryFixture({ ...rogue.privateKey, kid: f.opPublicKey.kid }),
				{ typ: JwtTyp.JwkSet },
			);
			const badOwner = await signEntityStatement({ ...payload, sub: TA_ID }, signer, {
				typ: JwtTyp.JwkSet,
			});
			const badShape = await signEntityStatement({ iss: OP_ID, sub: OP_ID }, signer, {
				typ: JwtTyp.JwkSet,
			});
			const badTyp = await signEntityStatement(payload, signer);
			for (const scenario of [
				...[404, 410, 500, 502, 503, 504].map((status) => ({
					name: `HTTP ${status}`,
					status,
					fallback: true,
				})),
				...[201, 206, 401, 403, 501].map((status) => ({
					name: `HTTP ${status}`,
					status,
					fallback: false,
				})),
				{ name: "transport", fallback: true },
				{ name: "timeout", fallback: true },
				{ name: "cancelled", fallback: false },
				{ name: "signature", body: forged, fallback: false },
				{ name: "owner", body: badOwner, fallback: false },
				{ name: "schema", body: badShape, fallback: false },
				{ name: "type", body: badTyp, fallback: false },
				{ name: "content-type", fallback: false },
				{ name: "no-body", body: null, fallback: false },
				{ name: "empty-content", body: "", fallback: false },
				{ name: "oversized", fallback: false },
				{ name: "body-error", fallback: false },
			]) {
				let calls = 0;
				const controller = new AbortController();
				const result = await CorePublic.resolveEntityKeys(
					{ signed_jwks_uri: `${OP_ID}/signed`, jwks_uri: `${OP_ID}/plain` },
					{ keys: [f.opPublicKey] },
					{
						expectedIssuer: OP_ID,
						expectedOwner: OP_ID,
						allowFallback: true,
						signal: controller.signal,
						httpTimeoutMs: 10,
						...(scenario.name === "oversized"
							? { engine: testEngine, maxResponseBytes: 10 }
							: { engine: testEngine }),
						httpClient: async (input, init) => {
							calls++;
							if (String(input).endsWith("/plain"))
								return new Response(JSON.stringify({ keys: [f.opPublicKey] }), {
									headers: { "content-type": "application/json" },
								});
							if (scenario.name === "transport") throw new TypeError("Network failed");
							if (scenario.name === "cancelled") {
								controller.abort();
								throw new DOMException("Cancelled", "AbortError");
							}
							if (scenario.name === "timeout")
								return new Promise((_, reject) =>
									init?.signal?.addEventListener(
										"abort",
										() => reject(new DOMException("Timed out", "AbortError")),
										{ once: true },
									),
								);
							const body =
								scenario.name === "body-error"
									? new ReadableStream({
											start(c) {
												c.error(new Error("Body failed"));
											},
										})
									: "body" in scenario
										? scenario.body
										: signed;
							return new Response(body, {
								status: "status" in scenario ? scenario.status : 200,
								headers: {
									"content-type":
										scenario.name === "content-type"
											? `${MediaType.JwkSet}; charset=utf-16`
											: MediaType.JwkSet,
								},
							});
						},
					},
				);
				t.equal(result.ok, scenario.fallback, scenario.name);
				t.equal(
					calls,
					scenario.fallback ? 2 : 1,
					`${scenario.name}: lower source fetched only when allowed`,
				);
			}
			for (const metadata of [
				{ signed_jwks_uri: "http://op.example/keys", jwks_uri: `${OP_ID}/plain` },
				{ jwks: { keys: [null] }, jwks_uri: `${OP_ID}/plain` },
			]) {
				let calls = 0;
				const result = await CorePublic.resolveEntityKeys(
					metadata,
					{ keys: [f.opPublicKey] },
					{
						engine: testEngine,
						expectedIssuer: OP_ID,
						expectedOwner: OP_ID,
						allowFallback: true,
						httpClient: async () => {
							calls++;
							throw new Error("Unexpected fetch");
						},
					},
				);
				t.false(result.ok);
				t.equal(calls, 0);
			}
		});
	});

	test("replay records have bounded keys and claim identifiers atomically", async (t) => {
		let time = 100;
		const store = new MemoryReplayStore({
			engine: testEngine,
			clock: { now: () => time },
			maxEntries: 2,
		});
		const claim = {
			issuer: "https://issuer.example",
			audience: "https://aud.example",
			jti: "x".repeat(380000),
			expiresAt: 110,
		};
		const results = await Promise.all([store.useJti(claim), store.useJti(claim)]);
		t.equal(results.filter(Boolean).length, 1);
		const keys = [...(store as unknown as { entries: Map<string, number> }).entries.keys()];
		t.equal(keys[0]?.length, 64);
		t.true(await store.useJti({ ...claim, audience: "https://other.example" }));
		await t.rejects(store.useJti({ ...claim, jti: "new" }));
		time = 111;
		t.true(await store.useJti({ ...claim, expiresAt: 120 }));
	});
	test("remote OAuth errors keep their classification and safe public boundary", async (t) => {
		const { toPublicError } = await import("../../../../packages/core/src/http.js");
		const { fetchEntityCollection } = await import("../../../../packages/core/src/index.js");
		for (const code of ["access_denied", "slow_down", "ERR_SIGNATURE_INVALID", "invalid_request"]) {
			const result = await fetchEntityCollection(
				"https://collection.example",
				{},
				{
					engine: testEngine,
					httpClient: async () =>
						new Response(JSON.stringify({ error: code, error_description: "Remote explanation" }), {
							status: 400,
							headers: { "content-type": "application/json" },
						}),
				},
			);
			t.false(result.ok);
			if (!result.ok) {
				t.equal(result.error.code, code === "invalid_request" ? code : "ERR_REMOTE_RESPONSE");
				if (code === "invalid_request") t.strictEqual(result.error.remoteError, undefined);
				else t.deepEqual(result.error.remoteError, { code, status: 400 });
				t.equal(result.error.description, "Remote explanation");
				if (code !== "invalid_request") t.equal(toPublicError(result.error).code, "server_error");
			}
		}
	});
	test("collection custom names survive refresh projection and client parsing", async (t) => {
		const { EntityCollectionService, fetchEntityCollection, ok, EntityIdSchema } = await import(
			"../../../../packages/core/src/index.js"
		);
		const { walletFederation } = await import("../../fixtures/wallet.js");
		const f = await walletFederation();
		const infoClaims = ["display_name#v2", "description#long"];
		const svc = new EntityCollectionService({
			trustAnchors: f.anchors,
			options: collectionOptions({ engine: testEngine, clock: f.clock }),
			infoClaims,
			defaultInfoClaims: ["display_name#v2"],
			collector: async () =>
				ok([
					{
						entity: {
							entity_id: EntityIdSchema.parse(f.ids.issuer),
							entity_infos: {
								openid_credential_issuer: {
									"display_name#v2": "Label",
									"description#long#de": "Beschreibung",
									contacts: ["contact@example.com"],
								},
							},
						},
						expiresAt: 2000,
					},
				]),
		});
		t.true((await svc.refresh(f.ids.anchor)).ok);
		const page = await svc.query({ trustAnchor: f.ids.anchor });
		t.true(page.ok);
		if (page.ok) {
			t.deepEqual(page.value.entities[0]?.entity_infos?.openid_credential_issuer, {
				"display_name#v2": "Label",
			});
			const parsed = await fetchEntityCollection(
				"https://collection.example",
				{},
				{
					engine: testEngine,
					infoClaims,
					httpClient: async () =>
						new Response(JSON.stringify(page.value), {
							headers: { "content-type": "application/json" },
						}),
				},
			);
			t.true(parsed.ok);
		}
		const selected = await svc.query({
			trustAnchor: f.ids.anchor,
			infoClaims: ["description#long"],
			locale: ["de"],
		});
		t.true(selected.ok);
		if (selected.ok)
			t.deepEqual(selected.value.entities[0]?.entity_infos?.openid_credential_issuer, {
				"description#long#de": "Beschreibung",
			});
		const empty = await svc.query({ trustAnchor: f.ids.anchor, entityClaims: [] });
		t.true(empty.ok);
		if (empty.ok)
			t.deepEqual(empty.value.entities, [{ entity_id: EntityIdSchema.parse(f.ids.issuer) }]);
		t.throws(
			() =>
				new EntityCollectionService({
					trustAnchors: f.anchors,
					defaultInfoClaims: ["unsupported"],
					options: collectionOptions({ engine: testEngine }),
				}),
		);
		const bad = new EntityCollectionService({
			trustAnchors: f.anchors,
			options: collectionOptions({ engine: testEngine, clock: f.clock }),
			collector: async () =>
				ok([
					{
						entity: {
							entity_id: EntityIdSchema.parse(f.ids.issuer),
							entity_infos: { openid_credential_issuer: { "display_name#de_DE": "bad" } },
						},
						expiresAt: 2000,
					},
				]),
		});
		t.false((await bad.refresh(f.ids.anchor)).ok);
	});

	test("superior metadata outputs do not share mutable objects with callers", (t) => {
		const override = { custom: { settings: { selected: ["a"] } } };
		const result = applyMetadataPolicy({ custom: {} }, {}, override);
		t.true(result.ok);
		if (result.ok) (result.value.custom as typeof override.custom).settings.selected.push("b");
		t.deepEqual(override.custom.settings.selected, ["a"]);
	});

	test("object value and default policies compare complete JSON values", async (t) => {
		const { operators } = await import(
			"../../../../packages/core/src/metadata-policy/operators.js"
		);
		const { FederationMetadataPolicySchema } = await import(
			"../../../../packages/core/src/index.js"
		);
		for (const name of ["value", "default"]) {
			const object = { keys: [{ kty: "example", kid: "1" }], nested: { x: 1, y: true } };
			const policy = { custom: { settings: { [name]: object } } };
			t.true(FederationMetadataPolicySchema.safeParse(policy).success);
			const result = applyMetadataPolicy({ custom: {} as Record<string, unknown> }, policy);
			t.true(result.ok);
			if (result.ok) {
				t.deepEqual((result.value.custom as Record<string, unknown>).settings, object);
				((result.value.custom as Record<string, unknown>).settings as typeof object).nested.x = 9;
			}
			t.equal(object.nested.x, 1);
			t.true(operators[name]!.merge({ a: 1, b: { x: 2 } }, { b: { x: 2 }, a: 1 }).ok);
			t.false(operators[name]!.merge({ a: 1 }, { a: 2 }).ok);
			t.false(operators[name]!.apply(undefined, { value: Infinity }).ok);
		}
		const removal = applyMetadataPolicy(
			{ custom: { settings: { a: 1 } } },
			{ custom: { settings: { value: null } } },
		);
		t.true(removal.ok);
		if (removal.ok) t.deepEqual(removal.value.custom, {});
	});
	test("JWK registry extensions remain ineligible without verification permission", async (t) => {
		const { JWKSchema, selectVerificationKey } = await import(
			"../../../../packages/core/src/index.js"
		);
		const key = (await generateSigningKey()).publicKey;
		for (const extension of [{ use: "custom-use" }, { key_ops: ["custom-op"] }]) {
			const candidate = { ...key, ...extension };
			t.true(JWKSchema.safeParse(candidate).success);
			t.strictEqual(
				selectVerificationKey({ kid: key.kid!, alg: "ES256" }, { keys: [candidate] }),
				undefined,
			);
		}
		t.ok(
			selectVerificationKey(
				{ kid: key.kid!, alg: "ES256" },
				{ keys: [{ ...key, key_ops: ["verify", "custom-op"] }] },
			),
		);
	});
	test("entity type enumeration preserves framework extensions", async (t) => {
		const { getEntityTypes } = await import("../../../../packages/core/src/index.js");
		t.deepEqual(getEntityTypes({ federation_entity: {}, "https://example.com/role": {} }), [
			"federation_entity",
			"https://example.com/role",
		]);
	});
	test("historical keys retain extensions and reject private material", async (t) => {
		const { HistoricalKeysPayloadSchema } = await import(
			"../../../../packages/core/src/schemas/endpoints.js"
		);

		const key = await generateSigningKey();
		const payload = {
			iss: "https://a.example",
			iat: 0,
			keys: [{ ...key.publicKey, exp: -0.5 }],
			extra: { reason: "archive" },
		};
		t.deepEqual(HistoricalKeysPayloadSchema.parse(payload) as unknown, payload);
		t.false(
			HistoricalKeysPayloadSchema.safeParse({ ...payload, keys: [{ ...key.privateKey, exp: 0 }] })
				.success,
		);
		t.true(
			HistoricalKeysPayloadSchema.safeParse({
				...payload,
				keys: [{ kty: "future-key", kid: "future", exp: 0 }],
			}).success,
		);
	});
	test("resolved policy arrays are detached from reusable policy inputs", (t) => {
		const policy = { openid_provider: { claims_supported: { value: ["name"] } } };
		const result = applyMetadataPolicy({ openid_provider: {} }, policy);
		t.true(result.ok);
		if (result.ok) (result.value.openid_provider!.claims_supported as string[]).push("email");
		t.deepEqual(policy.openid_provider.claims_supported.value, ["name"]);
		const second = applyMetadataPolicy({ openid_provider: {} }, policy);
		t.true(second.ok);
		if (second.ok) t.deepEqual(second.value.openid_provider!.claims_supported, ["name"]);
		t.false(checkNamingConstraints({}, "not a URL" as EntityId));
	});
	test("extended list envelopes preserve deployment extensions", async (t) => {
		const { ExtendedListResponseSchema } = await import("../../../../packages/core/src/index.js");
		const response = { immediate_subordinate_entities: [], example: { version: 3 } };
		t.deepEqual(ExtendedListResponseSchema.parse(response), response);
	});
	test("supplied chains have a configurable early statement budget", async (t) => {
		const {
			validateTrustChain,
			prepareTrustChainValidation,
			signEntityStatement,
			entityId,
			createTrustAnchorSet,
		} = await import("../../../../packages/core/src/index.js");
		const { validateTrustChainStructure } = await import(
			"../../../../packages/core/src/trust-chain/validate.js"
		);
		const overflow = new Array<string>(101).fill("malformed");
		for (const validate of [validateTrustChain, validateTrustChainStructure]) {
			const result = await validate(overflow, new Map(), { engine: testEngine });
			t.false(result.valid);
			if (!result.valid) t.true(result.errors[0]!.message.includes("maxChainLength"));
		}
		t.false(
			(
				await prepareTrustChainValidation(overflow, new Map(), {
					engine: testEngine,
					deferredClaims: [],
				})
			).ok,
		);
		for (const maxChainLength of [0, -1, 1.5, NaN, Infinity]) {
			const result = await validateTrustChain(["malformed"], new Map(), {
				engine: testEngine,
				maxChainLength,
			});
			t.false(result.valid);
			if (!result.valid) t.true(result.errors[0]!.message.includes("maxChainLength"));
		}
		const key = await generateSigningKey();
		const signer = new SigningEntryFixture(key.privateKey);
		for (const length of [99, 100, 101]) {
			const ids = Array.from({ length: length - 1 }, (_, i) =>
				entityId(`https://chain-${i}.example`),
			);
			const anchor = ids[ids.length - 1]!;
			const jwks = { keys: [key.publicKey] };
			const statements: string[] = [];
			const entityConfigurations = new Map<string, string>();
			const sign = (iss: string, sub: string, rest: Record<string, unknown> = {}) =>
				signEntityStatement({ iss, sub, iat: 1, exp: 1000, jwks, ...rest }, signer);
			statements.push(
				await sign(ids[0]!, ids[0]!, {
					authority_hints: [ids[1]],
					metadata: { federation_entity: { organization_name: "Member" } },
				}),
			);
			for (let i = 1; i < ids.length; i++) {
				statements.push(await sign(ids[i]!, ids[i - 1]!));
				if (i < ids.length - 1)
					entityConfigurations.set(
						ids[i]!,
						await sign(ids[i]!, ids[i]!, {
							authority_hints: [ids[i + 1]],
							metadata: {
								federation_entity: {
									federation_fetch_endpoint: `${ids[i]}/fetch`,
									federation_list_endpoint: `${ids[i]}/list`,
								},
							},
						}),
					);
			}
			statements.push(
				await sign(anchor, anchor, {
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${anchor}/fetch`,
							federation_list_endpoint: `${anchor}/list`,
						},
					},
				}),
			);
			const anchors = createTrustAnchorSet([{ entityId: anchor, jwks }]);
			t.equal(
				(
					await validateTrustChain(statements, anchors, {
						engine: testEngine,
						clock: { now: () => 100 },
						entityConfigurations,
						maxTotalFetches: 0,
					})
				).valid,
				length <= 100,
			);
			if (length === 101)
				t.true(
					(
						await validateTrustChain(statements, anchors, {
							engine: testEngine,
							clock: { now: () => 100 },
							maxChainLength: 101,
							entityConfigurations,
							maxTotalFetches: 0,
						})
					).valid,
				);
		}
	});
	test("combined statement schemas require keys without restricting generic JWT decoding", async (t) => {
		const { BaseEntityStatementSchema, EntityStatementPayloadSchema } = await import(
			"../../../../packages/core/src/schemas/entity-statement.js"
		);
		const { signEntityStatement, decodeEntityStatement } = await import(
			"../../../../packages/core/src/index.js"
		);
		const key = await generateSigningKey();
		const claims = { iss: "https://a.example", sub: "https://a.example", iat: 1, exp: 2 };
		for (const schema of [BaseEntityStatementSchema, EntityStatementPayloadSchema]) {
			t.false(schema.safeParse(claims).success);
			t.true(schema.safeParse({ ...claims, jwks: { keys: [key.publicKey] } }).success);
		}
		const jwt = await signEntityStatement(
			{ iss: claims.iss, iat: 1, keys: [] },
			new SigningEntryFixture(key.privateKey),
			{ typ: "jwk-set+jwt" },
		);
		t.true(decodeEntityStatement(jwt).ok);
	});
	test("signing reserves algorithm, key and type headers", async (t) => {
		const { signEntityStatement } = await import("../../../../packages/core/src/index.js");
		const { decodeEntityStatement } = await import("../../../../packages/core/src/index.js");
		const key = await generateSigningKey();
		const signer = new SigningEntryFixture(key.privateKey);
		for (const name of ["alg", "kid", "typ"]) {
			await t.rejects(
				signEntityStatement({}, signer, { extraHeaders: { [name]: undefined } }),
				/must not override/,
			);
		}
		const jwt = await signEntityStatement({}, signer, {
			typ: "example+jwt",
			extraHeaders: { example: true },
		});
		const header = decodeEntityStatement(jwt);
		t.true(header.ok);
		if (header.ok) {
			t.equal(header.value.header.typ, "example+jwt");
			t.equal(header.value.header.example, true);
		}
	});
};
