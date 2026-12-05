import { createFederationRequest } from "@oidfed/core";
import type { KeyringEntry } from "@oidfed/crypto";
import type QUnit from "qunit";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	entityId,
	err,
	FederationErrorCode,
	type FederationOptions,
	federationError,
	type HttpClient,
	MediaType,
	ok,
	signEntityStatement,
	type ValidatedTrustChain,
} from "../../../../packages/core/src/index.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import {
	OAuthAuthorizationServerRole,
	OAuthClientRole,
	OidcProviderRole,
	OidcRelyingPartyRole,
} from "../../../../packages/oidc/src/index.js";
import { RequestObjectTyp } from "../../../../packages/oidc/src/registration/constants.js";
import { createExplicitRegistrationHandler } from "../../../../packages/oidc/src/registration/explicit-endpoint.js";
import { processExplicitRegistration } from "../../../../packages/oidc/src/registration/explicit-server.js";
import { replayStorage } from "../../../storage-fixtures.js";
import {
	FixtureCrypto,
	fixtureCryptoFromRead,
	fixtureRoleContext,
	instrumentSigningEntry,
	PurposeBindingsFixture,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { trustChainPaths } from "../../fixtures/trust-chain-paths.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("oidc / effective registration signing keys", () => {
		for (const type of ["openid_relying_party", "oauth_client"] as const) {
			test(`${type}: Request Objects use completed and replaced protocol keys`, async (t) => {
				for (const mode of ["completed", "replaced", "policy", "stale"] as const) {
					const f = await signingFixture(type, mode);
					const result = await f.client.createAuthorizationRequest(
						f.discovery,
						{ response_type: "code", redirect_uri: `${f.ids.subject}/cb` },
						f.anchors,
					);
					t.equal(
						result.ok,
						mode !== "stale",
						`${mode}: ${result.ok ? "created" : result.error.description}`,
					);
					t.equal(f.signs(), mode === "stale" ? 0 : 1);
					if (result.ok) {
						const verified = await CorePublic.verifyProtocolJwt(
							result.value.requestObjectJwt,
							{ keys: [f.keys.b.publicKey] },
							{ expectedTyp: RequestObjectTyp, ...f.options },
						);
						t.true(verified.ok, "request verifies with the resolved key");
					}
				}
			});
			test(`${type}: PAR checks the assertion signer against effective keys before sending`, async (t) => {
				for (const stale of [false, true]) {
					const f = await signingFixture(type, "replaced", stale);
					const result = await f.client.createAuthorizationRequest(
						f.discovery,
						{ response_type: "code", redirect_uri: `${f.ids.subject}/cb` },
						f.anchors,
						{ requestDelivery: "par" },
					);
					t.equal(result.ok, !stale, result.ok ? "PAR created" : result.error.description);
					t.equal(
						f.assertions.length,
						stale ? 0 : 1,
						"stale assertion signer never reaches transport",
					);
					if (!stale) {
						const verified = await CorePublic.verifyProtocolJwt(
							f.assertions[0]!,
							{ keys: [f.keys.b.publicKey] },
							{ expectedTyp: "JWT", ...f.options },
						);
						t.true(verified.ok, "assertion verifies with the resolved key");
					}
				}
			});
		}
		async function signingFixture(
			type: "openid_relying_party" | "oauth_client",
			mode: "completed" | "replaced" | "policy" | "stale",
			staleAssertion = false,
		) {
			const f = await trustChainPaths();
			const serverType = type === "oauth_client" ? "oauth_authorization_server" : "openid_provider";
			const metadata = {
				redirect_uris: [`${f.ids.subject}/cb`],
				client_registration_types: ["automatic"],
				token_endpoint_auth_method: "private_key_jwt",
				...(mode === "completed" ? {} : { jwks: { keys: [f.keys.subject.publicKey] } }),
			};
			const chain = await f.chain(["subject", "anchor"], {
				subjectClaims: { metadata: { [type]: metadata } },
			});
			chain[1] = await f.sign(
				"anchor",
				"subject",
				mode === "policy"
					? { metadata_policy: { [type]: { jwks: { value: { keys: [f.keys.b.publicKey] } } } } }
					: { metadata: { [type]: { jwks: { keys: [f.keys.b.publicKey] } } } },
			);
			const serverChain = await f.chain(["a", "anchor"], {
				subjectClaims: {
					metadata: {
						[serverType]: {
							issuer: f.ids.a,
							authorization_endpoint: `${f.ids.a}/authorize`,
							token_endpoint: `${f.ids.a}/token`,
							jwks: { keys: [f.keys.a.publicKey] },
							response_types_supported: ["code"],
							subject_types_supported: ["public"],
							id_token_signing_alg_values_supported: ["RS256", "ES256"],
							client_registration_types_supported: ["automatic"],
							pushed_authorization_request_endpoint: `${f.ids.a}/par`,
							token_endpoint_auth_methods_supported: ["private_key_jwt"],
						},
					},
				},
			});
			const documents = new Map([
				[`${f.ids.subject}/.well-known/openid-federation`, chain[0]!],
				[`${f.ids.anchor}/.well-known/openid-federation`, chain[2]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, chain[1]!],
			]);
			const assertions: string[] = [];
			const options: FederationOptions = {
				...f.options,
				httpClient: async (input, init) => {
					const request = input instanceof Request ? input : createFederationRequest(input, init);
					const url = new URL(request.url);
					url.searchParams.delete("iss");
					if (url.pathname === "/par") {
						assertions.push(
							new URLSearchParams(await request.text()).get("client_assertion") ?? "",
						);
						return Response.json(
							{ request_uri: "urn:example:par", expires_in: 60 },
							{ status: 201 },
						);
					}
					const document = documents.get(url.toString());
					return new Response(document ?? "missing", {
						status: document ? 200 : 404,
						headers: { "content-type": MediaType.EntityStatement },
					});
				},
			};
			const discovered = await CorePublic.discoverEntityFromChain(
				f.ids.a,
				serverChain,
				f.anchors,
				options,
			);
			if (!discovered.ok) throw new Error(discovered.error.description);
			const signer = new SigningEntryFixture(
				mode === "stale" ? f.keys.subject.privateKey : f.keys.b.privateKey,
			);
			let signs = 0;
			const counted: KeyringEntry = instrumentSigningEntry(signer, (...args) => {
				signs++;
				return signer.signJwt(...args);
			});
			const Role = type === "oauth_client" ? OAuthClientRole : OidcRelyingPartyRole;
			const client = new Role({
				metadata,
				signing: new PurposeBindingsFixture({
					requestObjectSigner: counted,
					clientAssertionSigner: new SigningEntryFixture(
						staleAssertion ? f.keys.subject.privateKey : f.keys.b.privateKey,
					),
				}),
			});
			await client.initialize(
				fixtureRoleContext(client, {
					entityId: f.ids.subject,
					authorityHints: [f.ids.anchor],
					crypto: FixtureCrypto.fromJWK(f.keys.subject.privateKey),
					options,
				}),
			);
			return { ...f, client, options, discovery: discovered.value, assertions, signs: () => signs };
		}
	});
	module("oidc / OAuth registration profiles", () => {
		async function fixture(completeAtSuperior = false) {
			const f = await trustChainPaths();
			const clientMetadata = {
				redirect_uris: [`${f.ids.subject}/callback`],
				client_registration_types: ["automatic", "explicit"],
				jwks: { keys: [f.keys.b.publicKey] },
				token_endpoint_auth_method: "private_key_jwt",
			};
			const serverMetadata = {
				issuer: f.ids.a,
				authorization_endpoint: `${f.ids.a}/authorize`,
				token_endpoint: `${f.ids.a}/token`,
				response_types_supported: ["code"],
				client_registration_types_supported: ["automatic", "explicit"],
				federation_registration_endpoint: `${f.ids.a}/registration`,
			};
			const clientChain = await f.chain(["subject", "anchor"], {
				subjectClaims: {
					metadata: {
						oauth_client: completeAtSuperior
							? { ...clientMetadata, redirect_uris: undefined }
							: clientMetadata,
					},
				},
			});
			if (completeAtSuperior)
				clientChain[1] = await f.sign("anchor", "subject", {
					metadata: { oauth_client: { redirect_uris: clientMetadata.redirect_uris } },
					metadata_policy: { oauth_client: { client_name: { value: "Alliance client" } } },
				});
			const serverChain = await f.chain(["a", "anchor"], {
				subjectClaims: { metadata: { oauth_authorization_server: serverMetadata } },
			});
			const documents = new Map<string, string>([
				[`${f.ids.subject}/.well-known/openid-federation`, clientChain[0]!],
				[`${f.ids.a}/.well-known/openid-federation`, serverChain[0]!],
				[`${f.ids.anchor}/.well-known/openid-federation`, clientChain[2]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, clientChain[1]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.a)}`, serverChain[1]!],
			]);
			let registrations = 0;
			let selections = 0;
			let posts = 0;
			let allow = true;
			const persisted: Record<string, unknown>[] = [];
			const options: FederationOptions = {
				...f.options,
				chainSelection: (chains) => {
					selections++;
					return chains[0]!;
				},
				httpClient: async (input, init) => {
					const request = input instanceof Request ? input : createFederationRequest(input, init);
					const url = new URL(request.url);
					url.searchParams.delete("iss");
					if (url.pathname === "/registration") {
						posts++;
						return server.processExplicitRegistration(request);
					}
					const document = documents.get(url.toString());
					return document
						? new Response(document, { headers: { "content-type": MediaType.EntityStatement } })
						: new Response("missing", { status: 404 });
				},
			};
			const server = new OAuthAuthorizationServerRole({
				metadata: serverMetadata,

				registrationManagement: "read-only",
				beforeRegistration: () =>
					allow
						? ok(undefined)
						: err(federationError(FederationErrorCode.InvalidRequest, "Accreditation denied")),
				onRegistration: async (_id, metadata) => {
					registrations++;
					persisted.push(metadata);
				},
				registrationProtocolAdapter: {
					validateClientMetadata: () => ok(undefined),
					enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
						const metadata = responseMetadata[context.clientMetadataType] ?? {};
						return {
							...responseMetadata,
							[context.clientMetadataType]: {
								...metadata,
								registration_access_token: "read-only",
								registration_client_uri: `${f.ids.a}/client`,
							},
						};
					},
				},
			});
			await server.initialize(
				fixtureRoleContext(server, {
					storage: replayStorage(
						new MemoryReplayStore({ engine: testEngine, clock: f.options.clock }),
					),
					entityId: f.ids.a,
					crypto: FixtureCrypto.fromJWK(f.keys.a.privateKey),
					trustAnchors: f.anchors,
					options,
				}),
			);
			const client = new OAuthClientRole({
				metadata: completeAtSuperior
					? { ...clientMetadata, redirect_uris: undefined }
					: clientMetadata,
				signing: new PurposeBindingsFixture({
					requestObjectSigner: new SigningEntryFixture(f.keys.b.privateKey),
				}),
				includePeerTrustChain: true,
			});
			await client.initialize(
				fixtureRoleContext(client, {
					entityId: f.ids.subject,
					authorityHints: [f.ids.anchor],
					crypto: FixtureCrypto.fromJWK(f.keys.subject.privateKey),
					trustAnchors: f.anchors,
					options,
				}),
			);
			return {
				...f,
				options,
				client,
				server,
				clientChain,
				serverChain,
				clientMetadata,
				documents,
				persisted,
				count: () => ({ registrations, selections, posts }),
				allow: (value: boolean) => {
					allow = value;
				},
			};
		}
		test("OAuth-only roles perform automatic and explicit registration, including peer chains and superior completion", async (t) => {
			for (const completed of [false, true]) {
				const f = await fixture(completed);
				const automatic = await f.client.automaticallyRegister({
					authorizationServerEntityId: f.ids.a,
					redirect_uri: `${f.ids.subject}/callback`,
					scope: "accounts.read",
				});
				t.true(automatic.ok, JSON.stringify(automatic));
				if (!automatic.ok) continue;
				const processed = await f.server.processAutomaticRegistration(
					automatic.value.requestObjectJwt,
				);
				t.true(processed.ok, JSON.stringify(processed));
				if (processed.ok) {
					t.strictEqual(
						processed.value.resolvedRpMetadata.subject_type,
						undefined,
						"no OIDC subject default",
					);
					t.deepEqual(
						processed.value.protocolKeys.keys,
						[f.keys.b.publicKey],
						"uses OAuth protocol keys",
					);
				}
				t.false(
					(await f.server.processAutomaticRegistration(automatic.value.requestObjectJwt)).ok,
					"replay rejected",
				);
				const explicit = await f.client.explicitlyRegister(f.ids.a);
				t.true(explicit.ok, JSON.stringify(explicit));
				if (explicit.ok) {
					t.equal(explicit.value.clientId, f.ids.subject);
					t.equal(explicit.value.registeredMetadata.registration_access_token, "read-only");
					t.strictEqual(
						explicit.value.registrationStatement.payload.metadata?.openid_relying_party,
						undefined,
					);
					if (completed) t.equal(explicit.value.registeredMetadata.client_name, "Alliance client");
				}
				t.equal(f.count().registrations, 2);
				t.true(f.count().selections > 0, "host selection participates");
				const assertion = decodeEntityStatement(await f.client.createClientAssertion(f.ids.a));
				t.true(assertion.ok);
				if (assertion.ok) t.equal(assertion.value.payload.aud, f.ids.a);
			}
		});
		test("OAuth accreditation rejects before replay consumption and explicit persistence", async (t) => {
			const f = await fixture();
			const request = await f.client.automaticallyRegister({
				authorizationServerEntityId: f.ids.a,
				redirect_uri: `${f.ids.subject}/callback`,
			});
			t.true(request.ok);
			if (!request.ok) return;
			f.allow(false);
			t.false((await f.server.processAutomaticRegistration(request.value.requestObjectJwt)).ok);
			t.false((await f.client.explicitlyRegister(f.ids.a)).ok);
			t.equal(f.count().registrations, 0);
			f.allow(true);
			t.true((await f.server.processAutomaticRegistration(request.value.requestObjectJwt)).ok);
		});
		test("OAuth providers reject OIDC-only clients and malformed OAuth metadata", async (t) => {
			const f = await fixture();
			for (const metadata of [
				{ openid_relying_party: f.clientMetadata },
				{ oauth_client: { ...f.clientMetadata, redirect_uris: 42 } },
			]) {
				const jwt = await f.sign("subject", "subject", {
					aud: f.ids.a,
					authority_hints: [f.ids.anchor],
					metadata,
				});
				const response = await f.server.processExplicitRegistration(
					createFederationRequest(`${f.ids.a}/registration`, {
						method: "POST",
						headers: { "content-type": MediaType.EntityStatement },
						body: jwt,
					}),
				);
				t.equal(response.status, 400);
			}
			t.equal(f.count().registrations, 0);
			const badServer = await f.sign("a", "a", {
				authority_hints: [f.ids.anchor],
				metadata: { oauth_authorization_server: { issuer: f.ids.a, response_types_supported: 42 } },
			});
			f.documents.set(`${f.ids.a}/.well-known/openid-federation`, badServer);
			t.false(
				(
					await f.client.automaticallyRegister({
						authorizationServerEntityId: f.ids.a,
						redirect_uri: `${f.ids.subject}/callback`,
					})
				).ok,
			);
			t.false((await f.client.explicitlyRegister(f.ids.a)).ok);
			t.equal(f.count().posts, 0, "invalid AS rejected before registration POST");
		});
	});

	module("oidc / explicit registration selection and accreditation", () => {
		async function fixture(clientType = "openid_relying_party") {
			const metadata = {
				[clientType]: {
					redirect_uris: ["https://subject.example/cb"],
					response_types: ["code"],
				},
			};
			const f = await trustChainPaths(metadata);
			const a = await f.chain(["subject", "a", "anchor"]);
			const b = await f.chain(["subject", "b", "anchor"]);
			const request = await f.sign("subject", "subject", {
				aud: f.ids.anchor,
				authority_hints: [f.ids.a, f.ids.b],
				metadata,
			});
			a[0] = request;
			b[0] = request;
			a[1] = await f.sign("a", "subject", {
				metadata: { [clientType]: { client_name: "a" } },
			});
			b[1] = await f.sign("b", "subject", {
				metadata: { [clientType]: { client_name: "b" } },
			});
			const aFetch = `${f.ids.a}/fetch?sub=${encodeURIComponent(f.ids.subject)}`;
			const documents = new Map<string, string>([
				[`${f.ids.anchor}/.well-known/openid-federation`, a[3]!],
				[`${f.ids.a}/.well-known/openid-federation`, f.options.entityConfigurations.get(f.ids.a)!],
				[`${f.ids.b}/.well-known/openid-federation`, f.options.entityConfigurations.get(f.ids.b)!],
				[aFetch, a[1]!],
				[`${f.ids.b}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, b[1]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.a)}`, a[2]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.b)}`, b[2]!],
			]);
			const requests: string[] = [];
			const options = {
				...f.options,
				opEntityId: f.ids.anchor,
				httpClient: (async (input) => {
					const url = new URL(input instanceof Request ? input.url : String(input));
					url.searchParams.delete("iss");
					requests.push(url.toString());
					const body = documents.get(url.toString());
					return new Response(body ?? "missing", {
						status: body ? 200 : 404,
						headers: { "content-type": MediaType.EntityStatement },
					});
				}) satisfies HttpClient,
			};
			return { ...f, metadata, a, b, request, documents, requests, options, aFetch };
		}
		test("explicit processing selects only valid RP paths and contains selector failures", async (t) => {
			const f = await fixture();
			const initial = await processExplicitRegistration(
				f.request,
				MediaType.EntityStatement,
				f.anchors,
				{ ...f.options },
			);
			t.true(initial.ok, JSON.stringify(initial));
			if (!initial.ok) return;
			// Equal-length paths may finish discovery in either order.
			t.true(["a", "b"].includes(initial.value.resolvedRpMetadata.client_name as string));
			t.equal(initial.value.trustChain.statements.length, Math.min(f.a.length, f.b.length));
			let calls = 0;
			const result = await processExplicitRegistration(
				f.request,
				MediaType.EntityStatement,
				f.anchors,
				{
					...f.options,
					chainSelection: (chains) => {
						calls++;
						return chains.find(
							(c) => c.resolvedMetadata.openid_relying_party?.client_name === "b",
						)!;
					},
				},
			);
			t.true(result.ok, JSON.stringify(result));
			if (result.ok) t.equal(result.value.resolvedRpMetadata.client_name, "b");
			t.equal(calls, 1);
			for (const strategy of [
				() => {
					throw new Error("selector failure");
				},
				() => Promise.reject(new Error("async selector failure")),
				(chains: ValidatedTrustChain[]) => structuredClone(chains[0]),
				(chains: ValidatedTrustChain[]) => {
					chains[0]!.resolvedMetadata.openid_relying_party!.client_name = "changed";
					return chains[0];
				},
			]) {
				const rejected = await processExplicitRegistration(
					f.request,
					MediaType.EntityStatement,
					f.anchors,
					{
						...f.options,
						chainSelection: strategy as CorePublic.ChainSelectionStrategy,
					},
				);
				t.false(rejected.ok);
			}
			f.documents.set(
				f.aFetch,
				await f.sign("a", "subject", {
					metadata: { openid_relying_party: { response_types: 42 } },
				}),
			);
			const filtered = await processExplicitRegistration(
				f.request,
				MediaType.EntityStatement,
				f.anchors,
				{
					...f.options,
					chainSelection: (chains) => {
						t.equal(chains.length, 1);
						return chains[0]!;
					},
				},
			);
			t.true(filtered.ok, JSON.stringify(filtered));
			if (filtered.ok) t.equal(filtered.value.resolvedRpMetadata.client_name, "b");
		});
		test("incomplete explicit discovery stops selection and registration side effects", async (t) => {
			const f = await fixture();
			let selections = 0,
				signatures = 0,
				secrets = 0,
				hooks = 0;
			const signer = new SigningEntryFixture(f.keys.anchor.privateKey);
			for (const limits of [{ maxAuthorityHints: 1 }, { maxTotalFetches: 4 }]) {
				const handler = createExplicitRegistrationHandler({
					opEntityId: f.ids.anchor,
					trustAnchors: f.anchors,
					crypto: fixtureCryptoFromRead(async () => ({
						jwks: { keys: [f.keys.anchor.publicKey] },
						signer: instrumentSigningEntry(
							signer,
							async (...args: [payload: Uint8Array, header: Readonly<Record<string, unknown>>]) => {
								signatures++;
								return signer.signJwt(...args);
							},
						),
					})),
					options: {
						...f.options,
						...limits,
						chainSelection: (chains) => {
							selections++;
							return chains[0]!;
						},
					},
					generateClientSecret: async () => {
						secrets++;
						return "secret";
					},
					beforeRegistration: () => {
						hooks++;
						return CorePublic.ok(undefined);
					},
					onRegistration: async () => {
						hooks++;
					},
					onRegistrationInvalidation: async () => {
						hooks++;
					},
				});
				const response = await handler(
					createFederationRequest(`${f.ids.anchor}/register`, {
						method: "POST",
						headers: { "content-type": MediaType.EntityStatement },
						body: f.request,
					}),
				);
				t.equal(response.status, 400);
			}
			t.deepEqual([selections, signatures, secrets, hooks], [0, 0, 0, 0]);
			f.requests.length = 0;
			const supplied = await processExplicitRegistration(
				JSON.stringify(f.a),
				MediaType.TrustChain,
				f.anchors,
				{ ...f.options, maxTotalFetches: 0 },
			);
			t.true(supplied.ok, JSON.stringify(supplied));
			t.equal(f.requests.length, 0);
			const missing = await processExplicitRegistration(
				JSON.stringify(f.a),
				MediaType.TrustChain,
				f.anchors,
				{ ...f.options, maxTotalFetches: 0, entityConfigurations: new Map() },
			);
			t.false(missing.ok);
			t.equal(f.requests.length, 0);
		});
		test("explicit accreditation isolates issuer context and shares the operation budget", async (t) => {
			const f = await fixture();
			const issuer = entityId("https://issuer.example"),
				type = "https://marks.example/type";
			const issuerKey = new SigningEntryFixture(f.keys.a.privateKey);
			const issuerEc = await signEntityStatement(
				{
					iss: issuer,
					sub: issuer,
					iat: 1000,
					exp: 5000,
					jwks: { keys: [f.keys.a.publicKey] },
					authority_hints: [f.ids.anchor],
				},
				issuerKey,
			);
			f.documents.set(`${issuer}/.well-known/openid-federation`, issuerEc);
			f.documents.set(
				`${f.ids.anchor}/fetch?sub=${encodeURIComponent(issuer)}`,
				await signEntityStatement(
					{
						iss: f.ids.anchor,
						sub: issuer,
						iat: 1000,
						exp: 5000,
						jwks: { keys: [f.keys.a.publicKey] },
					},
					new SigningEntryFixture(f.keys.anchor.privateKey),
				),
			);
			for (const scenario of [
				"valid",
				"unauthorized",
				"wrong-key",
				"expired-delegation",
			] as const) {
				f.documents.set(
					`${f.ids.anchor}/.well-known/openid-federation`,
					await f.sign("anchor", "anchor", {
						trust_mark_issuers: { [type]: [scenario === "unauthorized" ? f.ids.b : issuer] },
						...(scenario === "expired-delegation"
							? {
									trust_mark_owners: {
										[type]: { sub: f.ids.anchor, jwks: { keys: [f.keys.anchor.publicKey] } },
									},
								}
							: {}),
					}),
				);
				const delegation =
					scenario === "expired-delegation"
						? await CorePublic.signTrustMarkDelegation({
								issuer: f.ids.anchor,
								subject: issuer,
								trustMarkType: type,
								signer: new SigningEntryFixture(f.keys.anchor.privateKey),
								clock: { now: () => 1000 },
								ttlSeconds: 100,
							})
						: undefined;
				const mark = await CorePublic.signTrustMark({
					issuer,
					subject: f.ids.subject,
					trustMarkType: type,
					signer:
						scenario === "wrong-key" ? new SigningEntryFixture(f.keys.b.privateKey) : issuerKey,
					clock: f.options.clock,
					...(delegation ? { delegation } : {}),
				});
				const request = await f.sign("subject", "subject", {
					aud: f.ids.anchor,
					authority_hints: [f.ids.a, f.ids.b],
					metadata: f.metadata,
					trust_marks: [{ trust_mark_type: type, trust_mark: mark }],
				});
				let accredited = 0;
				const opts = {
					...f.options,
					trustMarkVerification: { mode: "resolve" as const },
					trustMarkRequirements: { requiredTypes: [type] },
					beforeRegistration: () => {
						accredited++;
						return CorePublic.ok(undefined);
					},
				};
				const checked = await processExplicitRegistration(
					request,
					MediaType.EntityStatement,
					f.anchors,
					{ ...opts },
				);
				t.equal(checked.ok, scenario === "valid", `${scenario}: ${JSON.stringify(checked)}`);
				t.equal(accredited, scenario === "valid" ? 1 : 0);
				if (scenario === "valid") {
					f.requests.length = 0;
					const limited = await processExplicitRegistration(
						request,
						MediaType.EntityStatement,
						f.anchors,
						{ ...opts, maxTotalFetches: 7 },
					);
					t.false(limited.ok);
					t.equal(
						f.requests.length,
						7,
						"issuer discovery cannot replenish the transport allowance",
					);
				}
			}
		});
		test("both provider roles forward read-only management and host chain selection", async (t) => {
			for (const Role of [OidcProviderRole, OAuthAuthorizationServerRole]) {
				const clientType = Role === OidcProviderRole ? "openid_relying_party" : "oauth_client";
				const f = await fixture(clientType);
				let calls = 0;
				const role = new Role({
					metadata: { client_registration_types_supported: ["explicit"] },
					registrationManagement: "read-only",
					registrationProtocolAdapter: {
						validateClientMetadata: () => CorePublic.ok(undefined),
						enrichResponseMetadata: (responseMetadata, _trustChain, context) => {
							const m = responseMetadata[context.clientMetadataType] ?? {};
							return {
								...responseMetadata,
								[context.clientMetadataType]: {
									...m,
									registration_access_token: "read-token",
									registration_client_uri: `${f.ids.anchor}/client`,
								},
							};
						},
					},
				});
				await role.initialize(
					fixtureRoleContext(role, {
						entityId: f.ids.anchor,
						crypto: fixtureCryptoFromRead(async () => ({
							jwks: { keys: [f.keys.anchor.publicKey] },
							signer: new SigningEntryFixture(f.keys.anchor.privateKey),
						})),
						trustAnchors: f.anchors,
						options: {
							...f.options,
							chainSelection: (chains) => {
								calls++;
								return chains.find((c) => c.resolvedMetadata[clientType]?.client_name === "b")!;
							},
						},
					}),
				);
				const response = await role.routes.get("/registration")!(
					createFederationRequest(`${f.ids.anchor}/registration`, {
						method: "POST",
						headers: { "content-type": MediaType.EntityStatement },
						body: f.request,
					}),
				);
				t.equal(response.status, 200, await response.clone().text());
				t.equal(calls, 1);
				const parsed = decodeEntityStatement(await response.text());
				t.true(parsed.ok);
				if (parsed.ok) {
					t.deepEqual(parsed.value.payload.authority_hints?.map(String), [String(f.ids.b)]);
					t.equal(
						parsed.value.payload.metadata?.[clientType]?.registration_access_token,
						"read-token",
					);
				}
			}
		});
	});
};
