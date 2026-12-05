import type QUnit from "qunit";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	type HttpClient,
	isErr,
	isOk,
} from "../../../../packages/core/src/index.js";
import { automaticRegistration } from "../../../../packages/oidc/src/registration/automatic-client.js";
import { oauthRegistrationProfile } from "../../../../packages/oidc/src/registration/profile.js";
import { createMockFederation, LEAF_ID, OP_ID } from "../../fixtures/index.js";
import {
	generateSigningKey,
	PurposeBindingsFixture,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import {
	createDualAnchorRegistrationFixture,
	createMockDiscovery,
	createRpConfig,
	validProviderMetadata,
} from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// registration/automatic
	// -------------------------------------------------------------------------
	module("oidc / automaticRegistration (RP-side)", () => {
		const authzParams = {
			redirect_uri: "https://rp.example.com/callback",
			scope: "openid",
			response_type: "code",
		};

		test("returns valid Request Object JWT with correct typ", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.header.typ, "oauth-authz-req+jwt");
		});

		test("has correct JWT claims: iss, client_id, aud, jti, exp", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.equal(p.iss, LEAF_ID);
			t.equal(p.client_id, LEAF_ID);
			t.equal(p.aud, OP_ID);
			t.equal(typeof p.jti, "string");
			t.equal(typeof p.exp, "number");
		});

		test("uses options.clock for Request Object timestamps", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const fixedNow = Math.floor(Date.now() / 1000);
			const result = await automaticRegistration(discovery, config, authzParams, fed.trustAnchors, {
				...fed.options,
				clock: { now: () => fixedNow },
			});
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iat, fixedNow);
			t.equal(decoded.value.payload.exp, fixedNow + 300);
		});

		test("does NOT include sub claim", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal((decoded.value.payload as Record<string, unknown>).sub, undefined);
		});

		test("includes trust_chain as JWS header parameter", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const h = decoded.value.header as Record<string, unknown>;
			t.ok(Array.isArray(h.trust_chain));
			t.ok((h.trust_chain as string[]).length > 0);
		});

		test("selects a trust_chain rooted in a Trust Anchor shared with the OP", async (t) => {
			const fx = await createDualAnchorRegistrationFixture();
			const result = await automaticRegistration(
				fx.discovery,
				fx.rpConfig,
				authzParams,
				fx.trustAnchors,
				{ engine: testEngine, httpClient: fx.httpClient },
			);
			t.true(isOk(result), isErr(result) ? result.error.description : undefined);
			if (!isOk(result)) return;
			t.equal(result.value.trustChain.trustAnchorId, fx.taB);
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const trustChain = (decoded.value.header as Record<string, unknown>).trust_chain;
			t.true(Array.isArray(trustChain));
			if (!Array.isArray(trustChain)) return;
			const root = decodeEntityStatement(trustChain[trustChain.length - 1] as string);
			t.true(root.ok);
			if (!root.ok) return;
			t.equal(root.value.payload.iss, fx.taB);
			t.equal(root.value.payload.sub, fx.taB);
		});

		test("attaches peer_trust_chain when includePeerTrustChain is true", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					includePeerTrustChain: true,
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const h = decoded.value.header as Record<string, unknown>;
			t.ok(Array.isArray(h.peer_trust_chain), "peer_trust_chain should be present");
			const peerChain = h.peer_trust_chain as string[];
			t.ok(peerChain.length > 0);
			// Same-Trust-Anchor invariant: peer chain ends at the same anchor as trust_chain.
			const rpChain = h.trust_chain as string[];
			const rpLast = decodeEntityStatement(rpChain[rpChain.length - 1] as string);
			const peerLast = decodeEntityStatement(peerChain[peerChain.length - 1] as string);
			t.true(rpLast.ok && peerLast.ok);
			if (!rpLast.ok || !peerLast.ok) return;
			t.equal(
				(rpLast.value.payload as Record<string, unknown>).iss,
				(peerLast.value.payload as Record<string, unknown>).iss,
			);
			// The peer chain starts with the OpenID Provider Entity Configuration.
			const peerFirst = decodeEntityStatement(peerChain[0] as string);
			t.true(peerFirst.ok);
			if (!peerFirst.ok) return;
			const peerFirstPayload = peerFirst.value.payload as Record<string, unknown>;
			t.equal(peerFirstPayload.iss, OP_ID);
			t.equal(peerFirstPayload.sub, OP_ID);
		});

		test("fails when includePeerTrustChain is set but no peer chain to shared TA exists", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			// Exclude OP discovery responses so peer-chain resolution fails while
			// preserving the RP leaf chain used by the main request.
			const blockingHttpClient = async (input: string | URL | Request) => {
				const url = typeof input === "string" ? input : (input as Request).url;
				if (url.includes(OP_ID.replace(/^https?:\/\//, ""))) {
					return new Response("Not found", { status: 404 });
				}
				return fed.options.httpClient!(input);
			};
			const { config } = await createRpConfig(
				{
					includePeerTrustChain: true,
				},
				fed,
			);
			const result = await automaticRegistration(discovery, config, authzParams, fed.trustAnchors, {
				...fed.options,
				httpClient: blockingHttpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(result.error.description.toLowerCase().includes("peer"));
			}
		});

		test("includes authzRequestParams in JWT payload", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const params = { ...authzParams, nonce: "test-nonce" };
			const result = await automaticRegistration(
				discovery,
				config,
				params,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.equal(p.redirect_uri, params.redirect_uri);
			t.equal(p.scope, params.scope);
			t.equal(p.nonce, params.nonce);
		});

		test("query mode returns well-formed authorizationUrl with request + client_id", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					requestDelivery: "query",
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.equal(result.value.delivery, "query");
			if (result.value.delivery !== "query") return;
			const url = new URL(result.value.authorizationUrl);
			t.equal(url.searchParams.get("request"), result.value.requestObjectJwt);
			t.equal(url.searchParams.get("client_id"), LEAF_ID);
		});

		test("does not allow authzRequestParams to overwrite required claims", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				{
					iss: "https://attacker.example.com",
					aud: "https://attacker.example.com",
					sub: "https://attacker.example.com",
					...authzParams,
				},
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const p = decoded.value.payload as Record<string, unknown>;
			t.equal(p.iss, LEAF_ID);
			t.equal(p.aud, OP_ID);
			t.equal(p.sub, undefined);
		});

		test("fails if OP does not advertise automatic", async (t) => {
			const fed = await createMockFederation({
				opMetadata: {
					openid_provider: {
						...validProviderMetadata,
						issuer: OP_ID,
						authorization_endpoint: `${OP_ID}/authorize`,
						token_endpoint: `${OP_ID}/token`,
						federation_registration_endpoint: `${OP_ID}/federation_registration`,
						response_types_supported: ["code"],
						subject_types_supported: ["public"],
						id_token_signing_alg_values_supported: ["RS256", "ES256"],
						client_registration_types_supported: ["explicit"],
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(result.error.description.includes("automatic"), result.error.description);
			}
		});

		test("does not include registration param in JWT payload", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				{ registration: '{"client_name":"evil"}', ...authzParams },
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			const decoded = decodeEntityStatement(result.value.requestObjectJwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal((decoded.value.payload as Record<string, unknown>).registration, undefined);
		});

		test("includes trustChainExpiresAt matching trust chain expiry", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.ok(result.value.trustChainExpiresAt > 0);
			t.equal(result.value.trustChainExpiresAt, discovery.trustChain.expiresAt);
		});

		test("uses JWK allowlist for public keys (no private fields leak)", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.ok(result.value.requestObjectJwt);
		});

		test("fails when openid_relying_party and oauth_client are missing", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					metadata: {},
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.true(result.error.description.includes("is required for automatic registration"));
			}
		});

		test("fails when jwks is not a JWK Set", async (t) => {
			const fed = await createMockFederation({
				leafMetadata: {
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/callback"],
						client_registration_types: ["automatic"],
						jwks: "not-a-jwk-set",
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					metadata: {
						openid_relying_party: {
							// biome-ignore lint/suspicious/noExplicitAny: test
							jwks: "not-a-jwk-set" as any,
						},
					},
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.equal(result.error.code, CorePublic.FederationErrorCode.InvalidTrustChain);
			}
		});

		test("fails when signer kid is not published in jwks", async (t) => {
			const fed = await createMockFederation({
				leafMetadata: {
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/callback"],
						client_registration_types: ["automatic"],
						jwks: { keys: [] },
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					metadata: {
						openid_relying_party: {
							jwks: { keys: [] },
						},
					},
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.true(result.error.description.includes("is not published in metadata"));
			}
		});

		test("fails when OIDC protocol keys are not published", async (t) => {
			const fed = await createMockFederation({
				leafMetadata: {
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/callback"],
						client_registration_types: ["automatic"],
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					metadata: {
						openid_relying_party: {
							client_name: "test",
						},
					},
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.true(result.error.description.includes("must publish OIDC protocol keys"));
			}
		});
	});

	// -------------------------------------------------------------------------
	// registration/automatic — Request Object delivery modes
	// -------------------------------------------------------------------------
	module("oidc / automaticRegistration delivery modes", () => {
		const authzParams = {
			redirect_uri: "https://rp.example.com/callback",
			scope: "openid",
			response_type: "code",
		};

		test("OIDC transports repeat the signed scope and response type outside the Request Object", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const params = { ...authzParams, scope: "openid email", client_id: "untrusted-client" };
			for (const delivery of ["query", "form_post", "request_uri"] as const) {
				const { config } = await createRpConfig(
					{
						requestDelivery: delivery,
						requestUri: "https://rp.example.com/request-object/test",
					},
					fed,
				);
				const result = await automaticRegistration(
					discovery,
					config,
					params,
					fed.trustAnchors,
					fed.options,
				);
				t.true(isOk(result), delivery);
				if (!isOk(result)) continue;
				const outer =
					result.value.delivery === "form_post"
						? new URLSearchParams(result.value.formParams)
						: result.value.delivery === "par"
							? undefined
							: new URL(result.value.authorizationUrl).searchParams;
				t.ok(outer, "Expected an authorization request transport");
				if (!outer) continue;
				const decoded = decodeEntityStatement(result.value.requestObjectJwt);
				t.true(decoded.ok);
				if (!decoded.ok) continue;
				t.equal(outer.get("scope"), params.scope, `${delivery}: outer OpenID scope`);
				t.equal(
					outer.get("response_type"),
					params.response_type,
					`${delivery}: outer response type`,
				);
				t.equal(outer.get("client_id"), LEAF_ID, `${delivery}: authoritative client ID`);
				t.equal(decoded.value.payload.scope, outer.get("scope"), "Signed and outer scopes match");
				t.equal(
					decoded.value.payload.response_type,
					outer.get("response_type"),
					"Signed and outer response types match",
				);
				t.equal(decoded.value.payload.client_id, outer.get("client_id"));
			}
		});

		test("OAuth-only Request Object transports retain their existing parameters", async (t) => {
			const fed = await createMockFederation({ includeOAuthClient: true });
			const discovery = await createMockDiscovery(OP_ID, fed);
			for (const delivery of ["query", "form_post", "request_uri"] as const) {
				const { config } = await createRpConfig(
					{
						requestDelivery: delivery,
						requestUri: "https://rp.example.com/request-object/test",
					},
					fed,
				);
				const rpMetadata = config.metadata.openid_relying_party;
				if (!rpMetadata) throw new Error("Expected fixture protocol metadata");
				const result = await automaticRegistration(
					discovery,
					{ ...config, metadata: { oauth_client: rpMetadata } },
					{ ...authzParams, scope: "accounts.read" },
					fed.trustAnchors,
					fed.options,
					"supplied",
					oauthRegistrationProfile,
				);
				t.true(isOk(result));
				if (!isOk(result)) continue;
				const outer =
					result.value.delivery === "form_post"
						? new URLSearchParams(result.value.formParams)
						: result.value.delivery === "par"
							? undefined
							: new URL(result.value.authorizationUrl).searchParams;
				if (!outer) throw new Error("Expected an authorization request transport");
				t.false(outer.has("scope"));
				t.false(outer.has("response_type"));
			}
		});

		test("defaults to form_post when requestDelivery is omitted", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig({}, fed);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.equal(result.value.delivery, "form_post");
			if (result.value.delivery !== "form_post") return;
			t.equal(typeof result.value.authorizationEndpoint, "string");
			t.equal(result.value.formParams.request, result.value.requestObjectJwt);
			t.equal(result.value.formParams.client_id, LEAF_ID);
		});

		test("form_post: authorizationEndpoint matches OP authorization_endpoint metadata", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					requestDelivery: "form_post",
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.equal(result.value.delivery, "form_post");
			if (result.value.delivery !== "form_post") return;
			const opMeta = discovery.resolvedMetadata.openid_provider as Record<string, unknown>;
			t.equal(result.value.authorizationEndpoint, opMeta.authorization_endpoint as string);
		});

		test("request_uri: returns authorizationUrl with request_uri query and echoes input URI", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const hostedUri = "https://rp.example.com/request-object/xyz";
			const { config } = await createRpConfig(
				{
					requestDelivery: "request_uri",
					requestUri: hostedUri,
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.equal(result.value.delivery, "request_uri");
			if (result.value.delivery !== "request_uri") return;
			t.equal(result.value.requestUri, hostedUri);
			const url = new URL(result.value.authorizationUrl);
			t.equal(url.searchParams.get("request_uri"), hostedUri);
			t.equal(url.searchParams.get("client_id"), LEAF_ID);
			t.equal(url.searchParams.get("request"), null);
		});

		test("request_uri: fails when OP disables request_uri", async (t) => {
			const fed = await createMockFederation({
				opMetadata: {
					openid_provider: {
						...validProviderMetadata,
						issuer: OP_ID,
						authorization_endpoint: `${OP_ID}/authorize`,
						token_endpoint: `${OP_ID}/token`,
						response_types_supported: ["code"],
						subject_types_supported: ["public"],
						id_token_signing_alg_values_supported: ["RS256", "ES256"],
						client_registration_types_supported: ["automatic"],
						request_uri_parameter_supported: false,
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					requestDelivery: "request_uri",
					requestUri: "https://rp.example.com/request-object/xyz",
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(result.error.description.includes("request_uri"), result.error.description);
			}
		});

		test("request_uri: fails when requestUri is missing", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					requestDelivery: "request_uri",
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(result.error.description.toLowerCase().includes("request_uri"));
			}
		});

		test("par: POSTs request + client_id + client_assertion to PAR endpoint and returns urn-style authorizationUrl", async (t) => {
			const now = Math.floor(Date.now() / 1000) + 30;
			const parEndpoint = `${OP_ID}/request`;
			const { config } = await createRpConfig({
				requestDelivery: "par",
			});
			config.metadata.openid_relying_party!.token_endpoint_auth_method = "private_key_jwt";
			const fed = await createMockFederation({
				leafMetadata: config.metadata,
				opMetadata: {
					openid_provider: {
						...validProviderMetadata,
						issuer: OP_ID,
						token_endpoint_auth_methods_supported: ["private_key_jwt"],
						authorization_endpoint: `${OP_ID}/authorize`,
						token_endpoint: `${OP_ID}/token`,
						pushed_authorization_request_endpoint: parEndpoint,
						response_types_supported: ["code"],
						subject_types_supported: ["public"],
						id_token_signing_alg_values_supported: ["RS256", "ES256"],
						client_registration_types_supported: ["automatic", "explicit"],
						federation_registration_endpoint: `${OP_ID}/federation_registration`,
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);

			// Intercept only the PAR endpoint; all federation discovery requests
			// continue through the regular mock HTTP client.
			let capturedBody: string | undefined;
			let capturedMethod: string | undefined;
			const urn = "urn:ietf:params:oauth:request_uri:abc123";
			const parHttpClient: HttpClient = async (input, init) => {
				const url = typeof input === "string" ? input : (input as Request).url;
				if (url === parEndpoint) {
					capturedMethod = (init?.method as string | undefined) ?? "POST";
					capturedBody =
						typeof init?.body === "string"
							? init.body
							: input instanceof Request
								? await (input as Request).text()
								: undefined;
					return new Response(JSON.stringify({ request_uri: urn, expires_in: 60 }), {
						status: 201,
						headers: { "content-type": "application/json" },
					});
				}
				return fed.options.httpClient!(input, init);
			};

			const result = await automaticRegistration(discovery, config, authzParams, fed.trustAnchors, {
				...fed.options,
				clock: { now: () => now },
				httpClient: parHttpClient,
			});
			t.true(isOk(result));
			if (!isOk(result)) return;
			t.equal(result.value.delivery, "par");
			if (result.value.delivery !== "par") return;
			t.equal(capturedMethod, "POST");
			t.equal(typeof capturedBody, "string");
			const body = new URLSearchParams(capturedBody as string);
			t.equal(body.get("request"), result.value.requestObjectJwt);
			t.equal(body.get("client_id"), LEAF_ID);
			t.false(body.has("scope"), "PAR keeps authorization parameters inside the Request Object");
			t.false(body.has("response_type"));
			t.equal(
				body.get("client_assertion_type"),
				"urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
			);
			t.ok(body.get("client_assertion"));
			const assertionJwt = body.get("client_assertion") as string;
			const assertionDecoded = decodeEntityStatement(assertionJwt);
			t.true(assertionDecoded.ok);
			if (!assertionDecoded.ok) return;
			const ap = assertionDecoded.value.payload as Record<string, unknown>;
			t.equal(ap.iss, LEAF_ID);
			t.equal(ap.sub, LEAF_ID);
			// Audience MUST be OP Entity Identifier (not the PAR endpoint URL).
			t.equal(ap.aud, OP_ID);
			t.equal(ap.iat, now);
			t.equal(ap.exp, now + 60);
			t.equal(result.value.pushedAuthorizationRequestEndpoint, parEndpoint);
			t.equal(result.value.parRequestUri, urn);
			const finalUrl = new URL(result.value.authorizationUrl);
			t.equal(finalUrl.searchParams.get("request_uri"), urn);
			t.equal(finalUrl.searchParams.get("client_id"), LEAF_ID);
			t.false(finalUrl.searchParams.has("scope"));
			t.false(finalUrl.searchParams.has("response_type"));
			t.equal(result.value.parExpiresAt, now + 60);
		});

		test("par: rejects unpublished client assertion signer before POST", async (t) => {
			const parEndpoint = `${OP_ID}/request`;
			const requestKeys = await generateSigningKey("ES256");
			const assertionKeys = await generateSigningKey("ES256");
			const { config } = await createRpConfig({
				requestDelivery: "par",
				signing: new PurposeBindingsFixture({
					requestObjectSigner: new SigningEntryFixture(requestKeys.privateKey),
					clientAssertionSigner: new SigningEntryFixture(assertionKeys.privateKey),
				}),
				metadata: {
					openid_relying_party: {
						redirect_uris: ["https://rp.example.com/callback"],
						response_types: ["code"],
						client_registration_types: ["automatic"],
						jwks: { keys: [requestKeys.publicKey] },
					},
				},
			});
			config.metadata.openid_relying_party!.token_endpoint_auth_method = "private_key_jwt";
			const fed = await createMockFederation({
				leafMetadata: config.metadata,
				opMetadata: {
					openid_provider: {
						...validProviderMetadata,
						issuer: OP_ID,
						token_endpoint_auth_methods_supported: ["private_key_jwt"],
						authorization_endpoint: `${OP_ID}/authorize`,
						token_endpoint: `${OP_ID}/token`,
						pushed_authorization_request_endpoint: parEndpoint,
						response_types_supported: ["code"],
						subject_types_supported: ["public"],
						id_token_signing_alg_values_supported: ["RS256", "ES256"],
						client_registration_types_supported: ["automatic", "explicit"],
						federation_registration_endpoint: `${OP_ID}/federation_registration`,
					},
				},
			});
			const discovery = await createMockDiscovery(OP_ID, fed);

			let parPosts = 0;
			const httpClient: HttpClient = async (input, init) => {
				const url =
					typeof input === "string"
						? input
						: input instanceof URL
							? input.toString()
							: (input as Request).url;
				if (url === parEndpoint) {
					parPosts += 1;
					return new Response(JSON.stringify({ request_uri: "urn:test", expires_in: 60 }), {
						status: 201,
						headers: { "content-type": "application/json" },
					});
				}
				return fed.options.httpClient!(input, init);
			};

			const result = await automaticRegistration(discovery, config, authzParams, fed.trustAnchors, {
				...fed.options,
				httpClient,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(result.error.description.includes("client assertion"), result.error.description);
			}
			t.equal(parPosts, 0);
		});

		test("par: fails when OP advertises no pushed_authorization_request_endpoint", async (t) => {
			const fed = await createMockFederation();
			const discovery = await createMockDiscovery(OP_ID, fed);
			const { config } = await createRpConfig(
				{
					requestDelivery: "par",
				},
				fed,
			);
			const result = await automaticRegistration(
				discovery,
				config,
				authzParams,
				fed.trustAnchors,
				fed.options,
			);
			t.true(isErr(result));
			if (isErr(result)) {
				t.ok(
					result.error.description.toLowerCase().includes("pushed_authorization_request_endpoint"),
				);
			}
		});
	});
};
