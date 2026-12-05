import type QUnit from "qunit";
import * as CoreVerify from "../../../../packages/core/src/index.js";
import {
	OAuthAuthorizationServerRole,
	OAuthClientRole,
	OAuthResourceRole,
	OidcProviderRole,
	OidcRelyingPartyRole,
} from "../../../../packages/oidc/src/index.js";
import { ClientRegistrationType } from "../../../../packages/oidc/src/registration/constants.js";
import { oidcRegistrationSchemas } from "../../../../packages/oidc/src/schemas/explicit-registration.js";
import { OpenIDRelyingPartyRegistrationResponseMetadataSchema } from "../../../../packages/oidc/src/schemas/metadata.js";
import { LEAF_ID } from "../../fixtures/index.js";
import { validProviderMetadata } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// schemas/metadata
	// -------------------------------------------------------------------------
	module("oidc / public role metadata parsers", () => {
		test("validates metadata with valid openid_provider fields", (t) => {
			const result = OidcProviderRole.parseMetadata({
				...validProviderMetadata,
				issuer: "https://op.example.com",
				authorization_endpoint: "https://op.example.com/authorize",
				token_endpoint: "https://op.example.com/token",
				response_types_supported: ["code"],
				subject_types_supported: ["public"],
				id_token_signing_alg_values_supported: ["RS256", "ES256"],
			});
			t.true(result.success);
		});

		test("validates metadata with valid openid_relying_party fields", (t) => {
			const result = OidcRelyingPartyRole.parseMetadata({
				redirect_uris: ["https://rp.example.com/callback"],
				response_types: ["code"],
				client_registration_types: ["automatic"],
			});
			t.true(result.success);
		});

		test("preserves language-tagged relying party metadata names", (t) => {
			const result = OidcRelyingPartyRole.parseMetadata({
				redirect_uris: ["https://rp.example.com/callback"],
				response_types: ["code"],
				client_registration_types: ["automatic"],
				client_name: "Example RP",
				"client_name#de": "Beispiel RP",
			});
			t.true(result.success);
			if (!result.success) return;
			const metadata = result.data as Record<string, unknown>;
			t.equal(metadata.client_name, "Example RP");
			t.equal(metadata["client_name#de"], "Beispiel RP");
		});

		test("rejects registration response fields in openid_relying_party entity metadata", (t) => {
			const responseOnlyFields: Array<[string, unknown]> = [
				["client_id", "client-123"],
				["client_secret", "secret-123"],
				["client_id_issued_at", 1],
				["client_secret_expires_at", 2],
			];
			for (const [field, value] of responseOnlyFields) {
				t.false(
					OidcRelyingPartyRole.parseMetadata({
						redirect_uris: ["https://rp.example.com/callback"],
						[field]: value,
					}).success,
					field,
				);
				t.false(
					OidcRelyingPartyRole.parseMetadata({
						redirect_uris: ["https://rp.example.com/callback"],
						[field]: value,
					}).success,
					field,
				);
			}
		});

		test("accepts registration response metadata credentials in the response schema", (t) => {
			const result = OpenIDRelyingPartyRegistrationResponseMetadataSchema.safeParse({
				client_id: "client-123",
				client_secret: "secret-123",
				client_id_issued_at: 1,
				client_secret_expires_at: 2,
				redirect_uris: ["https://rp.example.com/callback"],
			});
			t.true(result.success);
		});

		test("rejects OP metadata with invalid issuer URL", (t) => {
			const result = OidcProviderRole.parseMetadata({
				...validProviderMetadata,
				issuer: "not-a-url",
				authorization_endpoint: "https://op.example.com/authorize",
				token_endpoint: "https://op.example.com/token",
				response_types_supported: ["code"],
				subject_types_supported: ["public"],
				id_token_signing_alg_values_supported: ["RS256", "ES256"],
			});
			t.false(result.success);
		});

		test("rejects RP metadata with invalid redirect_uris", (t) => {
			const result = OidcRelyingPartyRole.parseMetadata({ redirect_uris: ["not-a-url"] });
			t.false(result.success);
		});

		test("requires at least one entity type", (t) => {
			t.false(CoreVerify.FederationMetadataSchema.safeParse({}).success);
		});
	});

	module("oidc / metadata common informational fields", () => {
		const commonFields = {
			organization_name: "Example Org",
			display_name: "Example Entity",
			description: "Identity service",
			keywords: ["identity", "federation"],
			contacts: ["Operations Desk", "+1 555 0100"],
			logo_uri: "https://example.com/logo.svg",
			policy_uri: "https://example.com/policy",
			information_uri: "https://example.com/info",
			organization_uri: "https://example.com",
		};

		const validProvider = {
			...validProviderMetadata,
			issuer: "https://op.example.com",
			authorization_endpoint: "https://op.example.com/auth",
			token_endpoint: "https://op.example.com/token",
			response_types_supported: ["code"],
			subject_types_supported: ["public"],
			id_token_signing_alg_values_supported: ["RS256"],
		};
		const validAuthorizationServer = {
			authorization_endpoint: "https://as.example.com/authorize",
			token_endpoint: "https://as.example.com/token",
			issuer: "https://as.example.com",
			response_types_supported: ["code"],
		};
		const metadataCases: Array<{
			name: string;
			parse: (metadata: Record<string, unknown>) => boolean;
		}> = [
			{
				name: "OpenID Provider metadata",
				parse: (metadata) =>
					OidcProviderRole.parseMetadata({ ...validProvider, ...metadata }).success,
			},
			{
				name: "OpenID Relying Party metadata",
				parse: (metadata) =>
					OidcRelyingPartyRole.parseMetadata({
						redirect_uris: ["https://rp.example.com/callback"],
						...metadata,
					}).success,
			},
			{
				name: "OAuth Authorization Server metadata",
				parse: (metadata) =>
					OAuthAuthorizationServerRole.parseMetadata({
						...validAuthorizationServer,
						...metadata,
					}).success,
			},
			{
				name: "OAuth Client metadata",
				parse: (metadata) =>
					OAuthClientRole.parseMetadata({
						redirect_uris: ["https://client.example.com/callback"],
						...metadata,
					}).success,
			},
			{
				name: "OAuth Resource metadata",
				parse: (metadata) =>
					OAuthResourceRole.parseMetadata({
						resource: "https://resource.example.com",
						...metadata,
					}).success,
			},
		];

		for (const metadataCase of metadataCases) {
			test(`${metadataCase.name} accepts common informational fields`, (t) => {
				t.true(metadataCase.parse(commonFields));
			});

			test(`${metadataCase.name} rejects malformed common informational fields`, (t) => {
				const invalidCases: Array<{ name: string; metadata: Record<string, unknown> }> = [
					{ name: "empty keywords", metadata: { keywords: [] } },
					{ name: "empty contacts", metadata: { contacts: [] } },
					{ name: "non-string display name", metadata: { display_name: 123 } },
					{ name: "invalid information URL", metadata: { information_uri: "not-a-url" } },
				];
				for (const invalidCase of invalidCases) {
					t.false(metadataCase.parse(invalidCase.metadata), invalidCase.name);
				}
			});
		}
	});

	module("oidc / OpenIDProviderMetadataSchema — URL validation", () => {
		const validOP = {
			...validProviderMetadata,
			issuer: "https://op.example.com",
			authorization_endpoint: "https://op.example.com/auth",
			token_endpoint: "https://op.example.com/token",
			response_types_supported: ["code"],
			subject_types_supported: ["public"],
			id_token_signing_alg_values_supported: ["RS256"],
		};

		test("rejects http:// federation_registration_endpoint", (t) => {
			t.false(
				OidcProviderRole.parseMetadata({
					...validOP,
					client_registration_types_supported: ["explicit"],
					federation_registration_endpoint: "http://op.example.com/register",
				}).success,
			);
		});

		test("rejects fragment in federation_registration_endpoint", (t) => {
			t.false(
				OidcProviderRole.parseMetadata({
					...validOP,
					client_registration_types_supported: ["explicit"],
					federation_registration_endpoint: "https://op.example.com/register#frag",
				}).success,
			);
		});

		test("rejects http:// signed_jwks_uri", (t) => {
			t.false(
				OidcProviderRole.parseMetadata({
					...validOP,
					client_registration_types_supported: ["explicit"],
					signed_jwks_uri: "http://op.example.com/jwks",
				}).success,
			);
		});

		test("rejects http:// jwks_uri", (t) => {
			t.false(
				OidcProviderRole.parseMetadata({
					...validOP,
					client_registration_types_supported: ["explicit"],
					jwks_uri: "http://op.example.com/jwks",
				}).success,
			);
		});
	});

	module("oidc / OpenIDProviderMetadataSchema — explicit registration coherence", () => {
		const validOP = {
			...validProviderMetadata,
			issuer: "https://op.example.com",
			authorization_endpoint: "https://op.example.com/auth",
			token_endpoint: "https://op.example.com/token",
			response_types_supported: ["code"],
			subject_types_supported: ["public"],
			id_token_signing_alg_values_supported: ["RS256"],
		};

		test("rejects OP advertising 'explicit' without federation_registration_endpoint", (t) => {
			const result = OidcProviderRole.parseMetadata({
				...validOP,
				client_registration_types_supported: ["explicit"],
			});
			t.false(result.success);
			if (result.success) return;
			t.ok(
				result.error.issues.some((i) =>
					i.message.includes("federation_registration_endpoint is REQUIRED"),
				),
			);
		});

		test("accepts OP advertising 'automatic' without federation_registration_endpoint", (t) => {
			t.true(
				OidcProviderRole.parseMetadata({
					...validOP,
					client_registration_types_supported: ["automatic"],
				}).success,
			);
		});

		test("accepts OP advertising 'explicit' with valid federation_registration_endpoint", (t) => {
			t.true(
				OidcProviderRole.parseMetadata({
					...validOP,
					client_registration_types_supported: ["explicit"],
					federation_registration_endpoint: "https://op.example.com/register",
				}).success,
			);
		});

		test("rejects OP advertising both 'explicit' and 'automatic' without federation_registration_endpoint", (t) => {
			const result = OidcProviderRole.parseMetadata({
				...validOP,
				client_registration_types_supported: ["automatic", "explicit"],
			});
			t.false(result.success);
			if (result.success) return;
			t.ok(
				result.error.issues.some((i) =>
					i.message.includes("federation_registration_endpoint is REQUIRED"),
				),
			);
		});
	});

	module("oidc / OpenIDRelyingPartyMetadataSchema — URL validation", () => {
		test("rejects http:// signed_jwks_uri", (t) => {
			t.false(
				OidcRelyingPartyRole.parseMetadata({
					signed_jwks_uri: "http://rp.example.com/jwks",
				}).success,
			);
		});

		test("rejects http:// jwks_uri", (t) => {
			t.false(
				OidcRelyingPartyRole.parseMetadata({ jwks_uri: "http://rp.example.com/jwks" }).success,
			);
		});
	});

	module("oidc / OAuth metadata schemas", () => {
		const validAuthorizationServer = {
			authorization_endpoint: "https://as.example.com/authorize",
			token_endpoint: "https://as.example.com/token",
			issuer: "https://as.example.com",
			response_types_supported: ["code"],
		};

		test("OAuth Authorization Server validates issuer and registration endpoint", (t) => {
			const invalidIssuers = [
				"http://as.example.com",
				"https://as.example.com?tenant=1",
				"https://as.example.com#fragment",
			];
			for (const issuer of invalidIssuers) {
				t.false(
					OAuthAuthorizationServerRole.parseMetadata({
						...validAuthorizationServer,
						issuer,
					}).success,
					issuer,
				);
			}

			t.false(
				OAuthAuthorizationServerRole.parseMetadata({
					...validAuthorizationServer,
					client_registration_types_supported: ["explicit"],
				}).success,
			);
			t.false(
				OAuthAuthorizationServerRole.parseMetadata({
					...validAuthorizationServer,
					client_registration_types_supported: ["explicit"],
					federation_registration_endpoint: "http://as.example.com/register",
				}).success,
			);
			t.true(
				OAuthAuthorizationServerRole.parseMetadata({
					...validAuthorizationServer,
					client_registration_types_supported: ["explicit"],
					federation_registration_endpoint: "https://as.example.com/register",
				}).success,
			);
		});

		test("OAuth metadata schemas validate JWK Set URLs", (t) => {
			const urlCases: Array<{
				name: string;
				host: string;
				parse: (field: "jwks_uri" | "signed_jwks_uri", value: string) => boolean;
			}> = [
				{
					name: "authorization server",
					host: "as.example.com",
					parse: (field, value) =>
						OAuthAuthorizationServerRole.parseMetadata({
							...validAuthorizationServer,
							[field]: value,
						}).success,
				},
				{
					name: "client",
					host: "client.example.com",
					parse: (field, value) =>
						OAuthClientRole.parseMetadata({
							redirect_uris: ["https://client.example.com/callback"],
							[field]: value,
						}).success,
				},
				{
					name: "resource",
					host: "resource.example.com",
					parse: (field, value) =>
						OAuthResourceRole.parseMetadata({
							resource: "https://resource.example.com",
							[field]: value,
						}).success,
				},
			];

			for (const urlCase of urlCases) {
				for (const field of ["jwks_uri", "signed_jwks_uri"] as const) {
					t.false(urlCase.parse(field, `http://${urlCase.host}/jwks`), urlCase.name);
					t.false(urlCase.parse(field, `https://${urlCase.host}/jwks#frag`), urlCase.name);
					t.true(urlCase.parse(field, `https://${urlCase.host}/jwks`), urlCase.name);
				}
			}
		});

		test("Federation resource metadata permits informational metadata and validates supplied URLs", (t) => {
			t.true(OAuthResourceRole.parseMetadata({}).success);
			t.false(OAuthResourceRole.parseMetadata({ resource: "not-a-url" }).success);
			t.true(
				OAuthResourceRole.parseMetadata({
					resource: "https://resource.example.com",
					authorization_servers: ["https://as.example.com"],
				}).success,
			);
		});

		test("combined federation metadata validates OAuth entity metadata", (t) => {
			t.true(
				{
					success: [
						OAuthAuthorizationServerRole.parseMetadata({
							...validAuthorizationServer,
							signed_jwks_uri: "https://as.example.com/jwks.jose",
						}).success,
						OAuthClientRole.parseMetadata({
							redirect_uris: ["https://client.example.com/callback"],
							contacts: ["Client Operations"],
						}).success,
						OAuthResourceRole.parseMetadata({
							resource: "https://resource.example.com",
							keywords: ["resource"],
						}).success,
					].every(Boolean),
				}.success,
			);
			t.true(OAuthResourceRole.parseMetadata({ keywords: ["missing resource"] }).success);
		});
	});

	module("oidc / role metadata parse results", () => {
		test("returns parsed metadata for valid input", (t) => {
			const result = OidcProviderRole.parseMetadata({
				...validProviderMetadata,
				issuer: "https://op.example.com",
				authorization_endpoint: "https://op.example.com/authorize",
				token_endpoint: "https://op.example.com/token",
				response_types_supported: ["code"],
				subject_types_supported: ["public"],
				id_token_signing_alg_values_supported: ["RS256", "ES256"],
			});
			t.true(result.success);
			if (result.success) t.equal(result.data.issuer, "https://op.example.com");
		});

		test("throws for invalid OP metadata", (t) => {
			t.false(OidcProviderRole.parseMetadata({ issuer: "bad" }).success);
		});

		test("throws for invalid RP metadata", (t) => {
			t.false(OidcRelyingPartyRole.parseMetadata({ redirect_uris: [123] }).success);
		});
	});

	// -------------------------------------------------------------------------
	// constants / ClientRegistrationType
	// -------------------------------------------------------------------------
	module("oidc / ClientRegistrationType", () => {
		test("has 2 types", (t) => {
			t.equal(Object.keys(ClientRegistrationType).length, 2);
			t.equal(ClientRegistrationType.Automatic, "automatic");
			t.equal(ClientRegistrationType.Explicit, "explicit");
		});
	});

	// -------------------------------------------------------------------------
	// schemas/explicit-registration
	// -------------------------------------------------------------------------
	{
		const erp_now = Math.floor(Date.now() / 1000);

		module("oidc / ExplicitRegistrationRequestPayloadSchema", () => {
			const validReq = {
				iss: "https://rp.example.com",
				sub: "https://rp.example.com",
				aud: "https://op.example.com",
				iat: erp_now,
				exp: erp_now + 3600,
				jwks: { keys: [{ kty: "EC" as const, kid: "k1", crv: "P-256", x: "a", y: "b" }] },
				authority_hints: ["https://ta.example.com"],
				metadata: { openid_relying_party: { redirect_uris: ["https://rp.example.com/callback"] } },
			};
			test("accepts valid registration request", (t) => {
				t.true(oidcRegistrationSchemas.request.safeParse(validReq).success);
			});
			test("rejects when iss !== sub", (t) => {
				t.false(
					oidcRegistrationSchemas.request.safeParse({
						...validReq,
						sub: "https://other.example.com",
					}).success,
				);
			});
			test("requires aud", (t) => {
				const { aud: _, ...v } = validReq;
				t.false(oidcRegistrationSchemas.request.safeParse(v).success);
			});
			test("rejects aud arrays", (t) => {
				t.false(
					oidcRegistrationSchemas.request.safeParse({
						...validReq,
						aud: ["https://op.example.com", "https://other-op.example.com"],
					}).success,
				);
			});
			test("requires authority_hints", (t) => {
				const { authority_hints: _, ...v } = validReq;
				t.false(oidcRegistrationSchemas.request.safeParse(v).success);
			});
			test("requires metadata", (t) => {
				const { metadata: _, ...v } = validReq;
				t.false(oidcRegistrationSchemas.request.safeParse(v).success);
			});
			test("requires metadata to contain openid_relying_party", (t) => {
				t.false(
					oidcRegistrationSchemas.request.safeParse({
						...validReq,
						metadata: { federation_entity: { organization_name: "Test" } },
					}).success,
				);
			});
		});

		module("oidc / ExplicitRegistrationResponsePayloadSchema", () => {
			const validResp = {
				iss: "https://op.example.com",
				sub: "https://rp.example.com",
				aud: "https://rp.example.com",
				iat: erp_now,
				exp: erp_now + 3600,
				trust_anchor: "https://ta.example.com",
				authority_hints: ["https://intermediate.example.com"],
				metadata: {
					openid_relying_party: {
						client_id: "client-123",
						redirect_uris: [`${LEAF_ID}/callback`],
					},
				},
			};
			test("accepts valid registration response", (t) => {
				t.true(oidcRegistrationSchemas.response.safeParse(validResp).success);
			});
			test("rejects aud arrays", (t) => {
				t.false(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						aud: ["https://rp.example.com", "https://other-rp.example.com"],
					}).success,
				);
			});
			test("requires trust_anchor", (t) => {
				const { trust_anchor: _, ...v } = validResp;
				t.false(oidcRegistrationSchemas.response.safeParse(v).success);
			});
			test("accepts nested client_secret", (t) => {
				t.true(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						metadata: {
							openid_relying_party: {
								client_id: "client-123",
								redirect_uris: [`${LEAF_ID}/callback`],
								client_secret: "secret123",
							},
						},
					}).success,
				);
			});
			test("rejects client_secret expiry before response expiry", (t) => {
				t.false(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						metadata: {
							openid_relying_party: {
								client_id: "client-123",
								redirect_uris: [`${LEAF_ID}/callback`],
								client_secret: "secret123",
								client_secret_expires_at: validResp.exp - 1,
							},
						},
					}).success,
				);
			});
			test("accepts response credential timestamps", (t) => {
				t.true(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						metadata: {
							openid_relying_party: {
								client_id: "client-123",
								redirect_uris: [`${LEAF_ID}/callback`],
								client_id_issued_at: 1,
								client_secret_expires_at: 2,
							},
						},
					}).success,
				);
			});
			test("rejects invalid response credential types", (t) => {
				const invalidMetadata = [
					{ openid_relying_party: { client_id: 123 } },
					{
						openid_relying_party: {
							client_id: "client-123",
							redirect_uris: [`${LEAF_ID}/callback`],
							client_secret: 123,
						},
					},
					{
						openid_relying_party: {
							client_id: "client-123",
							redirect_uris: [`${LEAF_ID}/callback`],
							client_id_issued_at: -1,
						},
					},
					{
						openid_relying_party: {
							client_id: "client-123",
							redirect_uris: [`${LEAF_ID}/callback`],
							client_secret_expires_at: -1,
						},
					},
				];
				for (const metadata of invalidMetadata) {
					t.false(
						oidcRegistrationSchemas.response.safeParse({
							...validResp,
							metadata,
						}).success,
					);
				}
			});
			test("rejects top-level client_secret", (t) => {
				t.false(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						client_secret: "secret123",
					}).success,
				);
			});
			test("requires response metadata", (t) => {
				const { metadata: _, ...v } = validResp;
				t.false(oidcRegistrationSchemas.response.safeParse(v).success);
			});
			test("requires openid_relying_party response metadata", (t) => {
				t.false(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						metadata: { oauth_client: { client_id: "client-123" } },
					}).success,
				);
			});
			test("requires response metadata client_id", (t) => {
				t.false(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						metadata: { openid_relying_party: { response_types: ["code"] } },
					}).success,
				);
			});
			test("requires authority_hints in response", (t) => {
				const { authority_hints: _, ...v } = validResp;
				t.false(oidcRegistrationSchemas.response.safeParse(v).success);
			});
			test("requires authority_hints to be exactly one element", (t) => {
				t.false(
					oidcRegistrationSchemas.response.safeParse({
						...validResp,
						authority_hints: ["https://a.example.com", "https://b.example.com"],
					}).success,
				);
			});
		});
	}
};
