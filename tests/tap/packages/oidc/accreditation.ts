import { createClientAssertion, createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	decodeEntityStatement,
	FederationErrorCode,
	MediaType,
} from "../../../../packages/core/src/index.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import * as OidcPublic from "../../../../packages/oidc/src/index.js";
import { processAutomaticRegistration } from "../../../../packages/oidc/src/registration/automatic-server.js";
import { RequestObjectTyp } from "../../../../packages/oidc/src/registration/constants.js";
import { createExplicitRegistrationHandler } from "../../../../packages/oidc/src/registration/explicit-endpoint.js";
import { replayStorage } from "../../../storage-fixtures.js";
import { createMockFederation, LEAF_ID, OP_ID } from "../../fixtures/index.js";
import { signProtocolFixture } from "../../fixtures/protocol-jwt.js";
import {
	FixtureCrypto,
	fixtureCryptoFromRead,
	generateSigningKey,
	instrumentSigningEntry,
	rawFixtureJwt,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { anchorKeyPaths, trustChainPaths } from "../../fixtures/trust-chain-paths.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("oidc / Trust Mark accreditation gates", () => {
		test("automatic rejection leaves replay evidence available for an accepted request", async (t) => {
			const protocol = await generateSigningKey();
			const f = await createMockFederation({
				leafMetadata: {
					openid_relying_party: {
						redirect_uris: [`${LEAF_ID}/callback`],
						response_types: ["code"],
						jwks: { keys: [protocol.publicKey] },
					},
				},
			});
			const now = Math.floor(Date.now() / 1000);
			const request = await signProtocolFixture(
				{
					iss: LEAF_ID,
					client_id: LEAF_ID,
					aud: OP_ID,
					iat: now,
					exp: now + 300,
					jti: "accreditation-gate",
					scope: "openid",
					response_type: "code",
					redirect_uri: `${LEAF_ID}/callback`,
				},
				new SigningEntryFixture(protocol.privateKey),
				{ typ: RequestObjectTyp },
			);
			const options = {
				...f.options,
				opEntityId: OP_ID,
				storage: replayStorage(new MemoryReplayStore({ engine: testEngine })),
			};
			let callbacks = 0;
			const denied = await processAutomaticRegistration(request, f.trustAnchors, {
				...options,
				trustMarkRequirements: { requiredTypes: ["missing"] },
				beforeRegistration: () => {
					callbacks++;
					return CorePublic.ok(undefined);
				},
			});
			t.false(denied.ok);
			t.equal(callbacks, 0);
			const accepted = await processAutomaticRegistration(request, f.trustAnchors, {
				...options,
				beforeRegistration: () => {
					callbacks++;
					return CorePublic.ok(undefined);
				},
			});
			t.true(accepted.ok, accepted.ok ? "accepted" : accepted.error.description);
			t.equal(callbacks, 1);
			t.false((await processAutomaticRegistration(request, f.trustAnchors, options)).ok);
		});

		test("an asynchronous accreditation callback cannot extend expired chain evidence", async (t) => {
			const f = await anchorKeyPaths({
				openid_relying_party: {
					redirect_uris: ["https://subject.example/callback"],
					response_types: ["code"],
					token_endpoint_auth_method: "none",
				},
			});
			const chain = await f.anchorKeyChain("overlap", { aud: OP_ID });
			let now = 1500,
				saves = 0;
			const handler = createExplicitRegistrationHandler({
				opEntityId: OP_ID,
				trustAnchors: f.anchors,
				crypto: FixtureCrypto.fromJWK(f.keys.anchor.privateKey),
				options: { ...f.options, clock: { now: () => now } },
				beforeRegistration: async () => {
					now = 6000;
					return CorePublic.ok(undefined);
				},
				onRegistration: async () => {
					saves++;
				},
			});
			const result = await handler(
				createFederationRequest(`${OP_ID}/register`, {
					method: "POST",
					headers: { "Content-Type": MediaType.TrustChain },
					body: JSON.stringify(chain),
				}),
			);
			t.equal(result.status, 400);
			t.equal(saves, 0);
		});
		test("explicit registration rejects before signing or persistence and requirements precede callbacks", async (t) => {
			const f = await anchorKeyPaths({
				openid_relying_party: {
					redirect_uris: ["https://subject.example/callback"],
					response_types: ["code"],
					token_endpoint_auth_method: "none",
				},
			});
			const chain = await f.anchorKeyChain("overlap", { aud: OP_ID });
			for (const mode of ["required", "reject", "throw", "accept"] as const) {
				let callbacks = 0,
					saves = 0,
					signatures = 0;
				const keys = FixtureCrypto.fromJWK(f.keys.anchor.privateKey);
				const handler = createExplicitRegistrationHandler({
					opEntityId: OP_ID,
					trustAnchors: f.anchors,
					crypto: fixtureCryptoFromRead(async () => {
						const keySet = await keys.keyring.entry("federation");
						return {
							...keySet,
							signer: instrumentSigningEntry(keySet.signer, async (data, header) => {
								signatures++;
								return rawFixtureJwt(keySet.signer, data, header);
							}).signer,
						};
					}),
					options: f.options,
					...(mode === "required"
						? {
								trustMarkRequirements: { requiredTypes: ["missing"] },
							}
						: {}),
					beforeRegistration: async (context) => {
						callbacks++;
						t.true(Object.isFrozen(context.chain.statements));
						if (mode === "throw") throw new Error("policy failure");
						return mode === "accept"
							? CorePublic.ok(undefined)
							: CorePublic.err({
									code: FederationErrorCode.InvalidTrustChain,
									description: "denied",
								});
					},
					onRegistration: async () => {
						saves++;
					},
				});
				const response = await handler(
					createFederationRequest(`${OP_ID}/register`, {
						method: "POST",
						headers: { "Content-Type": MediaType.TrustChain },
						body: JSON.stringify(chain),
					}),
				);
				t.equal(response.status, mode === "accept" ? 200 : 400, mode);
				t.equal(callbacks, mode === "required" ? 0 : 1);
				t.equal(saves, mode === "accept" ? 1 : 0);
				t.equal(signatures, mode === "accept" ? 1 : 0);
			}
		});
	});
	module("oidc / anchor self-signature", () => {
		test("rejects inconsistent anchor keys before persisting registration", async (t) => {
			const f = await anchorKeyPaths({
				openid_relying_party: {
					redirect_uris: ["https://subject.example/callback"],
					response_types: ["code"],
					token_endpoint_auth_method: "none",
				},
			});
			for (const publication of ["overlap", "missing-signer", "wrong-material"] as const) {
				let calls = 0;
				const handler = createExplicitRegistrationHandler({
					opEntityId: OP_ID,
					crypto: FixtureCrypto.fromJWK(f.keys.anchor.privateKey),
					trustAnchors: f.anchors,
					options: { ...f.options },
					onRegistration: async () => {
						calls++;
					},
				});
				const chain = await f.anchorKeyChain(publication, { aud: OP_ID });
				const response = await handler(
					createFederationRequest(`${OP_ID}/register`, {
						method: "POST",
						headers: { "Content-Type": MediaType.TrustChain },
						body: JSON.stringify(chain),
					}),
				);
				const valid = publication === "overlap";
				t.equal(response.status, valid ? 200 : 400);
				t.equal(calls, valid ? 1 : 0);
				if (response.status === 400) {
					const error = (await response.json()) as { error: string; error_description: string };
					t.equal(error.error, FederationErrorCode.InvalidTrustChain);
					t.true(error.error_description.includes("TA EC self-signature invalid"));
				}
			}
		});
	});
	module("oidc / chain loops", () => {
		test("rejects cyclic registration evidence before the persistence callback", async (t) => {
			const f = await trustChainPaths({
				openid_relying_party: {
					redirect_uris: ["https://subject.example/callback"],
					response_types: ["code"],
					token_endpoint_auth_method: "none",
				},
			});
			for (const cyclic of [false, true]) {
				let calls = 0;
				const handler = createExplicitRegistrationHandler({
					opEntityId: OP_ID,
					crypto: FixtureCrypto.fromJWK(f.keys.anchor.privateKey),
					trustAnchors: f.anchors,
					options: { ...f.options },
					onRegistration: async () => {
						calls++;
					},
				});
				const chain = await f.chain(
					cyclic ? ["subject", "a", "b", "a", "anchor"] : ["subject", "a", "b", "anchor"],
					{ subjectClaims: { aud: OP_ID } },
				);
				const response = await handler(
					createFederationRequest(`${OP_ID}/register`, {
						method: "POST",
						headers: { "Content-Type": MediaType.TrustChain },
						body: JSON.stringify(chain),
					}),
				);
				t.equal(response.status, cyclic ? 400 : 200);
				t.equal(calls, cyclic ? 0 : 1);
				if (cyclic) {
					const error = (await response.json()) as { error: string; error_description: string };
					t.equal(error.error, FederationErrorCode.InvalidTrustChain);
					t.true(error.error_description.includes("Loop detected"));
				}
			}
		});
	});

	module("oidc / public root exports", () => {
		test("keeps registration and client-auth helpers behind role classes", async (t) => {
			const runtimeExports = Object.keys(OidcPublic).sort();
			t.deepEqual(runtimeExports, [
				"OAuthAuthorizationServerRole",
				"OAuthClientRole",
				"OAuthResourceRole",
				"OidcProviderRole",
				"OidcRelyingPartyRole",
			]);

			const hiddenRuntimeExports = [
				"automaticRegistration",
				"createClientAssertion",
				"createExplicitRegistrationHandler",
				"explicitRegistration",
				"processAutomaticRegistration",
				"processExplicitRegistration",
				"validateAutomaticRegistrationRequest",
				"validateOIDCMetadata",
				"ClientRegistrationType",
				"RequestObjectTyp",
				"OIDC_JWT_TYP_EXPLICIT_REGISTRATION_RESPONSE",
				"OIDC_MEDIA_TYPE_EXPLICIT_REGISTRATION_RESPONSE",
				"OIDCRegistrationErrorCode",
				"ExplicitRegistrationRequestPayloadSchema",
				"ExplicitRegistrationResponsePayloadSchema",
				"OIDCFederationMetadataSchema",
				"OpenIDProviderMetadataSchema",
				"OpenIDRelyingPartyMetadataSchema",
			] as const;

			for (const exportName of hiddenRuntimeExports) {
				t.false(exportName in OidcPublic, `${exportName} is not a root runtime export`);
			}

			t.false("createClientAssertion" in OidcPublic.OidcRelyingPartyRole);
			t.equal(typeof OidcPublic.OidcRelyingPartyRole.prototype.createClientAssertion, "function");
			t.equal(typeof OidcPublic.OidcRelyingPartyRole.prototype.explicitlyRegister, "function");
			t.equal(
				typeof OidcPublic.OidcProviderRole.prototype.processAutomaticRegistration,
				"function",
			);
			t.equal(typeof OidcPublic.OidcProviderRole.prototype.processExplicitRegistration, "function");

			const { privateKey } = await generateSigningKey("ES256");
			const jwt = await createClientAssertion(
				"https://rp.example.com",
				"https://op.example.com/token",
				new SigningEntryFixture(privateKey),
				{ engine: testEngine },
			);
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal(decoded.value.payload.iss, "https://rp.example.com");
			t.equal(decoded.value.payload.sub, "https://rp.example.com");
			t.equal(
				(decoded.value.payload as Record<string, unknown>).aud,
				"https://op.example.com/token",
			);
		});
	});
};
