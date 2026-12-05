import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
	decodeApplicationJwt,
	MemoryFederationStorage,
	type Result,
	verifyApplicationJwt,
} from "@oidfed/core";
import { decodeBase64url, encodeBase64url, type Jwk } from "@oidfed/crypto";
import {
	authenticateWalletRequest,
	CredentialVerifierRole,
	WalletInstance,
	WalletProviderRole,
} from "@oidfed/wallet";
import { Openid4vciClient } from "@openid4vc/openid4vci";
import {
	parseOpenid4VpAuthorizationResponsePayload,
	submitOpenid4vpAuthorizationResponse,
	validateOpenid4vpAuthorizationResponsePayload,
} from "@openid4vc/openid4vp";
import { SdJwtVcInstance } from "@sd-jwt/sd-jwt-vc";
import express from "express";
import { describe, expect, it } from "vitest";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../tap/fixtures/software-crypto.js";
import { useFederation } from "../helpers/lifecycle.js";
import { walletFederationParticipants } from "../helpers/wallet-federation.js";
import { singleAnchorTopology } from "../topologies/single-anchor.js";

const options = { engine: testEngine };
const formats = { "dc+sd-jwt": {} };
function value<T>(r: Result<T>) {
	if (!r.ok) throw Error(r.error.description);
	return r.value;
}
const key = async () => new SigningEntryFixture((await generateSigningKey()).privateKey);
const bytes = (value: string) => new TextEncoder().encode(value);
const hasher = (data: string | ArrayBuffer, alg: string) =>
	createHash(alg.replace("-", ""))
		.update(typeof data === "string" ? data : new Uint8Array(data))
		.digest();
const sign = (key: SigningEntryFixture) => async (data: string) =>
	encodeBase64url(await key.signer.sign(bytes(data)));
function verify(key: Jwk, data: string, sig: string) {
	return testEngine.verify({
		key,
		algorithm: "ES256",
		signingInput: bytes(data),
		signature: decodeBase64url(sig),
	});
}
function unsupported(): never {
	throw Error("Unexpected cryptographic operation in the unencrypted flow");
}

describe("Wallet issuance and presentation interoperability", () => {
	const bed = useFederation({ ...singleAnchorTopology, name: "wallet-interop" });
	it("presents the holder-bound diploma returned by the credential endpoint", async () => {
		const { id, anchors, publish } = walletFederationParticipants(bed());
		const issuer = id("interop-issuer"),
			as = id("interop-as"),
			provider = id("interop-provider"),
			verifier = id("interop-verifier");
		const [issuerKey, holderKey, providerKey, verifierKey, otherKey] = await Promise.all([
			key(),
			key(),
			key(),
			key(),
			key(),
		]);
		const now = Math.floor(Date.now() / 1000),
			vct = "https://example.com/diploma",
			token = randomUUID(),
			preAuthorizedCode = randomUUID(),
			issuerNonce = randomUUID();
		const vcMetadata = {
			credential_issuer: issuer,
			credential_endpoint: issuer + "/credential",
			nonce_endpoint: issuer + "/nonce",
			authorization_servers: [as],
			jwks: issuerKey.publishedJwks,
			credential_configurations_supported: {
				diploma: {
					format: "dc+sd-jwt",
					vct,
					cryptographic_binding_methods_supported: ["jwk"],
					proof_types_supported: { jwt: { proof_signing_alg_values_supported: ["ES256"] } },
				},
			},
		};
		const asMetadata = {
			issuer: as,
			authorization_details_types_supported: ["openid_credential"],
			authorization_endpoint: as + "/authorize",
			token_endpoint: as + "/token",
			response_types_supported: ["code"],
			grant_types_supported: ["urn:ietf:params:oauth:grant-type:pre-authorized_code"],
		};
		const issuerApp = await publish("interop-issuer", { openid_credential_issuer: vcMetadata });
		const asApp = await publish("interop-as", { oauth_authorization_server: asMetadata });
		await publish("interop-provider", {
			openid_wallet_provider: { vp_formats_supported: formats, jwks: providerKey.publishedJwks },
		});
		const verifierApp = await publish("interop-verifier", {
			openid_credential_verifier: {
				vp_formats_supported: formats,
				response_uris: [verifier + "/response"],
				jwks: verifierKey.publishedJwks,
			},
		});
		issuerApp.get("/.well-known/openid-credential-issuer", (_req, res) => res.json(vcMetadata));
		asApp.get("/.well-known/oauth-authorization-server", (_req, res) => res.json(asMetadata));
		issuerApp.post("/nonce", (_req, res) => res.json({ c_nonce: issuerNonce }));
		const storage = new MemoryFederationStorage({
			namespace: as,
			capabilities: ["replay"],
			engine: testEngine,
		});
		// The token endpoint authenticates the wallet independently of the holder key used for credential issuance.
		asApp.post("/token", express.urlencoded({ extended: false }), async (req, res) => {
			const auth = await authenticateWalletRequest(
				new Headers({
					"OAuth-Client-Attestation": req.get("OAuth-Client-Attestation") ?? "",
					"OAuth-Client-Attestation-PoP": req.get("OAuth-Client-Attestation-PoP") ?? "",
				}),
				anchors,
				{
					...options,
					storage,
					audience: as,
					acceptWallet: ({ provider: p }) => p.entityId === provider,
				},
			);
			if (
				!auth.ok ||
				req.body.grant_type !== asMetadata.grant_types_supported[0] ||
				req.body["pre-authorized_code"] !== preAuthorizedCode
			) {
				res.sendStatus(401);
				return;
			}
			res.json({ access_token: token, token_type: "Bearer" });
		});
		const wallet = new WalletInstance({ ...options, trustAnchors: anchors });
		const wa = value(
			await WalletProviderRole.createWalletAttestation(
				provider,
				{
					subject: "interop-wallet",
					expiresAt: now + 300,
					confirmationKey: holderKey.signer.publicJwk,
				},
				providerKey,
				{ ...options, walletProfile: "draft-06" },
			),
		);
		const { kty, crv, x, y } = holderKey.signer.publicJwk;
		if (kty !== "EC" || crv !== "P-256" || typeof x !== "string" || typeof y !== "string")
			throw Error("Expected an ES256 fixture key");
		const holderPublicKey = { kty, crv, x, y };
		const client = new Openid4vciClient({
			callbacks: {
				hash: (data, alg) => createHash(alg).update(data).digest(),
				generateRandom: randomBytes,
				decryptJwe: unsupported,
				signJwt: async (_signer, { header, payload }) => ({
					jwt: await holderKey.signJwt(bytes(JSON.stringify(payload)), header),
					signerJwk: holderPublicKey,
				}),
				clientAuthentication: async ({ headers, url }) => {
					expect(url).toBe(asMetadata.token_endpoint);
					const fields = value(
						await wallet.createWalletAuthenticationHeaders({
							attestationJwt: wa,
							instanceSigner: holderKey,
							audience: as,
						}),
					);
					for (const [name, value] of fields) headers.set(name, value);
				},
			},
		});
		// Follow the offer with the protocol client and compare its endpoints with the wallet’s federation discovery.
		const offer = await client.resolveCredentialOffer(
			"openid-credential-offer://?" +
				new URLSearchParams({
					credential_offer: JSON.stringify({
						credential_issuer: issuer,
						credential_configuration_ids: ["diploma"],
						grants: {
							"urn:ietf:params:oauth:grant-type:pre-authorized_code": {
								"pre-authorized_code": preAuthorizedCode,
								authorization_server: as,
							},
						},
					}),
				}),
		);
		const trusted = value(await wallet.discoverCredentialIssuer(offer.credential_issuer));
		const issuerMetadata = await client.resolveIssuerMetadata(offer.credential_issuer);
		expect(issuerMetadata.credentialIssuer.credential_issuer).toBe(issuer);
		expect(issuerMetadata.credentialIssuer.nonce_endpoint).toBe(trusted.metadata.nonce_endpoint);
		expect(issuerMetadata.credentialIssuer.credential_endpoint).toEqual(
			trusted.metadata.credential_endpoint,
		);
		expect(issuerMetadata.authorizationServers[0]?.token_endpoint).toEqual(
			trusted.authorizationServers[0]?.metadata.token_endpoint,
		);
		const grant = await client.retrievePreAuthorizedCodeAccessTokenFromOffer({
			issuerMetadata,
			credentialOffer: offer,
		});
		const issue = (signer: SigningEntryFixture) =>
			new SdJwtVcInstance({
				signAlg: "ES256",
				signer: sign(signer),
				hasher,
				saltGenerator: (n) => randomBytes(n).toString("base64url"),
			}).issue(
				{
					iss: issuer,
					iat: now,
					exp: now + 300,
					vct,
					cnf: { jwk: holderKey.signer.publicJwk },
					degree: "Mathematics",
					studentNumber: "private",
				},
				{ _sd: ["degree", "studentNumber"] },
			);
		// Issue only after checking the access token and the proof bound to the issuer nonce.
		issuerApp.post("/credential", express.json(), async (req, res) => {
			const proof = await verifyApplicationJwt(
				req.body.proofs?.jwt?.[0],
				holderKey.publishedJwks,
				"openid4vci-proof+jwt",
				options,
				issuer,
			);
			if (
				req.get("authorization") !== "Bearer " + token ||
				!proof.ok ||
				proof.value.nonce !== issuerNonce
			) {
				res.sendStatus(400);
				return;
			}
			res.json({ credentials: [{ credential: await issue(issuerKey) }] });
		});
		const nonce = await client.requestNonce({ issuerMetadata });
		const proof = await client.createCredentialRequestJwtProof({
			issuerMetadata,
			credentialConfigurationId: "diploma",
			nonce: nonce.c_nonce,
			signer: { method: "jwk", alg: "ES256", publicJwk: holderPublicKey },
		});
		const issued = await client.retrieveCredentials({
			issuerMetadata,
			accessToken: grant.accessTokenResponse.access_token,
			proofs: { jwt: [proof.jwt] },
			credentialConfigurationId: "diploma",
		});
		const entry = issued.credentialResponse.credentials?.[0];
		const credential = typeof entry === "object" && entry !== null ? entry.credential : undefined;
		if (typeof credential !== "string") throw Error("Missing SD-JWT VC in the credential response");

		const query = {
			credentials: [
				{
					id: "degree",
					format: "dc+sd-jwt",
					meta: { vct_values: [vct] },
					claims: [{ path: ["degree"] }],
				},
			],
		};
		const request = {
			client_id: "openid_federation:" + verifier,
			response_type: "vp_token" as const,
			response_mode: "direct_post" as const,
			response_uri: verifier + "/response",
			nonce: randomUUID(),
			dcql_query: query,
		};
		const jwt = value(
			await CredentialVerifierRole.createAuthorizationRequest(
				verifier,
				request,
				verifierKey,
				options,
			),
		);
		const handle = value(
			await wallet.prepareAuthorizationRequest({ client_id: request.client_id, request: jwt }),
		);
		const accepted = value(await wallet.completeAuthorizationRequest(handle, jwt));
		expect(accepted.activeQueries).toEqual([query]);
		// Present the credential returned over HTTPS. The holder discloses the requested degree and binds the presentation to this verifier.
		const holder = new SdJwtVcInstance({ hasher, kbSignAlg: "ES256", kbSigner: sign(holderKey) });
		const present = (vc: string, nonce = request.nonce, aud = request.client_id) =>
			holder.present(vc, { degree: true }, { kb: { payload: { iat: now, nonce, aud } } });
		const presentation = await present(credential);
		let formatError: unknown;
		// Federation supplies authorized issuer keys. The format adapter checks the issuer signature, disclosures and holder binding.
		const check = (vc: string) =>
			CredentialVerifierRole.verifyFederatedCredential(vc, anchors, {
				...options,
				credentialAdapter: {
					inspect(input) {
						const jwt = value(decodeApplicationJwt(input.split("~", 1)[0] ?? "", {}));
						return { issuerId: String(jwt.payload.iss), format: "dc+sd-jwt" };
					},
					async verify({ credential, keys }) {
						for (const candidate of keys.keys) {
							const issuerJwt = credential.split("~", 1)[0] ?? "";
							const checked = await verifyApplicationJwt(
								issuerJwt,
								{ keys: [candidate] },
								"dc+sd-jwt",
								options,
							);
							if (!checked.ok) continue;
							const engine = new SdJwtVcInstance({
								hasher,
								verifier: (d, s) => verify(candidate, d, s),
								kbVerifier: (d, s, claims) => {
									const key = claims.cnf?.jwk;
									return key?.kty === "EC"
										? verify({ ...key, kty: key.kty }, d, s)
										: Promise.resolve(false);
								},
							});
							try {
								const receipt = await engine.verify(credential, {
									keyBindingNonce: request.nonce,
									expectedKeyBindingAudience: request.client_id,
									allowedIssuerAlgorithms: ["ES256"],
									allowedKeyBindingAlgorithms: ["ES256"],
								});
								expect(receipt.payload.vct).toBe(vct);
								expect(receipt.payload.degree).toBe("Mathematics");
								expect(receipt.payload).not.toHaveProperty("studentNumber");
								return {
									issuerId: String(receipt.payload.iss),
									format: "dc+sd-jwt",
									algorithm: "ES256",
									signingKey: candidate,
									validUntil: Number(receipt.payload.exp),
								};
							} catch (error) {
								formatError = error;
								return undefined;
							}
						}
						return "no_matching_key";
					},
				},
			});
		verifierApp.post("/response", express.urlencoded({ extended: false }), async (req, res) => {
			const response = parseOpenid4VpAuthorizationResponsePayload(req.body);
			const validated = validateOpenid4vpAuthorizationResponsePayload({
				authorizationRequestPayload: request,
				authorizationResponsePayload: response,
			});
			if (!("dcql" in validated)) {
				res.sendStatus(400);
				return;
			}
			const presented = validated.dcql.presentations.degree?.[0];
			if (typeof presented !== "string") {
				res.sendStatus(400);
				return;
			}
			const receipt = await check(presented);
			res
				.status(receipt.ok ? 200 : 400)
				.json(receipt.ok ? { issuer: receipt.value.issuer.entityId } : receipt.error);
		});
		const submit = (vp: string) =>
			submitOpenid4vpAuthorizationResponse({
				authorizationRequestPayload: request,
				authorizationResponsePayload: { vp_token: { degree: [vp] } },
				callbacks: {},
			});
		const success = await submit(presentation);
		expect(await success.response.json(), String(formatError)).toEqual({ issuer });
		// Keep the format valid while changing the issuer signer, then vary presentation inputs independently.
		const unlisted = await check(await present(await issue(otherKey)));
		expect(unlisted).toMatchObject({ ok: false, error: { reason: "no_matching_key" } });
		for (const [invalid, diagnostic] of [
			[await present(credential, randomUUID()), /nonce/i],
			[await present(credential, request.nonce, "https://other.example"), /audience/i],
			[
				presentation.replace(
					/~[^~]+~/,
					"~" +
						Buffer.from(JSON.stringify(["salt", "degree", "Changed"])).toString("base64url") +
						"~",
				),
				/disclos|digest|sd_hash/i,
			],
		] as const) {
			formatError = undefined;
			expect(await check(invalid)).toMatchObject({
				ok: false,
				error: { reason: "signature_invalid" },
			});
			expect(String(formatError)).toMatch(diagnostic);
		}
	});
});
