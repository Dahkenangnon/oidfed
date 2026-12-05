import {
	decodeApplicationJwt,
	MemoryFederationStorage,
	type Result,
	verifyApplicationJwt,
} from "@oidfed/core";
import {
	authenticateWalletRequest,
	CredentialIssuerRole,
	CredentialVerifierInstance,
	CredentialVerifierProviderRole,
	CredentialVerifierRole,
	WalletInstance,
	WalletProviderRole,
} from "@oidfed/wallet";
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
function value<T>(result: Result<T>): T {
	if (!result.ok) throw new Error(result.error.description);
	return result.value;
}
function sign(
	signer: SigningEntryFixture,
	typ: string,
	claims: Record<string, unknown>,
	header = {},
) {
	return signer.signJwt(new TextEncoder().encode(JSON.stringify(claims)), {
		typ,
		alg: signer.alg,
		kid: signer.kid,
		...header,
	});
}

describe("Wallet Draft 06 over HTTPS", () => {
	const bed = useFederation({ ...singleAnchorTopology, name: "wallet-06" });

	const formats = { "dc+sd-jwt": {} };
	const vct = "https://example.com/identity";
	function issuerMetadata(id: string, signer?: SigningEntryFixture) {
		return {
			credential_issuer: id,
			credential_endpoint: `${id}/credentials`,
			...(signer && { jwks: signer.publishedJwks }),
			credential_configurations_supported: {
				identity: { format: "dc+sd-jwt", vct, scope: "identity" },
			},
		};
	}

	it.each([true, false])(
		"authenticates the Wallet and binds its credential proof (external AS: %s)",
		async (external) => {
			const { id, publish, anchors } = walletFederationParticipants(bed());
			const providerName = external
				? "wallet-06-external-provider"
				: "wallet-06-colocated-provider";
			const issuerName = external ? "wallet-06-external-issuer" : "wallet-06-colocated-issuer";
			const provider = id(providerName),
				issuer = id(issuerName),
				as = external ? id("wallet-06-as") : issuer;
			const now = Math.floor(Date.now() / 1000);
			const signer = new SigningEntryFixture((await generateSigningKey()).privateKey);
			const holder = new SigningEntryFixture((await generateSigningKey()).privateKey);
			const credentialKey = new SigningEntryFixture((await generateSigningKey()).privateKey);
			await publish(providerName, {
				openid_wallet_provider: { vp_formats_supported: formats, jwks: signer.publishedJwks },
			});
			const serverMetadata = {
				oauth_authorization_server: {
					issuer: as,
					authorization_endpoint: `${as}/authorize`,
					token_endpoint: `${as}/token`,
					response_types_supported: ["code"],
				},
			};
			const issuerApp = await publish(issuerName, {
				...(!external && serverMetadata),
				openid_credential_issuer: {
					...issuerMetadata(issuer),
					...(external && { authorization_servers: [as] }),
				},
			});
			// Both layouts must discover the token endpoint and authenticate the same wallet proof.
			const asApp = external ? await publish("wallet-06-as", serverMetadata) : issuerApp;
			const wallet = new WalletInstance({ ...options, trustAnchors: anchors });
			const discovered = value(await wallet.discoverCredentialIssuer(issuer));
			expect(discovered.authorizationServers.map((server) => server.entityId)).toEqual([as]);

			const storage = new MemoryFederationStorage({
				namespace: as,
				capabilities: ["replay"],
				engine: testEngine,
			});
			const accessToken = crypto.randomUUID();
			asApp.post("/token", async (req, res) => {
				const headers = new Headers();
				for (const name of ["OAuth-Client-Attestation", "OAuth-Client-Attestation-PoP"]) {
					const token = req.get(name);
					if (token) headers.set(name, token);
				}
				const auth = await authenticateWalletRequest(headers, anchors, {
					...options,
					storage,
					audience: as,
					acceptWallet: (evidence) => evidence.provider.entityId === provider,
				});
				if (auth.ok) res.json({ access_token: accessToken, token_type: "Bearer" });
				else res.sendStatus(401);
			});
			const attestationJwt = value(
				await WalletProviderRole.createWalletAttestation(
					provider,
					{
						subject: "wallet-type",
						confirmationKey: holder.signer.publicJwk,
						expiresAt: now + 300,
					},
					signer,
					{ ...options, walletProfile: "draft-06" },
				),
			);
			const headers = value(
				await wallet.createWalletAuthenticationHeaders({
					attestationJwt,
					instanceSigner: holder,
					audience: as,
				}),
			);
			const tokenEndpoint = String(discovered.authorizationServers[0]?.metadata.token_endpoint);
			const granted = await fetch(tokenEndpoint, { method: "POST", headers });
			expect(granted.status).toBe(200);
			const grant = (await granted.json()) as { access_token: string };
			const replay = await fetch(tokenEndpoint, { method: "POST", headers });
			expect(replay.status).toBe(401);
			await replay.text();

			const nonce = crypto.randomUUID();
			// The credential endpoint checks the holder signature against the attested key and its own nonce.
			issuerApp.post("/credentials", express.json(), async (req, res) => {
				if (req.get("authorization") !== `Bearer ${accessToken}`) {
					res.sendStatus(401);
					return;
				}
				const proof = req.body.proofs.jwt[0];
				const { header } = value(decodeApplicationJwt(proof, {}));
				const evidence = await CredentialIssuerRole.verifyKeyAttestation(
					String(header.key_attestation),
					anchors,
					{ ...options, proofType: "jwt", providerId: provider },
				);
				if (!evidence.ok || evidence.value.claims.nonce !== nonce) {
					res.sendStatus(400);
					return;
				}
				const verified = await verifyApplicationJwt(
					proof,
					{ keys: evidence.value.claims.attested_keys },
					"openid4vci-proof+jwt",
					options,
					issuer,
				);
				res.sendStatus(verified.ok && verified.value.nonce === nonce ? 200 : 400);
			});
			const keyAttestation = await sign(signer, "key-attestation+jwt", {
				iss: provider,
				iat: now,
				exp: now + 300,
				nonce,
				attested_keys: [credentialKey.signer.publicJwk],
			});
			for (const [key, challenge, expected] of [
				[holder, nonce, 400],
				[credentialKey, "stale", 400],
				[credentialKey, nonce, 200],
			] as const) {
				const proof = await sign(
					key,
					"openid4vci-proof+jwt",
					{ aud: issuer, iat: now, nonce: challenge },
					{ key_attestation: keyAttestation },
				);
				const response = await fetch(String(discovered.metadata.credential_endpoint), {
					method: "POST",
					headers: {
						"content-type": "application/json",
						authorization: `Bearer ${grant.access_token}`,
					},
					body: JSON.stringify({ proofs: { jwt: [proof] } }),
				});
				expect(response.status).toBe(expected);
				await response.text();
			}
		},
	);

	it("retrieves a direct verifier's signed request from its registered URI and checks the response redirect", async () => {
		const { id, publish, anchors } = walletFederationParticipants(bed());
		const verifier = id("direct-wallet-verifier");
		const signer = new SigningEntryFixture((await generateSigningKey()).privateKey);
		const uri = `${verifier}/request`;
		const redirect = `${verifier}/complete`;
		const app = await publish("direct-wallet-verifier", {
			openid_credential_verifier: {
				vp_formats_supported: formats,
				jwks: signer.publishedJwks,
				request_uris: [uri],
				response_uris: [`${verifier}/response`],
				redirect_uris: [redirect],
			},
		});
		const jwt = value(
			await CredentialVerifierRole.createAuthorizationRequest(
				verifier,
				{
					response_type: "vp_token",
					response_mode: "direct_post",
					response_uri: `${verifier}/response`,
					nonce: crypto.randomUUID(),
					dcql_query: {
						credentials: [{ id: "identity", format: "dc+sd-jwt", meta: { vct_values: [vct] } }],
					},
				},
				signer,
				options,
			),
		);
		app.get("/request", (_req, res) => res.type("application/oauth-authz-req+jwt").send(jwt));
		const wallet = new WalletInstance({ ...options, trustAnchors: anchors });
		expect(value(await wallet.discoverCredentialVerifier(verifier)).entityId).toBe(verifier);
		const handle = value(
			await wallet.prepareAuthorizationRequest({
				client_id: `openid_federation:${verifier}`,
				request_uri: uri,
			}),
		);
		expect(handle.requestUri).toBe(uri);
		if (!handle.requestUri) throw new Error("Missing approved request URI");
		// Only fetch after federation metadata authorizes this exact request URI.
		const response = await fetch(handle.requestUri);
		expect(response.ok).toBe(true);
		const request = value(await wallet.completeAuthorizationRequest(handle, await response.text()));
		expect(wallet.validateResponseRedirect(request, redirect).ok).toBe(true);
		expect(wallet.validateResponseRedirect(request, `${verifier}/unregistered`).ok).toBe(false);
	});

	it("authenticates a provider-attested terminal, enforces a wallet claim policy and verifies the credential issuer", async () => {
		const { id, publish, anchors } = walletFederationParticipants(bed());
		const provider = id("terminal-provider"),
			verifier = id("terminal-verifier"),
			issuer = id("presented-issuer");
		const signer = new SigningEntryFixture((await generateSigningKey()).privateKey);
		const terminal = new SigningEntryFixture((await generateSigningKey()).privateKey);
		const credentialKey = new SigningEntryFixture((await generateSigningKey()).privateKey);
		const now = Math.floor(Date.now() / 1000);
		await publish("terminal-provider", {
			openid_credential_verifier_provider: { jwks: signer.publishedJwks },
		});
		await publish("terminal-verifier", {
			openid_credential_verifier: {
				vp_formats_supported: formats,
				credential_verifier_providers: [provider],
				response_uris: [`${verifier}/response`],
			},
		});
		await publish("presented-issuer", {
			openid_credential_issuer: issuerMetadata(issuer, credentialKey),
		});
		const attestation = value(
			await CredentialVerifierProviderRole.createVerifierAttestation(
				provider,
				{
					sub: verifier,
					cnf: { jwk: terminal.signer.publicJwk },
					exp: now + 300,
					additionalClaims: { service_area: "north" },
				},
				signer,
				anchors,
				options,
			),
		);
		const reader = new CredentialVerifierInstance({ ...options, trustAnchors: anchors });
		const wallet = new WalletInstance({ ...options, trustAnchors: anchors });
		const jwt = value(
			await reader.createAttestedAuthorizationRequest({
				verifierId: verifier,
				request: {
					response_type: "vp_token",
					response_mode: "direct_post",
					response_uri: `${verifier}/response`,
					nonce: crypto.randomUUID(),
					dcql_query: {
						credentials: [{ id: "identity", format: "dc+sd-jwt", meta: { vct_values: [vct] } }],
					},
				},
				verifierAttestation: attestation,
				instanceSigner: terminal,
			}),
		);
		// The signature stays valid in both runs. Only the wallet’s policy for the authenticated terminal claim changes.
		for (const region of ["south", "north"]) {
			const prepared = value(
				await wallet.prepareAuthorizationRequest(
					{ client_id: `verifier_attestation:${verifier}`, request: jwt },
					{
						queryPolicy: ({ verifierAttestation }) =>
							verifierAttestation?.claims.service_area === region,
					},
				),
			);
			const verified = await wallet.completeAuthorizationRequest(prepared, jwt);
			expect(verified.ok).toBe(region === "north");
		}
		// This fixture adapter verifies one JWT format. Trust in the actual signer comes from §8.7.
		const format = "fixture+jwt";
		const credential = await sign(credentialKey, format, { iss: issuer, exp: now + 300 });
		const checked = value(
			await reader.verifyFederatedCredential(credential, {
				credentialAdapter: {
					inspect(token) {
						const decoded = value(decodeApplicationJwt(token, {}));
						return { issuerId: String(decoded.payload.iss), format };
					},
					async verify({ credential: token, keys }) {
						for (const key of keys.keys) {
							const result = await verifyApplicationJwt(token, { keys: [key] }, format, {
								...options,
								allowedAlgorithms: ["ES256"],
							});
							if (result.ok)
								return {
									issuerId: String(result.value.iss),
									format,
									algorithm: "ES256",
									signingKey: key,
									validUntil: Number(result.value.exp),
								};
						}
						return "no_matching_key";
					},
				},
			}),
		);
		expect(checked.issuer.entityId).toBe(issuer);
		expect(checked.signingKey.kid).toBe(credentialKey.kid);
	});
});
