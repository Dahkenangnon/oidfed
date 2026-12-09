/** Participant profiles and production SDK operations displayed on the homepage. */
export type Topology = "direct" | "delegated";
export const anchorId = "https://authority.campus.example";
export const intermediateId = "https://registry.campus.example";

export const tracks = {
	oidc: {
		name: "Campus portal",
		service: "portal",
		host: "portal.campus.example",
		role: "Relying Party",
		type: "openid_relying_party",
		pkg: "@oidfed/oidc",
		guide: "/docs/features/15.2.oidc-automatic-registration",
		job: "Your campus portal is a Relying Party. A visiting student can sign in through their home university’s OpenID Provider. The portal publishes its redirect URI and signs its authorization requests.",
		roleSource: `const role = new OidcRelyingPartyRole({
  signing: { requestObject: "protocol" },
  metadata: {
    redirect_uris: [callbackUri],
    response_types: ["code"],
    client_registration_types: ["automatic"],
  },
});`,
		operation: `const registration = await role.automaticallyRegister({
  opEntityId, redirect_uri: callbackUri,
  scope: "openid", state, nonce,
});
if (!registration.ok) throw registration.error;`,
		outcome:
			"When a visiting student signs in, the portal resolves their home university’s OpenID Provider and prepares a signed request. The portal delivers it as indicated in the result. The provider verifies the request and handles registration.",
		explorerTool: "/oidc/compare",
		explorerLabel: "Compare the portal and provider",
	},
	presentation: {
		name: "Campus reader",
		service: "reader",
		host: "reader.campus.example",
		role: "Credential Verifier",
		type: "openid_credential_verifier",
		pkg: "@oidfed/wallet",
		guide: "/docs/features/16.2.wallet-discovery",
		job: "Your campus library runs a reader as a Credential Verifier. A visiting student presents a student credential from their wallet. The reader publishes the formats it accepts and where the wallet can send its response.",
		roleSource: `const role = new CredentialVerifierRole({
  signing: { authorizationRequest: "protocol" },
  metadata: {
    response_uris: [responseUri],
    vp_formats_supported: supportedFormats,
  },
});`,
		operation: `const wallet = new WalletInstance({ engine, trustAnchors });
const verifier = await wallet.discoverCredentialVerifier(participantId);
if (!verifier.ok) throw verifier.error;`,
		outcome:
			"At the library, the student’s wallet validates the reader’s chain and obtains its effective verifier metadata. The wallet still has to verify the signed presentation request before sharing a credential.",
		explorerTool: "/wallet",
		explorerLabel: "Inspect verifier metadata",
	},
	issuance: {
		name: "Campus registrar",
		service: "registrar",
		host: "registrar.campus.example",
		role: "Credential Issuer",
		type: "openid_credential_issuer",
		pkg: "@oidfed/wallet",
		guide: "/docs/features/16.3.wallet-issuer-discovery",
		job: "Your campus registrar acts as a Credential Issuer. It publishes its issuance endpoint, the student credentials it offers and the public keys that verify those credentials.",
		roleSource: `const role = new CredentialIssuerRole({
  metadata: {
    credential_issuer: participantId,
    credential_endpoint: credentialEndpoint,
    authorization_servers: [authorizationServerId],
    credential_configurations_supported: credentialTypes,
    jwks: credentialSigningKeys,
  },
});`,
		operation: `const wallet = new WalletInstance({ engine, trustAnchors });
const issuer = await wallet.discoverCredentialIssuer(participantId);
if (!issuer.ok) throw issuer.error;`,
		outcome:
			"When a student requests a credential, their wallet validates the registrar and its advertised Authorization Server. The wallet then uses the verified endpoints in its issuance flow.",
		explorerTool: "/wallet",
		explorerLabel: "Inspect issuer metadata",
	},
} as const;
export type Track = keyof typeof tracks;

export const operations = {
	join: `const trustAnchors = createTrustAnchorSet([{
  entityId: anchorId,
  jwks: approvedAnchorKeys,
}]);`,
	establish: `const anchor = await TrustAnchor.create({
  entityId: anchorId,
  crypto: authorityCrypto,
  storage: authorityStorage,
  metadata: { federation_entity: {
    federation_fetch_endpoint: fetchEndpoint,
    federation_list_endpoint: listEndpoint,
  } },
});`,
	custody: `// Public keys the superior can check during enrollment.
const { publishedJwks } = await keyring.entry("federation");`,
	publish: `const leaf = await Leaf.create({
  entityId: participantId,
  authorityHints: [superiorId],
  crypto: { engine, keyring }, trustAnchors,
  storage: participantStorage,
  metadata: participantMetadata, roles: [role],
});

export const handleRequest = (request: Request) =>
  leaf.handleRequest(request);`,
	enroll: `await superior.registerSubordinate({
  entityId: participantId,
  jwks: approvedFederationKeys,
  entityTypes: [role.type],
  isIntermediate: false,
});`,
	inspect: `const result = await discoverEntity(
  participantId, trustAnchors, { engine },
);
if (!result.ok) throw result.error;

const { resolvedMetadata, trustChain } = result.value;
const validUntil = trustChain.expiresAt;`,
	rotate: `// Publish the replacement alongside the active key.
await keyring.publish("federation", nextSigner);
await leaf.refreshEntityConfiguration();`,
};
