// Appended to the compiled Quickstart in the isolated packed-package consumer.
import assert from "node:assert/strict";
import { createRelyingParty } from "./readme-rp.mjs";
import { generateSoftwareKey, softwareCrypto } from "./software-crypto.mjs";

const wrongPin = createTrustAnchorSet([{
	entityId: anchor.entityId,
	jwks: (await leafKeys.keyring.entry("federation")).publishedJwks,
}]);
const rejected = await discoverEntity(leaf.entityId, wrongPin, { engine, httpClient });
assert.equal(rejected.ok, false);

const federation = await generateSoftwareKey();
const protocol = await generateSoftwareKey();
const relyingParty = await createRelyingParty(softwareCrypto(federation.privateKey, protocol.privateKey), pins);
const response = await relyingParty.leaf.handleRequest(new Request("https://rp.example/.well-known/openid-federation"));
assert.equal(response.status, 200);
const payload = JSON.parse(Buffer.from((await response.text()).split(".")[1], "base64url"));
const metadata = payload.metadata.openid_relying_party;
assert.deepEqual(metadata.client_registration_types, ["automatic", "explicit"]);
assert.equal(metadata.client_registration_types_supported, undefined);

// Exercise the standalone guide functions with the same local participants.
const { campusPortal } = await import("./campusPortal.mjs");
const { verifyParticipant } = await import("./verifyParticipant.mjs");
const portal = await campusPortal(softwareCrypto(federation.privateKey, protocol.privateKey), pins);
const configuration = await portal.handleRequest(new Request("https://wiki.ligo.example/.well-known/openid-federation"));
assert.equal(configuration.status, 200);
const claims = JSON.parse(Buffer.from((await configuration.text()).split(".")[1], "base64url"));
assert.equal(claims.iss, portal.entityId);
assert.deepEqual(claims.metadata.openid_relying_party.redirect_uris, ["https://wiki.ligo.example/callback"]);

const originalFetch = globalThis.fetch;
try {
	globalThis.fetch = httpClient;
	const anchorJwks = (await anchorKeys.keyring.entry("federation")).publishedJwks;
	const verified = await verifyParticipant(leaf.entityId, anchor.entityId, anchorJwks);
	assert.equal(verified.federation_entity.organization_name, "Example Library");
	const unrelated = (await leafKeys.keyring.entry("federation")).publishedJwks;
	await assert.rejects(verifyParticipant(leaf.entityId, anchor.entityId, unrelated), /trust chain/i);
} finally {
	globalThis.fetch = originalFetch;
}
