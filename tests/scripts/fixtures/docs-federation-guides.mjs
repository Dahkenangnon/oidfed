// Runs inside the packed consumer alongside the compiled documentation examples.
import assert from "node:assert/strict";
import { TrustAnchor } from "@oidfed/authority";
import { createTrustAnchorSet, MemoryFederationStorage, verifyEntityStatement } from "@oidfed/core";
import { engine, generateSoftwareKey, softwareCrypto } from "./software-crypto.mjs";
import { createAcademicFederation } from "./createAcademicFederation.mjs";
import { beginUmeaOpLogin } from "./beginUmeaOpLogin.mjs";
import { acceptLigoWikiRequest } from "./acceptLigoWikiRequest.mjs";
import { discoverUmeaOp } from "./discoverUmeaOp.mjs";
import { preferCampus } from "./preferCampus.mjs";
import { requireCampus } from "./requireCampus.mjs";
import { updateUmeaOpKeys } from "./updateUmeaOpKeys.mjs";
import { withdrawUmeaOp } from "./withdrawUmeaOp.mjs";
import { umeaOpHistory } from "./umeaOpHistory.mjs";
import { readSubordinateHistory } from "./readSubordinateHistory.mjs";
import { localizedLibrary } from "./localizedLibrary.mjs";
import { retrieveVerifierMark } from "./retrieveVerifierMark.mjs";
import { publishCarRental } from "./publishCarRental.mjs";
import { removeExpiredPublication } from "./removeExpiredPublication.mjs";

function checked(result) {
	assert.ok(result.ok, result.error?.description);
	return result.value;
}

const hosts = new Map();
const httpClient = (input, init) => {
	const request = new Request(input, init);
	const host = hosts.get(new URL(request.url).origin);
	assert.ok(host, "Unexpected request to " + request.url);
	return host.handleRequest(request);
};
// This isolated process also routes calls from examples using the default transport.
globalThis.fetch = httpClient;
const opTokenKey = await generateSoftwareKey("RS256");
async function checkAutomaticRegistration(options) {
	const registrations = [];
	const fed = await createAcademicFederation(
		{ keys: [opTokenKey.publicKey] },
		async (id) => { registrations.push(id); },
		{ httpClient, ...options },
	);
	for (const host of [fed.eduGain, fed.swamid, fed.umu, fed.inCommon, fed.op, fed.rp]) {
		hosts.set(host.entityId, host);
	}

	let requestObject;
	await beginUmeaOpLogin(fed.rpRole, "session-state", "session-nonce", (endpoint, fields) => {
		assert.equal(endpoint, fed.op.entityId + "/auth");
		requestObject = fields.request;
	});
	assert.ok(requestObject);
	assert.equal(checked(await acceptLigoWikiRequest(fed.opRole, requestObject)).rpEntityId, fed.rp.entityId);
	const replay = await acceptLigoWikiRequest(fed.opRole, requestObject);
	assert.equal(replay.ok, false);
	assert.match(replay.error.description, /already been used/i);
	assert.deepEqual(registrations, [fed.rp.entityId]);
	return fed;
}

await checkAutomaticRegistration({ clock: { now: () => 1_700_000_000 } });
const fed = await checkAutomaticRegistration({});

for (const result of [
	await discoverUmeaOp(fed.rp),
	await preferCampus(fed.trustAnchors, { engine, httpClient }),
	await requireCampus(fed.trustAnchors, { engine, httpClient }),
]) {
	const discovered = checked(result);
	assert.equal(discovered.entityId, fed.op.entityId);
	assert.equal(discovered.trustChain.trustAnchorId, fed.eduGain.entityId);
}
assert.throws(() => requireCampus(new Map(), { engine, httpClient }), /Configure the eduGAIN anchor/);

const umuKeys = JSON.parse(Buffer.from((await fed.umu.getEntityConfiguration()).split(".")[1], "base64url")).jwks;
const replacement = await generateSoftwareKey();
await updateUmeaOpKeys(fed.umu, { keys: [replacement.publicKey] });
await withdrawUmeaOp(fed.umu);
const history = checked(await readSubordinateHistory(engine, umuKeys));
assert.deepEqual(history.federation_registration_events.map((entry) => entry.event), [
	"registration", "jwks_update", "revocation",
]);
assert.equal(typeof await umeaOpHistory(fed.umu), "string");

const key = await generateSoftwareKey();
const crypto = softwareCrypto(key.privateKey);
const jwks = { keys: [key.publicKey] };
const localized = await localizedLibrary(crypto);
const claims = checked(await verifyEntityStatement(await localized.publish(), jwks, { engine })).payload;
assert.equal(claims.metadata.federation_entity["organization_name#fr"], "Portail de recherche");
assert.equal(claims.sub, localized.library.entityId);

const issuer = "https://auditor.example";
const type = "https://licence-federation.example/marks/approved-verifier";
const auditor = await TrustAnchor.create({
	entityId: issuer, crypto, storage: new MemoryFederationStorage({ namespace: issuer }),
	trustMarkIssuer: {}, trustMarkIssuers: { [type]: [issuer] },
	metadata: { federation_entity: {
		federation_fetch_endpoint: issuer + "/fetch", federation_list_endpoint: issuer + "/list",
		federation_trust_mark_endpoint: issuer + "/marks",
	} },
});
hosts.set(issuer, auditor);
const jwt = await auditor.issueTrustMark("https://car-rental.example", type);
const holder = await publishCarRental(softwareCrypto(replacement.privateKey), jwt, {
	kind: "out-of-band", issuer, allowedTrustMarkTypes: [type], keys: jwks,
});
assert.equal(holder.getTrustMarks()[0].trust_mark, jwt);
await removeExpiredPublication(holder, jwt);
assert.deepEqual(holder.getTrustMarks(), []);
const marks = await retrieveVerifierMark(holder, createTrustAnchorSet([{ entityId: issuer, jwks }]));
assert.deepEqual(marks, [{ trust_mark_type: type, trust_mark: jwt }]);

const { createLicenceDirectory } = await import("./createLicenceDirectory.mjs");
const { findDrivingLicenceIssuers } = await import("./findDrivingLicenceIssuers.mjs");
const licenceId = "https://licence-federation.example";
const licenceAnchor = await TrustAnchor.create({
	entityId: licenceId, crypto, storage: new MemoryFederationStorage({ namespace: licenceId }),
	metadata: { federation_entity: {
		federation_fetch_endpoint: licenceId + "/fetch", federation_list_endpoint: licenceId + "/list",
	} },
});
hosts.set(licenceId, licenceAnchor);
const directory = await createLicenceDirectory(crypto, createTrustAnchorSet([{ entityId: licenceId, jwks }]));
hosts.set(directory.publisher.entityId, directory.publisher);
checked(await directory.refresh());
const result = checked(await findDrivingLicenceIssuers(engine, directory.publisher.entityId + "/collection"));
assert.deepEqual(result.entities, checked(await directory.query()).entities);
