import { createTrustAnchorSet, entityId } from "@oidfed/core";
import { Leaf, type LeafConfig } from "@oidfed/leaf";
import { FixtureCrypto, generateSigningKey } from "../../tap/fixtures/software-crypto.js";
import { createLeafApp } from "../participants/leaf-app.js";
import { type FederationTestBed, getAuthorityEntity } from "./launcher.js";
/** Publish HTTPS leaf participants under the test anchor. Each leaf gets a federation key independent of its protocol signers. */
export function walletFederationParticipants({ server, entities }: FederationTestBed) {
	const authority = getAuthorityEntity(entities, "https://ta.ofed.test");
	const id = (name: string) => entityId(`https://${name}.ofed.test:${server.port}`);
	const anchor = id("ta");
	const anchors = createTrustAnchorSet([
		{ entityId: anchor, jwks: { keys: [authority.keys.public] } },
	]);
	async function publish(name: string, metadata: LeafConfig["metadata"]) {
		const keys = await generateSigningKey();
		const subject = id(name);
		const leaf = await Leaf.create({
			entityId: subject,
			authorityHints: [anchor],
			metadata: { federation_entity: {}, ...metadata },
			crypto: FixtureCrypto.fromJWK(keys.privateKey),
		});
		const app = createLeafApp(leaf, subject);
		server.addEntity(subject, app);
		await authority.server.registerSubordinate({
			entityId: subject,
			jwks: { keys: [keys.publicKey] },
		});
		return app;
	}
	return { id, anchors, publish };
}
