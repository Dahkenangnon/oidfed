import {
	bindFederationOptions,
	createTrustAnchorSet,
	entityId,
	MemoryFederationStorage,
	StorageCapabilityError,
} from "@oidfed/core";
import { Leaf } from "@oidfed/leaf";
import { OidcProviderRole } from "@oidfed/oidc";
import type QUnit from "qunit";
import { FixtureCrypto, generateSigningKey } from "../fixtures/software-crypto.js";

export default function storageTests(Q: QUnit): void {
	Q.module("federation storage", () => {
		Q.test(
			"host storage is required only for the published provider functions that use it",
			async (t) => {
				const keys = await generateSigningKey("ES256");
				const crypto = FixtureCrypto.fromJWK(keys.privateKey);
				const id = "https://provider.example";
				const anchor = entityId("https://anchor.example");
				const trustAnchors = createTrustAnchorSet([
					{ entityId: anchor, jwks: { keys: [keys.publicKey] } },
				]);
				const config = {
					entityId: id,
					crypto,
					authorityHints: [anchor],
					trustAnchors,
					metadata: {},
				};
				const explicit = () =>
					new OidcProviderRole({ metadata: { client_registration_types_supported: ["explicit"] } });
				t.ok(await Leaf.create({ ...config, roles: [explicit()] }));
				const automatic = () =>
					new OidcProviderRole({
						metadata: { client_registration_types_supported: ["automatic", "explicit"] },
					});
				await t.rejects(Leaf.create({ ...config, roles: [automatic()] }), StorageCapabilityError);
				const storage = new MemoryFederationStorage({ namespace: id, capabilities: ["replay"] });
				t.ok(await Leaf.create({ ...config, storage, roles: [automatic()] }));
				const injected = new MemoryFederationStorage({ namespace: "ignored" });
				const override = { storage: injected, clockSkewSeconds: 123 };
				t.strictEqual(bindFederationOptions({ crypto, storage }, override).storage, storage);
				t.strictEqual(bindFederationOptions(crypto, override).storage, undefined);
			},
		);
	});
}
