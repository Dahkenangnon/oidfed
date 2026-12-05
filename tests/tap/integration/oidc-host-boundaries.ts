import type QUnit from "qunit";
import { Leaf } from "../../../packages/leaf/src/index.js";
import {
	OAuthAuthorizationServerRole,
	OAuthClientRole,
	OAuthResourceRole,
	OidcProviderRole,
	OidcRelyingPartyRole,
} from "../../../packages/oidc/src/index.js";
import { createMockFederation, LEAF_ID, TA_ID } from "../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	PurposeBindingsFixture,
	SigningEntryFixture,
} from "../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("oidc / protocol metadata boundaries", () => {
		test("roles reject malformed composed publication while bare federation hosts stay protocol-neutral", async (t) => {
			const f = await createMockFederation();
			const provider = new PurposeBindingsFixture({
				requestObjectSigner: new SigningEntryFixture(f.leafProtocolSigningKey),
			});
			const roles = [
				new OidcRelyingPartyRole({
					signing: provider,
					metadata: { redirect_uris: 42 },
				}),
				new OidcProviderRole({
					metadata: {
						response_types_supported: 42,
						client_registration_types_supported: ["explicit"],
					},
				}),
				new OAuthAuthorizationServerRole({
					metadata: {
						response_types_supported: 42,
						client_registration_types_supported: ["explicit"],
					},
				}),
				new OAuthClientRole({ signing: provider, metadata: { redirect_uris: 42 } }),
				new OAuthResourceRole({ metadata: { resource: 42 } }),
			];
			const config = {
				entityId: LEAF_ID,
				authorityHints: [TA_ID],
				trustAnchors: f.trustAnchors,
				crypto: FixtureCrypto.fromJWK(f.leafSigningKey),
			};
			for (const role of roles)
				await t.rejects(
					(async () =>
						await Leaf.create(
							fixtureHostConfig({ ...config, metadata: { [role.type]: {} }, roles: [role] }),
						))(),
					/metadata/i,
					role.type,
				);
			t.ok(
				await Leaf.create(
					fixtureHostConfig({
						...config,
						metadata: { openid_provider: { response_types_supported: 42 } },
					}),
				),
			);
			const role = new OidcRelyingPartyRole({ signing: provider });
			await t.rejects(
				(async () =>
					await Leaf.create(
						fixtureHostConfig({
							...config,
							metadata: { openid_relying_party: { redirect_uris: 42 } },
							roles: [role],
						}),
					))(),
				/metadata/i,
			);
			t.ok(
				await Leaf.create(
					fixtureHostConfig({
						...config,
						metadata: { openid_relying_party: {} },
						roles: [new OidcRelyingPartyRole({ signing: provider })],
					}),
				),
			);
		});
	});
};
