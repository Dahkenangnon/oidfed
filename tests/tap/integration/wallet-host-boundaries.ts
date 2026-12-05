import { decodeCompactJws, StaticKeyring } from "@oidfed/crypto";
import type QUnit from "qunit";
import { Leaf } from "../../../packages/leaf/src/index.js";
import {
	CredentialVerifierProviderRole,
	CredentialVerifierRole,
	WalletProviderRole,
} from "../../../packages/wallet/src/index.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	PurposeBindingsFixture,
	SigningEntryFixture,
} from "../fixtures/software-crypto.js";
import { walletFederation } from "../fixtures/wallet.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("wallet / federation profile regressions", () => {
		test("instance signers inherit role chains and role or host anchors", async (t) => {
			const f = await walletFederation();
			for (const source of ["role", "options", "host"] as const) {
				for (const kind of ["provider", "verifier"] as const) {
					const options = {
						...f.options,
						trustChain: f.chains.get(f.ids[kind]),
						maxTotalFetches: 0,
						offline: true,
						...(source === "options" ? { trustAnchors: f.anchors } : {}),
					};
					const config = {
						metadata:
							f.metadata[kind][
								kind === "provider" ? "openid_wallet_provider" : "openid_credential_verifier"
							],
						options,
						...(source === "role" ? { trustAnchors: f.anchors } : {}),
					};
					const role =
						kind === "provider"
							? new WalletProviderRole({
									...config,
									signing: new PurposeBindingsFixture({
										walletAttestationSigner: new SigningEntryFixture(
											f.protocol.provider.privateKey,
										),
									}),
								})
							: new CredentialVerifierRole({
									...config,
									signing: new PurposeBindingsFixture({
										authorizationRequestSigner: new SigningEntryFixture(
											f.protocol.verifier.privateKey,
										),
									}),
								});
					await Leaf.create(
						fixtureHostConfig({
							entityId: f.ids[kind],
							authorityHints: [f.ids.anchor],
							metadata: { federation_entity: {} },
							roles: [role],
							...(source === "host" ? { trustAnchors: f.anchors } : {}),
							crypto: new FixtureCrypto({
								signer: new SigningEntryFixture(f.keys[kind].privateKey),
								publicJwk: f.keys[kind].publicKey,
							}),
						}),
					);
					const result =
						role instanceof WalletProviderRole
							? await role.createWalletAttestation({
									subject: "instance",
									expiresAt: 4000,
									confirmationKey: f.protocol.issuer.publicKey,
								})
							: await role.createAuthorizationRequest(f.requestPayload);
					t.true(result.ok, `${source}/${kind}: ${JSON.stringify(result)}`);
					await t.rejects(
						(() =>
							role instanceof WalletProviderRole
								? role.createWalletAttestation(
										{
											subject: "instance",
											expiresAt: 4000,
											confirmationKey: f.protocol.issuer.publicKey,
										},
										{ trustAnchors: new Map() },
									)
								: role.createAuthorizationRequest(f.requestPayload, { trustAnchors: new Map() }))(),
						/Pinned trust anchors/,
						"explicit empty anchors cannot fall back",
					);
				}
			}
		});
	});
	module("Wallet verifier instances", () => {
		test("a composed provider publishes its protocol key and signs with the configured purpose", async (t) => {
			const f = await walletFederation({
				verifierProvider: "delegated",
				verifierOverride: { credential_verifier_providers: ["https://provider.example"] },
			});
			const issuer = new SigningEntryFixture(f.protocol.provider.privateKey);
			const params = { sub: f.ids.verifier, exp: 1800, cnf: { jwk: f.protocol.issuer.publicKey } };
			const role = new CredentialVerifierProviderRole({
				signing: { verifierAttestation: "terminal-provider" },
				trustAnchors: f.anchors,
			});
			const keyring = new StaticKeyring({
				signers: {
					federation: new SigningEntryFixture(f.keys.provider.privateKey).signer,
					"terminal-provider": issuer.signer,
				},
			});
			const leaf = await Leaf.create({
				entityId: f.ids.provider,
				authorityHints: [f.ids.anchor],
				crypto: { engine: f.options.engine, keyring },
				options: f.options,
				roles: [role],
				metadata: { federation_entity: {} },
			});
			t.propContains(decodeCompactJws(await leaf.getEntityConfiguration()).payload, {
				metadata: {
					openid_credential_verifier_provider: { jwks: { keys: [issuer.signer.publicJwk] } },
				},
			});
			t.true(
				(await role.createVerifierAttestation(params, { entityChains: f.chains, offline: true }))
					.ok,
			);
			t.true(CredentialVerifierProviderRole.parsePublicationMetadata({}).success);
			t.false(
				CredentialVerifierProviderRole.parseMetadata({ jwks_uri: "https://provider.example/keys" })
					.success,
			);
			t.false(
				CredentialVerifierRole.parsePublicationMetadata({ credential_verifier_providers: [] })
					.success,
			);
		});
	});
};
