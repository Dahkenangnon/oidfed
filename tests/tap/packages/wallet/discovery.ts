import type QUnit from "qunit";
import {
	CredentialIssuerRole,
	CredentialVerifierRole,
	WalletProviderRole,
} from "../../../../packages/wallet/src/index.js";
import { testEngine } from "../../fixtures/software-crypto.js";
import { walletFederation } from "../../fixtures/wallet.js";
import { attestation, token } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("wallet / discovery and adapters", () => {
		test("rejects wrong-subject, missing-role, malformed-role, and unavailable discovery evidence", async (t) => {
			const f = await walletFederation();
			t.false(
				(
					await WalletProviderRole.discover(f.ids.issuer, f.anchors, {
						...f.options,
						trustChain: f.chains.get(f.ids.provider),
					})
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.discover(f.ids.issuer, f.anchors, {
						...f.options,
					})
				).ok,
			);
			const malformed = await walletFederation({
				providerMetadata: { vp_formats_supported: undefined },
			});
			t.false(
				(
					await WalletProviderRole.discover(malformed.ids.provider, malformed.anchors, {
						...malformed.options,
					})
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.discover(f.ids.provider, f.anchors, {
						engine: testEngine,
						clock: f.clock,
						httpClient: async () => new Response(null, { status: 404 }),
					})
				).ok,
			);
			const controller = new AbortController();
			controller.abort();
			t.false(
				(
					await WalletProviderRole.discover(f.ids.provider, f.anchors, {
						...f.options,
						signal: controller.signal,
					})
				).ok,
			);
			const budget = await WalletProviderRole.discover(f.ids.provider, f.anchors, {
				...f.options,
				maxTotalFetches: 0,
			});
			t.true(budget.ok, "supplied evidence permits a zero transport budget");
		});
		test("resolves URI protocol keys through core with the shared fetch budget", async (t) => {
			const f = await walletFederation({
				providerMetadata: { jwks: undefined, jwks_uri: "https://provider.example/protocol-keys" },
			});
			f.routes.set(
				"https://provider.example/protocol-keys",
				() =>
					new Response(JSON.stringify({ keys: [f.protocol.provider.publicKey] }), {
						headers: { "content-type": "application/json" },
					}),
			);
			const jwt = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			t.true(
				(
					await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
						...f.options,
					})
				).ok,
			);
			t.deepEqual(f.requests, ["https://provider.example/protocol-keys"]);
			f.routes.delete("https://provider.example/protocol-keys");
			t.false(
				(
					await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
						...f.options,
					})
				).ok,
			);
		});
		test("discovers all roles with supplied evidence and no local identity", async (t) => {
			const f = await walletFederation();
			for (const [Role, name] of [
				[WalletProviderRole, "provider"],
				[CredentialIssuerRole, "issuer"],
				[CredentialVerifierRole, "verifier"],
			] as const) {
				const result = await Role.discover(f.ids[name], f.anchors, {
					...f.options,
					offline: true,
				});
				t.true(result.ok, JSON.stringify(result));
				if (result.ok) t.equal(result.value.entityId, f.ids[name]);
			}
			t.equal(f.requests.length, 0);
		});
		test("discovers through core HTTP resolution and enforces work and offline limits", async (t) => {
			const f = await walletFederation();
			const options = { clock: f.clock, httpClient: f.httpClient, clockSkewSeconds: 0 };
			t.true(
				(
					await WalletProviderRole.discover(f.ids.provider, f.anchors, {
						...options,
						engine: testEngine,
					})
				).ok,
			);
			t.true(f.requests.length > 0);
			t.false(
				(
					await WalletProviderRole.discover(f.ids.provider, f.anchors, {
						engine: testEngine,
						...options,
						maxTotalFetches: 1,
					})
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.discover(f.ids.provider, f.anchors, {
						engine: testEngine,
						offline: true,
					})
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.discover("http://invalid.example", f.anchors, {
						...options,
						engine: testEngine,
					})
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.discover(f.ids.provider, new Map(), {
						...f.options,
					})
				).ok,
			);
		});
		test("validates external authorization-server federation evidence", async (t) => {
			const f = await walletFederation({
				issuerMetadata: { authorization_servers: ["https://server.example"] },
			});
			const result = await CredentialIssuerRole.discover(f.ids.issuer, f.anchors, {
				...f.options,
				offline: true,
			});
			t.true(result.ok, JSON.stringify(result));
			if (result.ok) t.equal(result.value.authorizationServers[0]?.entityId, f.ids.server);
			const chains = new Map(f.chains);
			chains.delete(f.ids.server);
			t.false(
				(
					await CredentialIssuerRole.discover(f.ids.issuer, f.anchors, {
						...f.options,
						offline: true,
						entityChains: chains,
					})
				).ok,
			);
		});
		test("passes authenticated issuer/provider evidence and keys to format adapters", async (t) => {
			const f = await walletFederation();
			let calls = 0;
			const accepted = await CredentialVerifierRole.verifyCredential(
				"credential",
				f.ids.issuer,
				f.anchors,
				{
					...f.options,
					offline: true,
					verifyCredential: ({ credential, issuer, keys }) => {
						calls++;
						t.equal(credential, "credential");
						t.equal(issuer.entityId, f.ids.issuer);
						t.equal(keys?.keys[0]?.kid, f.protocol.issuer.publicKey.kid);
						return true;
					},
				},
			);
			t.true(accepted.ok);
			t.equal(calls, 1);
			t.false(
				(
					await CredentialVerifierRole.verifyCredential("bad", f.ids.issuer, f.anchors, {
						...f.options,
						verifyCredential: () => false,
					})
				).ok,
			);
			t.false(
				(
					await CredentialVerifierRole.verifyCredential("bad", f.ids.issuer, f.anchors, {
						...f.options,
						verifyCredential: () => {
							throw new Error("bad signature");
						},
					})
				).ok,
			);
			t.true(
				(
					await CredentialIssuerRole.verifyProviderAttestation(
						"custom",
						f.ids.provider,
						f.anchors,
						{
							...f.options,
							verifyAttestation: ({ keys }) =>
								keys?.keys[0]?.kid === f.protocol.provider.publicKey.kid,
						},
					)
				).ok,
			);
			t.false(
				(
					await CredentialIssuerRole.verifyProviderAttestation(
						"custom",
						f.ids.provider,
						f.anchors,
						{ ...f.options, verifyAttestation: () => false },
					)
				).ok,
			);
		});
		test("cancellation and deadlines release a stalled format verifier", async (t) => {
			const f = await walletFederation();
			const controller = new AbortController();
			const pending = CredentialVerifierRole.verifyCredential(
				"credential",
				f.ids.issuer,
				f.anchors,
				{
					...f.options,
					signal: controller.signal,
					verifyCredential: () => {
						controller.abort();
						return new Promise(() => {});
					},
				},
			);
			t.false((await pending).ok);
			t.false(
				(
					await CredentialVerifierRole.verifyCredential("credential", f.ids.issuer, f.anchors, {
						...f.options,
						httpTimeoutMs: 5,
						verifyCredential: () => new Promise(() => {}),
					})
				).ok,
			);
		});
	});
};
