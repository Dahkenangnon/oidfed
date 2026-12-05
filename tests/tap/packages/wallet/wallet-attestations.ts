import type { KeyringEntry } from "@oidfed/crypto";
import { decodeJwt } from "jose";
import type QUnit from "qunit";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import { CredentialIssuerRole, WalletProviderRole } from "../../../../packages/wallet/src/index.js";
import { replayStorage } from "../../../storage-fixtures.js";
import {
	generateSigningKey,
	instrumentSigningEntry,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { walletFederation } from "../../fixtures/wallet.js";
import { attestation, proof, token } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("wallet / Wallet Attestations", () => {
		test("bounds signing, cancellation, serialization, and final token size", async (t) => {
			const f = await walletFederation();
			const signer = new SigningEntryFixture(f.protocol.provider.privateKey);
			const params = {
				subject: "wallet",
				confirmationKey: f.protocol.issuer.publicKey,
				expiresAt: 4000,
			};
			const stalled = instrumentSigningEntry(signer, () => new Promise<string>(() => {}));
			t.false(
				(
					await WalletProviderRole.createWalletAttestation(f.ids.provider, params, stalled, {
						...f.options,
						httpTimeoutMs: 5,
					})
				).ok,
			);
			const controller = new AbortController();
			const cancelled = instrumentSigningEntry(signer, async () => {
				controller.abort();
				return "unused";
			});
			t.false(
				(
					await WalletProviderRole.createWalletAttestation(f.ids.provider, params, cancelled, {
						...f.options,
						signal: controller.signal,
					})
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.createWalletAttestation(
						f.ids.provider,
						{ ...params, claims: { invalid: 1n } },
						signer,
						{ ...f.options },
					)
				).ok,
			);
			const oversized = instrumentSigningEntry(signer, async () => "x".repeat(2000));
			t.false(
				(
					await WalletProviderRole.createWalletAttestation(f.ids.provider, params, oversized, {
						...f.options,
						maxResponseBytes: 1024,
					})
				).ok,
			);
		});
		test("rejects unsupported JWT algorithms, unknown key ids, and keys with incompatible use", async (t) => {
			const f = await walletFederation();
			const { base64url } = await import("jose");
			const unsigned = `${base64url.encode(JSON.stringify({ typ: "oauth-client-attestation+jwt", alg: "none" }))}.${base64url.encode(JSON.stringify(attestation(f)))}.AA`;
			t.false(
				(
					await CredentialIssuerRole.verifyWalletAttestation(unsigned, f.anchors, {
						...f.options,
					})
				).ok,
			);
			const unknown = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
				{ kid: "unknown" },
			);
			t.false(
				(
					await CredentialIssuerRole.verifyWalletAttestation(unknown, f.anchors, {
						...f.options,
					})
				).ok,
			);
			for (const change of [{ use: "enc" }, { key_ops: ["encrypt"] }, { alg: "ES384" }]) {
				const constrained = await walletFederation({
					providerMetadata: { jwks: { keys: [{ ...f.protocol.provider.publicKey, ...change }] } },
				});
				const jwt = await token(
					attestation(constrained),
					f.protocol.provider.privateKey,
					"oauth-client-attestation+jwt",
				);
				t.false(
					(
						await CredentialIssuerRole.verifyWalletAttestation(jwt, constrained.anchors, {
							...constrained.options,
						})
					).ok,
				);
			}
		});
		test("attestation creation rejects unsupported confirmation key types before signing", async (t) => {
			const pair = await generateSigningKey();
			const delegate = new SigningEntryFixture(pair.privateKey);
			let signatures = 0;
			const signer: KeyringEntry = instrumentSigningEntry(delegate, async (payload, header) => {
				signatures++;
				return delegate.signJwt(payload, header);
			});
			for (const confirmationKey of [
				{ kty: "oct" },
				{ kty: "oct", k: "secret" },
				{ kty: "FutureKey", future_public: "opaque" },
				pair.privateKey,
			]) {
				const result = await WalletProviderRole.createWalletAttestation(
					"https://provider.example",
					{ subject: "wallet", confirmationKey, expiresAt: 4000 },
					signer,
					{ engine: testEngine, clock: { now: () => 1500 } },
				);
				t.false(result.ok, JSON.stringify(confirmationKey.kty));
			}
			t.equal(signatures, 0, "invalid keys never reach the signer");
			const confirmationKey = { ...pair.publicKey };
			delete confirmationKey.kid;
			const valid = await WalletProviderRole.createWalletAttestation(
				"https://provider.example",
				{ subject: "wallet", confirmationKey, expiresAt: 4000 },
				signer,
				{ engine: testEngine, clock: { now: () => 1500 } },
			);
			t.true(valid.ok);
			t.equal(signatures, 1);
			if (valid.ok) t.deepEqual(decodeJwt(valid.value).cnf, { jwk: confirmationKey });
		});
		test("validates chains when attaching them and rejects invalid signing inputs", async (t) => {
			const f = await walletFederation();
			const signer = new SigningEntryFixture(f.protocol.provider.privateKey);
			const params = {
				subject: "wallet",
				confirmationKey: f.protocol.issuer.publicKey,
				expiresAt: 4000,
			};
			const options = {
				...f.options,
				trustChain: f.chains.get(f.ids.provider)!,
				trustAnchors: f.anchors,
			};
			const signed = await WalletProviderRole.createWalletAttestation(
				f.ids.provider,
				params,
				signer,
				{ ...options },
			);
			t.true(signed.ok, JSON.stringify(signed));
			if (signed.ok)
				t.true(
					(
						await CredentialIssuerRole.verifyWalletAttestation(signed.value, f.anchors, {
							engine: testEngine,
							clock: f.clock,
							offline: true,
						})
					).ok,
				);
			t.false(
				(
					await WalletProviderRole.createWalletAttestation(f.ids.provider, params, signer, {
						...f.options,
						trustChain: options.trustChain,
					})
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.createWalletAttestation(
						"http://invalid.example",
						params,
						signer,
						{ ...f.options },
					)
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.createWalletAttestation(
						f.ids.provider,
						{ ...params, expiresAt: 1400 },
						signer,
						{ ...f.options },
					)
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.createWalletAttestation(
						f.ids.provider,
						{ ...params, confirmationKey: f.protocol.issuer.privateKey },
						signer,
						{ ...f.options },
					)
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.createWalletAttestation(
						f.ids.provider,
						params,
						instrumentSigningEntry(signer, async () => {
							throw new Error("signer unavailable");
						}),
						{ ...f.options },
					)
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.createWalletAttestation(f.ids.provider, params, signer, {
						...f.options,
						maxResponseBytes: 10,
					})
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.createWalletAttestation(f.ids.issuer, params, signer, {
						...options,
					})
				).ok,
			);
		});
		test("rejects malformed chains, missing protocol keys, and unavailable offline keys", async (t) => {
			for (const providerMetadata of [
				{ jwks: undefined },
				{ jwks: undefined, jwks_uri: "https://provider.example/keys" },
			]) {
				const f = await walletFederation({ providerMetadata });
				const jwt = await token(
					attestation(f),
					f.protocol.provider.privateKey,
					"oauth-client-attestation+jwt",
				);
				t.false(
					(
						await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
							...f.options,
							offline: true,
						})
					).ok,
				);
				t.equal(f.requests.length, 0);
			}
			const f = await walletFederation();
			const jwt = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
				{ trust_chain: 42 },
			);
			t.false(
				(
					await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
						...f.options,
					})
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.discover(f.ids.provider, f.anchors, {
						...f.options,
						trustChain: [],
					})
				).ok,
			);
			t.false(
				(
					await WalletProviderRole.discover(f.ids.provider, f.anchors, {
						...f.options,
						trustChain: ["bad"],
					})
				).ok,
			);
		});
		test("accepts client/audience/challenge bindings and rejects invalid local authentication policy", async (t) => {
			const f = await walletFederation();
			const jwt = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			const pop = await token(
				{
					...proof(f),
					aud: [f.ids.server, "https://other.example"],
					challenge: "expected",
					exp: 1600,
				},
				f.protocol.issuer.privateKey,
				"oauth-client-attestation-pop+jwt",
			);
			const options = {
				...f.options,
				audience: f.ids.server,
				clientId: "shared-wallet-client",
				expectedChallenge: "expected",
				storage: replayStorage(new MemoryReplayStore({ engine: testEngine, clock: f.clock })),
				acceptWallet: () => true,
			};
			t.true(
				(
					await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
						...options,
					})
				).ok,
			);
			for (const change of [
				{ clientId: "different" },
				{ audience: "invalid-url" },
				{ maxProofAgeSeconds: -1 },
				{ clockSkewSeconds: -1 },
			])
				t.false(
					(
						await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
							...options,
							...change,
						})
					).ok,
				);
			const wrongKey = await token(
				{ ...proof(f), challenge: "expected" },
				f.protocol.verifier.privateKey,
				"oauth-client-attestation-pop+jwt",
			);
			t.false(
				(
					await CredentialIssuerRole.authenticateWallet(jwt, wrongKey, f.anchors, {
						...options,
					})
				).ok,
			);
		});
		test("bounds stalled replay storage and rechecks expiry after storage completes", async (t) => {
			const f = await walletFederation();
			const jwt = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			const pop = await token(
				proof(f),
				f.protocol.issuer.privateKey,
				"oauth-client-attestation-pop+jwt",
			);
			const options = { ...f.options, audience: f.ids.server, acceptWallet: () => true };
			t.false(
				(
					await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
						...options,
						httpTimeoutMs: 5,
						storage: replayStorage({ useJti: () => new Promise(() => {}) }),
					})
				).ok,
			);
			t.false(
				(
					await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
						...options,
						storage: replayStorage({
							useJti: async () => {
								f.setTime(1900);
								return true;
							},
						}),
					})
				).ok,
			);
		});
		test("creates and verifies an attestation with separate protocol keys", async (t) => {
			const f = await walletFederation();
			const created = await WalletProviderRole.createWalletAttestation(
				f.ids.provider,
				{
					subject: "shared-wallet-client",
					confirmationKey: f.protocol.issuer.publicKey,
					expiresAt: 4000,
					claims: { wallet_name: "Example", custom: true },
				},
				new SigningEntryFixture(f.protocol.provider.privateKey),
				{ ...f.options },
			);
			t.true(created.ok);
			if (!created.ok) return;
			const checked = await CredentialIssuerRole.verifyWalletAttestation(created.value, f.anchors, {
				...f.options,
				offline: true,
			});
			t.true(checked.ok, JSON.stringify(checked));
			if (checked.ok) {
				t.equal(checked.value.attestation.sub, "shared-wallet-client");
				t.true(checked.value.attestation.custom);
			}
		});
		test("accepts optional kid and absent PoP exp, then rejects replay atomically", async (t) => {
			const f = await walletFederation();
			const jwt = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			const pop = await token(
				proof(f),
				f.protocol.issuer.privateKey,
				"oauth-client-attestation-pop+jwt",
			);
			const options = {
				...f.options,
				audience: f.ids.server,
				storage: replayStorage(new MemoryReplayStore({ engine: testEngine, clock: f.clock })),
				acceptWallet: () => true,
			};
			const results = await Promise.all([
				CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
					...options,
				}),
				CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
					...options,
				}),
			]);
			t.equal(results.filter((result) => result.ok).length, 1);
		});
		test("rejects malformed, expired, mistyped, and incorrectly signed attestations", async (t) => {
			const f = await walletFederation();
			for (const [claims, key, typ] of [
				[
					{ ...attestation(f), exp: 1400 },
					f.protocol.provider.privateKey,
					"oauth-client-attestation+jwt",
				],
				[
					{ ...attestation(f), nbf: 1700 },
					f.protocol.provider.privateKey,
					"oauth-client-attestation+jwt",
				],
				[
					{ ...attestation(f), cnf: { jwk: f.protocol.issuer.privateKey } },
					f.protocol.provider.privateKey,
					"oauth-client-attestation+jwt",
				],
				[attestation(f), f.keys.provider.privateKey, "oauth-client-attestation+jwt"],
				[attestation(f), f.protocol.provider.privateKey, "entity-statement+jwt"],
			] as const)
				t.false(
					(
						await CredentialIssuerRole.verifyWalletAttestation(
							await token(claims, key, typ),
							f.anchors,
							{ ...f.options },
						)
					).ok,
				);
			t.false(
				(
					await CredentialIssuerRole.verifyWalletAttestation("not-a-jwt", f.anchors, {
						...f.options,
					})
				).ok,
			);
			const jwt = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			t.false(
				(
					await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
						...f.options,
						maxResponseBytes: 10,
					})
				).ok,
			);
		});
		test("rejects bad PoP binding, audience, challenge, dates, and optional expiry", async (t) => {
			const f = await walletFederation();
			const jwt = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			for (const change of [
				{ iss: "other" },
				{ aud: f.ids.issuer },
				{ iat: 1100 },
				{ iat: 1600 },
				{ iat: undefined },
				{ jti: undefined },
				{ exp: 1400 },
				{ nbf: 1800 },
				{ challenge: "wrong" },
			]) {
				const pop = await token(
					{ ...proof(f), challenge: "expected", ...change },
					f.protocol.issuer.privateKey,
					"oauth-client-attestation-pop+jwt",
				);
				t.false(
					(
						await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
							...f.options,
							audience: f.ids.server,
							expectedChallenge: "expected",
							storage: replayStorage(new MemoryReplayStore({ engine: testEngine, clock: f.clock })),
							acceptWallet: () => true,
						})
					).ok,
					JSON.stringify(change),
				);
			}
		});
		test("rejects verification-policy and replay-store failure without consuming invalid proofs", async (t) => {
			const f = await walletFederation();
			let claims = 0;
			const jwt = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			const pop = await token(
				proof(f),
				f.protocol.issuer.privateKey,
				"oauth-client-attestation-pop+jwt",
			);
			const replayStore = {
				useJti: async () => {
					claims++;
					return true;
				},
			};
			t.false(
				(
					await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
						...f.options,
						audience: f.ids.server,
						storage: replayStorage(replayStore),
						acceptWallet: () => false,
					})
				).ok,
			);
			t.equal(claims, 0);
			t.true(
				(
					await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
						...f.options,
						audience: f.ids.server,
						storage: replayStorage(replayStore),
						acceptWallet: () => true,
					})
				).ok,
			);
			t.equal(claims, 1);
			t.false(
				(
					await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
						...f.options,
						audience: f.ids.server,
						storage: replayStorage({
							useJti: async () => {
								throw new Error("unavailable");
							},
						}),
						acceptWallet: () => true,
					})
				).ok,
			);
		});
		test("checks freshness again after framework policy and supports explicit window overrides", async (t) => {
			const f = await walletFederation();
			const jwt = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			const pop = await token(
				{ ...proof(f), iat: 1200 },
				f.protocol.issuer.privateKey,
				"oauth-client-attestation-pop+jwt",
			);
			const options = {
				...f.options,
				audience: f.ids.server,
				storage: replayStorage(new MemoryReplayStore({ engine: testEngine, clock: f.clock })),
				acceptWallet: () => true,
			};
			t.false(
				(
					await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
						...options,
					})
				).ok,
			);
			t.true(
				(
					await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
						...options,
						maxProofAgeSeconds: 301,
					})
				).ok,
			);
			const next = await token(
				{ ...proof(f), jti: "next" },
				f.protocol.issuer.privateKey,
				"oauth-client-attestation-pop+jwt",
			);
			t.false(
				(
					await CredentialIssuerRole.authenticateWallet(jwt, next, f.anchors, {
						...options,
						acceptWallet: () => {
							f.setTime(1800);
							return true;
						},
					})
				).ok,
			);
		});
	});
};
