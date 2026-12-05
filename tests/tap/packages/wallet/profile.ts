import type QUnit from "qunit";
import {
	decodeEntityStatement,
	parseOAuthAuthorizationServerMetadata,
	signEntityStatement,
} from "../../../../packages/core/src/index.js";
import { MemoryCache } from "../../../../packages/core/src/storage/cache.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import {
	CredentialIssuerRole,
	CredentialVerifierRole,
	WalletProviderRole,
} from "../../../../packages/wallet/src/index.js";
import { cacheStorage, replayStorage } from "../../../storage-fixtures.js";
import { SigningEntryFixture, testEngine } from "../../fixtures/software-crypto.js";
import { walletFederation } from "../../fixtures/wallet.js";
import { attestation, proof, token } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("wallet / federation profile regressions", () => {
		test("issuer identity cannot be repaired by superior metadata or policy", async (t) => {
			const f = await walletFederation();
			const original = f.chains.get(f.ids.issuer)!;
			const ec = decodeEntityStatement(original[0]!);
			const ss = decodeEntityStatement(original[1]!);
			if (!ec.ok || !ss.ok) throw new Error("Invalid fixture");
			for (const mode of ["wrong-ec", "wrong-ss", "omitted", "correct"] as const) {
				const metadata = { ...f.metadata.issuer.openid_credential_issuer };
				if (mode === "wrong-ec") metadata.credential_issuer = "https://wrong.example";
				if (mode === "omitted") delete metadata.credential_issuer;
				const leaf = await signEntityStatement(
					{
						...ec.value.payload,
						metadata: { ...ec.value.payload.metadata, openid_credential_issuer: metadata },
					},
					new SigningEntryFixture(f.keys.issuer.privateKey),
				);
				const superior = await signEntityStatement(
					{
						...ss.value.payload,
						metadata: {
							openid_credential_issuer: {
								credential_issuer: mode === "wrong-ss" ? "https://wrong.example" : f.ids.issuer,
							},
						},
						...(mode === "wrong-ss"
							? {
									metadata_policy: {
										openid_credential_issuer: { credential_issuer: { value: f.ids.issuer } },
									},
								}
							: {}),
					},
					new SigningEntryFixture(f.keys.anchor.privateKey),
				);
				const options = { ...f.options, offline: true, trustChain: [leaf, superior, original[2]!] };
				const expected = mode === "omitted" || mode === "correct";
				t.strictEqual(
					(
						await CredentialIssuerRole.discover(f.ids.issuer, f.anchors, {
							...options,
						})
					).ok,
					expected,
					mode,
				);
				t.strictEqual(
					(
						await CredentialIssuerRole.assessEntity(
							f.ids.issuer,
							"openid_credential_issuer",
							f.anchors,
							{ ...options },
						)
					).ok,
					expected,
					`assessment ${mode}`,
				);
				const response = await signEntityStatement(
					{
						iss: f.ids.anchor,
						sub: f.ids.issuer,
						iat: 1400,
						exp: 4000,
						trust_chain: options.trustChain,
						metadata: f.metadata.issuer,
					},
					new SigningEntryFixture(f.keys.anchor.privateKey),
					{ typ: "resolve-response+jwt" },
				);
				const assessed = await CredentialIssuerRole.assessEntity(
					f.ids.issuer,
					"openid_credential_issuer",
					f.anchors,
					{
						engine: testEngine,
						clock: f.clock,
						clockSkewSeconds: 0,
						mode: "resolver",
						trustResolution: {
							kind: "resolver",
							resolver: {
								entityId: f.ids.anchor,
								endpoint: `${f.ids.anchor}/resolve`,
								trust: { kind: "pinned", jwks: { keys: [f.keys.anchor.publicKey] } },
							},
						},
						httpClient: async () =>
							new Response(response, {
								headers: { "content-type": "application/resolve-response+jwt" },
							}),
					},
				);
				t.strictEqual(
					assessed.ok,
					expected,
					`resolver assessment ${mode}: ${JSON.stringify(assessed)}`,
				);
				if (assessed.ok)
					t.strictEqual(assessed.value.kind, "resolver", "preserves delegated trust mode");
			}
		});
		test("zero transport budget supports supplied and cached evidence", async (t) => {
			const f = await walletFederation();
			let fetches = 0;
			const httpClient = async () => {
				fetches++;
				throw new Error("Unexpected transport");
			};
			for (const Role of [WalletProviderRole, CredentialIssuerRole, CredentialVerifierRole]) {
				const id =
					Role === WalletProviderRole
						? f.ids.provider
						: Role === CredentialIssuerRole
							? f.ids.issuer
							: f.ids.verifier;
				t.true(
					(
						await Role.discover(id, f.anchors, {
							...f.options,
							httpClient,
							maxTotalFetches: 0,
							offline: true,
						})
					).ok,
				);
			}
			const cache = new MemoryCache({ clock: f.clock });
			const online = { ...f.options, entityChains: undefined, storage: cacheStorage(cache) };
			t.true(
				(
					await WalletProviderRole.discover(f.ids.provider, f.anchors, {
						...online,
					})
				).ok,
			);
			t.true(
				(
					await WalletProviderRole.discover(f.ids.provider, f.anchors, {
						...online,
						httpClient,
						maxTotalFetches: 0,
					})
				).ok,
				"cached discovery needs no transport",
			);
			t.false(
				(
					await WalletProviderRole.discover(f.ids.provider, f.anchors, {
						...online,
						storage: cacheStorage(new MemoryCache()),
						httpClient,
						maxTotalFetches: 0,
					})
				).ok,
			);
			t.strictEqual(fetches, 0);
		});
		test("pre-authorized-only AS omission is accepted only in the VCI metadata profile", async (t) => {
			const grant = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
			const base = {
				issuer: "https://issuer.example",
				token_endpoint: "https://issuer.example/token",
				grant_types_supported: [grant],
			};
			t.false(parseOAuthAuthorizationServerMetadata(base).success, "ordinary OAuth stays strict");
			t.true(parseOAuthAuthorizationServerMetadata(base, { profile: "openid4vci" }).success);
			for (const grants of [undefined, [], [grant, "authorization_code"], ["client_credentials"]])
				t.false(
					parseOAuthAuthorizationServerMetadata(
						{ ...base, grant_types_supported: grants },
						{ profile: "openid4vci" },
					).success,
				);
			t.false(
				parseOAuthAuthorizationServerMetadata(
					{ ...base, token_endpoint: undefined },
					{ profile: "openid4vci" },
				).success,
			);
			for (const external of [false, true]) {
				const server = {
					grant_types_supported: [grant],
					response_types_supported: undefined,
					authorization_endpoint: undefined,
				};
				const f = await walletFederation(
					external
						? {
								issuerMetadata: { authorization_servers: ["https://server.example"] },
								serverMetadata: server,
							}
						: { issuerServerMetadata: server },
				);
				const found = await CredentialIssuerRole.discover(f.ids.issuer, f.anchors, {
					...f.options,
					offline: true,
				});
				t.true(found.ok, JSON.stringify(found));
				if (found.ok)
					t.false(
						Object.hasOwn(
							found.value.authorizationServers[0]!.metadata,
							"response_types_supported",
						),
						"no fabricated response types",
					);
			}
		});
		test("known credential and proof formats use their own algorithm identifier types", async (t) => {
			const f = await walletFederation();
			const configurations: [Record<string, unknown>, boolean][] = [
				[
					{
						format: "dc+sd-jwt",
						vct: "https://example.com/type",
						credential_signing_alg_values_supported: [-7],
					},
					false,
				],
				[
					{
						format: "dc+sd-jwt",
						vct: "https://example.com/type",
						credential_signing_alg_values_supported: ["ES256", "future-alg"],
					},
					true,
				],
				[
					{
						format: "mso_mdoc",
						doctype: "example",
						credential_signing_alg_values_supported: ["ES256"],
					},
					false,
				],
				[
					{ format: "mso_mdoc", doctype: "example", credential_signing_alg_values_supported: [-7] },
					true,
				],
				[
					{
						format: "future-format",
						credential_signing_alg_values_supported: ["future-alg", -999],
					},
					true,
				],
			];
			for (const proof of ["jwt", "di_vp", "attestation", "future-proof"])
				for (const algorithm of [-7, "future-alg"])
					configurations.push([
						{
							format: "dc+sd-jwt",
							vct: "https://example.com/type",
							cryptographic_binding_methods_supported: ["jwk"],
							proof_types_supported: {
								[proof]: { proof_signing_alg_values_supported: [algorithm] },
							},
						},
						proof === "future-proof" || typeof algorithm === "string",
					]);
			for (const [configuration, expected] of configurations) {
				const metadata = {
					...f.metadata.issuer.openid_credential_issuer,
					credential_configurations_supported: { identity: configuration },
				};
				t.strictEqual(
					CredentialIssuerRole.parsePublicationMetadata(metadata).success,
					expected,
					JSON.stringify(configuration),
				);
				t.strictEqual(CredentialIssuerRole.parseMetadata(metadata).success, expected);
				const actual = await walletFederation({ issuerMetadata: metadata });
				t.strictEqual(
					(
						await CredentialIssuerRole.discover(actual.ids.issuer, actual.anchors, {
							...actual.options,
							offline: true,
						})
					).ok,
					expected,
				);
			}
		});
	});
	module("wallet / attester trust expiry", () => {
		test("wallet adapters preserve actionable attestation errors", async (t) => {
			const f = await walletFederation();
			const a = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			const p = await token(
				{ ...proof(f), challenge: "old" },
				f.protocol.issuer.privateKey,
				"oauth-client-attestation-pop+jwt",
			);
			const mismatch = await CredentialIssuerRole.authenticateWallet(a, p, f.anchors, {
				...f.options,
				audience: f.ids.server,
				expectedChallenge: "new",
				storage: replayStorage(new MemoryReplayStore({ engine: testEngine, clock: f.clock })),
				acceptWallet: () => true,
			});
			t.false(mismatch.ok);
			if (!mismatch.ok) t.equal(mismatch.error.attestationError, "use_attestation_challenge");
			const expired = await token(
				{ ...attestation(f), exp: 1000 },
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			const stale = await CredentialIssuerRole.verifyWalletAttestation(expired, f.anchors, {
				...f.options,
			});
			t.false(stale.ok);
			if (!stale.ok) t.equal(stale.error.attestationError, "use_fresh_attestation");
		});

		test("standalone verification rechecks provider trust after protocol key retrieval", async (t) => {
			const f = await walletFederation({
				providerMetadata: { jwks: undefined, jwks_uri: "https://provider.example/keys" },
			});
			const jwt = await token(
				{ ...attestation(f), exp: 9000 },
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			for (const time of [1501, 5001]) {
				f.setTime(1500);
				f.routes.set("https://provider.example/keys", () => {
					f.setTime(time);
					return Response.json({ keys: [f.protocol.provider.publicKey] });
				});
				const result = await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
					...f.options,
				});
				t.equal(result.ok, time < 5000, JSON.stringify(result));
			}
		});
	});
};
