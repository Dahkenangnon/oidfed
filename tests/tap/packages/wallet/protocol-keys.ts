import type QUnit from "qunit";
import {
	type AttestationVerificationOptions,
	CredentialIssuerRole,
	CredentialVerifierRole,
	WalletProviderRole,
} from "../../../../packages/wallet/src/index.js";
import { generateSigningKey } from "../../fixtures/software-crypto.js";
import { anchorKeyPaths, trustChainPaths } from "../../fixtures/trust-chain-paths.js";
import { walletFederation } from "../../fixtures/wallet.js";
import { attestation, token } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("wallet / provider attestation keys", () => {
		for (const source of ["jwks", "jwks_uri", "signed_jwks_uri"] as const) {
			test(`verifies attestation signatures with resolved ${source} keys`, async (t) => {
				const { compactVerify, importJWK } = await import("jose");
				const uri = "https://provider.example/keys";
				const f = await walletFederation(
					source === "jwks" ? {} : { providerMetadata: { jwks: undefined, [source]: uri } },
				);
				const keys = [f.protocol.provider.publicKey];
				const signed = await token(
					{ iss: f.ids.provider, sub: f.ids.provider, keys },
					f.keys.provider.privateKey,
					"jwk-set+jwt",
					{ kid: f.keys.provider.publicKey.kid },
				);
				f.routes.set(
					uri,
					() =>
						new Response(source === "signed_jwks_uri" ? signed : JSON.stringify({ keys }), {
							headers: {
								"content-type":
									source === "signed_jwks_uri" ? "application/jwk-set+jwt" : "application/json",
							},
						}),
				);
				for (const Role of [CredentialIssuerRole, CredentialVerifierRole]) {
					for (const valid of [true, false]) {
						let calls = 0;
						const jwt = await token(
							attestation(f),
							valid ? f.protocol.provider.privateKey : f.keys.provider.privateKey,
							"custom-attestation+jwt",
						);
						const result = await Role.verifyProviderAttestation(jwt, f.ids.provider, f.anchors, {
							...f.options,
							offline: source === "jwks",
							verifyAttestation: async ({ attestation: input, keys: resolved }) => {
								calls++;
								t.deepEqual(resolved.keys, keys);
								await compactVerify(
									input as string,
									await importJWK({
										...resolved.keys[0]!,
										key_ops: resolved.keys[0]?.key_ops ? [...resolved.keys[0].key_ops] : undefined,
									}),
								);
								return true;
							},
						});
						t.equal(
							result.ok,
							valid,
							"the callback verifies against protocol keys, not federation signing keys",
						);
						t.equal(calls, 1);
					}
				}
				t.deepEqual(f.requests, source === "jwks" ? [] : [uri, uri, uri, uri]);
			});
		}
		test("key resolution failures prevent format callbacks", async (t) => {
			for (const scenario of [
				"unavailable",
				"malformed",
				"empty",
				"bad-signature",
				"offline",
			] as const) {
				const source = scenario === "bad-signature" ? "signed_jwks_uri" : "jwks_uri";
				const uri = "https://provider.example/keys";
				const f = await walletFederation({ providerMetadata: { jwks: undefined, [source]: uri } });
				if (scenario === "malformed") f.routes.set(uri, () => Response.json({ keys: [null] }));
				if (scenario === "empty") f.routes.set(uri, () => Response.json({ keys: [] }));
				if (scenario === "bad-signature") {
					const signed = await token(
						{ iss: f.ids.provider, sub: f.ids.provider, keys: [f.protocol.provider.publicKey] },
						f.protocol.provider.privateKey,
						"jwk-set+jwt",
						{ kid: f.keys.provider.publicKey.kid },
					);
					f.routes.set(
						uri,
						() => new Response(signed, { headers: { "content-type": "application/jwk-set+jwt" } }),
					);
				}
				for (const Role of [CredentialIssuerRole, CredentialVerifierRole]) {
					let calls = 0;
					const result = await Role.verifyProviderAttestation("custom", f.ids.provider, f.anchors, {
						...f.options,
						offline: scenario === "offline",
						verifyAttestation: () => {
							calls++;
							return true;
						},
					});
					t.false(result.ok, scenario);
					t.equal(calls, 0);
					if (!result.ok)
						t.false(
							result.error.description.includes("Verification policy"),
							"failure originates in key resolution",
						);
				}
				t.deepEqual(f.requests, scenario === "offline" ? [] : [uri, uri]);
			}
		});
		test("uses superior replacement keys when verifying provider attestations", async (t) => {
			const { compactVerify, importJWK } = await import("jose");
			const f = await walletFederation();
			const replacement = await generateSigningKey();
			const original = f.chains.get(f.ids.provider)!;
			const statement = await token(
				{
					iss: f.ids.anchor,
					sub: f.ids.provider,
					iat: 1000,
					exp: 5000,
					jwks: { keys: [f.keys.provider.publicKey] },
					metadata: { openid_wallet_provider: { jwks: { keys: [replacement.publicKey] } } },
				},
				f.keys.anchor.privateKey,
				"entity-statement+jwt",
				{ kid: f.keys.anchor.publicKey.kid },
			);
			f.chains.set(f.ids.provider, [original[0]!, statement, original[2]!]);
			for (const Role of [CredentialIssuerRole, CredentialVerifierRole]) {
				for (const valid of [true, false]) {
					let calls = 0;
					const jwt = await token(
						attestation(f),
						valid ? replacement.privateKey : f.protocol.provider.privateKey,
						"custom-attestation+jwt",
					);
					const result = await Role.verifyProviderAttestation(jwt, f.ids.provider, f.anchors, {
						...f.options,
						offline: true,
						verifyAttestation: async ({ attestation: input, keys }) => {
							calls++;
							t.deepEqual(keys.keys, [replacement.publicKey]);
							await compactVerify(
								input as string,
								await importJWK({
									...keys.keys[0]!,
									key_ops: keys.keys[0]?.key_ops ? [...keys.keys[0].key_ops] : undefined,
								}),
							);
							return true;
						},
					});
					t.equal(result.ok, valid);
					t.equal(calls, 1);
				}
			}
		});
		test("preserves callback rejection, cancellation, deadlines, and evidence expiry", async (t) => {
			for (const scenario of [
				"missing",
				"reject",
				"throw",
				"cancel",
				"timeout",
				"expire",
			] as const) {
				const f = await walletFederation();
				const controller = new AbortController();
				let calls = 0;
				const verify: AttestationVerificationOptions["verifyAttestation"] = () => {
					calls++;
					if (scenario === "throw") throw new Error("bad signature");
					if (scenario === "reject") return false;
					if (scenario === "cancel") controller.abort();
					if (scenario === "timeout") return new Promise(() => {});
					if (scenario === "expire") f.setTime(5000);
					return true;
				};
				const result = await CredentialIssuerRole.verifyProviderAttestation(
					"custom",
					f.ids.provider,
					f.anchors,
					{
						...f.options,
						httpTimeoutMs: 100,
						signal: controller.signal,
						verifyAttestation:
							scenario === "missing" ? (undefined as unknown as typeof verify) : verify,
					},
				);
				t.false(result.ok, scenario);
				t.equal(calls, scenario === "missing" ? 0 : 1);
			}
		});
		test("keeps alternative credential verification available without published keys", async (t) => {
			const f = await walletFederation({ issuerMetadata: { jwks: undefined } });
			for (const accepted of [true, false]) {
				let calls = 0;
				const result = await CredentialVerifierRole.verifyCredential(
					"credential",
					f.ids.issuer,
					f.anchors,
					{
						...f.options,
						offline: true,
						verifyCredential: ({ keys }) => {
							calls++;
							t.strictEqual(keys, undefined);
							return accepted;
						},
					},
				);
				t.equal(result.ok, accepted);
				t.equal(calls, 1);
			}
		});
		test("requires federation-resolved keys before calling a format verifier", async (t) => {
			const { compactVerify, importJWK } = await import("jose");
			const f = await walletFederation({ providerMetadata: { jwks: undefined } });
			const jwt = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"custom-attestation+jwt",
			);
			const applicationKey = await importJWK(f.protocol.provider.publicKey);
			await compactVerify(jwt, applicationKey);
			for (const Role of [CredentialIssuerRole, CredentialVerifierRole]) {
				for (const offline of [false, true]) {
					let calls = 0;
					const result = await Role.verifyProviderAttestation(jwt, f.ids.provider, f.anchors, {
						...f.options,
						offline,
						verifyAttestation: async ({ attestation: input }) => {
							calls++;
							await compactVerify(input as string, applicationKey);
							return true;
						},
					});
					t.false(result.ok, "an application-held key cannot replace federation key resolution");
					t.equal(calls, 0);
					if (!result.ok)
						t.true(
							result.error.description.includes(
								offline ? "Offline verification" : "no JWK Set representation",
							),
						);
				}
			}
			t.equal(f.requests.length, 0);
			t.true(
				(
					await WalletProviderRole.discover(f.ids.provider, f.anchors, {
						...f.options,
					})
				).ok,
				"discovery remains available without published protocol keys",
			);
		});
	});
	module("wallet / protocol key identifiers", () => {
		test("accepts optional and shared identifiers for issuer and provider protocol keys", async (t) => {
			const ec = await generateSigningKey();
			const rsa = await generateSigningKey("RS256");
			const anonymous = { ...ec.publicKey };
			delete anonymous.kid;
			for (const keys of [
				[anonymous],
				[ec.publicKey],
				[ec.publicKey, { ...rsa.publicKey, kid: ec.publicKey.kid }],
			]) {
				const f = await walletFederation({
					issuerMetadata: { jwks: { keys } },
					providerMetadata: { jwks: { keys } },
				});
				for (const [Role, name] of [
					[CredentialIssuerRole, "issuer"],
					[WalletProviderRole, "provider"],
				] as const) {
					t.true(Role.parseMetadata(f.metadata[name][new Role().type]).success);
					const result = await Role.discover(f.ids[name], f.anchors, {
						...f.options,
						offline: true,
					});
					t.true(result.ok, JSON.stringify(result));
					if (result.ok) t.deepEqual(result.value.metadata.jwks, { keys });
				}
				const jwt = await token(
					attestation(f),
					ec.privateKey,
					"oauth-client-attestation+jwt",
					keys[0]?.kid ? { kid: keys[0].kid } : {},
				);
				const verified = await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
					...f.options,
					offline: true,
				});
				t.true(verified.ok, JSON.stringify(verified));
			}
		});
		test("allows empty protocol sets but rejects private material", async (t) => {
			const f = await walletFederation();
			for (const keys of [[], [f.protocol.issuer.privateKey]]) {
				t.equal(
					CredentialIssuerRole.parseMetadata({
						...f.metadata.issuer.openid_credential_issuer,
						jwks: { keys },
					}).success,
					keys.length === 0,
				);
				t.equal(
					WalletProviderRole.parseMetadata({
						...f.metadata.provider.openid_wallet_provider,
						jwks: { keys },
					}).success,
					keys.length === 0,
				);
			}
		});
		for (const source of ["jwks", "jwks_uri", "signed_jwks_uri"] as const) {
			test(`uses protocol keys without identifiers from ${source}`, async (t) => {
				const signing = await generateSigningKey();
				const anonymous = { ...signing.publicKey };
				delete anonymous.kid;
				const keys = { keys: [anonymous] };
				const uri = "https://keys.example/protocol";
				const metadata = source === "jwks" ? { jwks: keys } : { jwks: undefined, [source]: uri };
				const f = await walletFederation({ issuerMetadata: metadata, providerMetadata: metadata });
				for (const name of ["issuer", "provider"] as const) {
					const signed = await token(
						{ iss: f.ids[name], sub: f.ids[name], ...keys },
						f.keys[name].privateKey,
						"jwk-set+jwt",
						{ kid: f.keys[name].publicKey.kid },
					);
					f.routes.set(uri, () =>
						source === "signed_jwks_uri"
							? new Response(signed, { headers: { "content-type": "application/jwk-set+jwt" } })
							: Response.json(keys),
					);
					if (name === "issuer") {
						let calls = 0;
						const result = await CredentialVerifierRole.verifyCredential(
							"credential",
							f.ids.issuer,
							f.anchors,
							{
								...f.options,
								offline: source === "jwks",
								verifyCredential: ({ issuer, keys: resolved }) => {
									calls++;
									t.equal(issuer.entityId, f.ids.issuer);
									t.deepEqual(resolved, keys);
									return true;
								},
							},
						);
						t.true(result.ok, JSON.stringify(result));
						t.equal(calls, 1);
					} else {
						for (const valid of [true, false]) {
							// The external provider omits kid in both the public JWK and JWT header.
							const jwt = await token(
								attestation(f),
								valid ? signing.privateKey : f.protocol.provider.privateKey,
								"oauth-client-attestation+jwt",
							);
							const result = await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
								...f.options,
								offline: source === "jwks",
							});
							t.equal(result.ok, valid, JSON.stringify(result));
							if (!result.ok) t.equal(result.error.code, "invalid_request");
						}
					}
				}
			});
		}
		test("retains the use requirement for mixed issuer and provider protocol keys", async (t) => {
			const signing = await generateSigningKey();
			const publicKey = { ...signing.publicKey };
			delete publicKey.kid;
			delete publicKey.use;
			for (const valid of [true, false]) {
				const keys = [
					{ ...publicKey, ...(valid ? { use: "sig" } : {}) },
					{ ...publicKey, alg: "ECDH-ES", use: "enc" },
				];
				const f = await walletFederation({
					issuerMetadata: { jwks: { keys } },
					providerMetadata: { jwks: { keys } },
				});
				for (const [Role, name] of [
					[CredentialIssuerRole, "issuer"],
					[WalletProviderRole, "provider"],
				] as const) {
					const result = await Role.discover(f.ids[name], f.anchors, {
						...f.options,
						offline: true,
					});
					t.equal(result.ok, valid, JSON.stringify(result));
					if (!result.ok) t.true(result.error.description.includes("use"));
				}
				const uri = "https://issuer.example/keys";
				const remote = await walletFederation({
					issuerMetadata: { jwks: undefined, jwks_uri: uri },
				});
				remote.routes.set(uri, () => Response.json({ keys }));
				let calls = 0;
				const result = await CredentialVerifierRole.verifyCredential(
					"credential",
					remote.ids.issuer,
					remote.anchors,
					{
						...remote.options,
						verifyCredential: ({ keys: resolved }) => {
							calls++;
							t.deepEqual(resolved, { keys });
							return true;
						},
					},
				);
				t.equal(result.ok, valid, JSON.stringify(result));
				t.equal(calls, valid ? 1 : 0);
				if (!result.ok) t.true(result.error.description.includes("use"));
			}
		});
		test("retains verifier and credential encryption identifier requirements", async (t) => {
			const f = await walletFederation();
			const anonymous = { ...f.protocol.verifier.publicKey };
			delete anonymous.kid;
			for (const keys of [
				[f.protocol.verifier.publicKey],
				[anonymous],
				[f.protocol.verifier.publicKey, f.protocol.verifier.publicKey],
			]) {
				const valid = keys.length === 1 && keys[0]?.kid !== undefined;
				t.equal(
					CredentialVerifierRole.parseMetadata({
						...f.metadata.verifier.openid_credential_verifier,
						jwks: { keys },
					}).success,
					valid,
				);
				t.equal(
					CredentialIssuerRole.parseMetadata({
						...f.metadata.issuer.openid_credential_issuer,
						credential_request_encryption: {
							jwks: { keys: keys.map((key) => ({ ...key, use: "enc", alg: "ECDH-ES" })) },
							enc_values_supported: ["A256GCM"],
							encryption_required: false,
						},
					}).success,
					valid,
				);
			}
		});
		for (const source of ["jwks_uri", "signed_jwks_uri"] as const) {
			test(`checks verifier identifiers after resolving ${source}`, async (t) => {
				const uri = "https://verifier.example/keys";
				const f = await walletFederation({ verifierMetadata: { jwks: undefined, [source]: uri } });
				const anonymous = { ...f.protocol.verifier.publicKey };
				delete anonymous.kid;
				const request = await token(
					f.requestPayload,
					f.protocol.verifier.privateKey,
					"oauth-authz-req+jwt",
					{ kid: f.protocol.verifier.publicKey.kid },
				);
				for (const keys of [
					[f.protocol.verifier.publicKey],
					[anonymous],
					[f.protocol.verifier.publicKey, f.protocol.verifier.publicKey],
				]) {
					const valid = keys.length === 1 && keys[0]?.kid !== undefined;
					const signed = await token(
						{ iss: f.ids.verifier, sub: f.ids.verifier, keys },
						f.keys.verifier.privateKey,
						"jwk-set+jwt",
						{ kid: f.keys.verifier.publicKey.kid },
					);
					f.routes.set(
						uri,
						() =>
							new Response(source === "signed_jwks_uri" ? signed : JSON.stringify({ keys }), {
								headers: {
									"content-type":
										source === "signed_jwks_uri" ? "application/jwk-set+jwt" : "application/json",
								},
							}),
					);
					const checked = await CredentialVerifierRole.prepareAuthorizationRequest(
						{ client_id: f.requestPayload.client_id, request },
						f.anchors,
						{ ...f.options },
					);
					t.equal(
						checked.ok,
						valid,
						checked.ok ? "valid verifier keys" : checked.error.description,
					);
				}
			});
		}
	});
	module("wallet / anchor self-signature", () => {
		test("rejects inconsistent anchor keys before attestation verification", async (t) => {
			const protocol = await generateSigningKey();
			const f = await anchorKeyPaths({
				openid_wallet_provider: {
					vp_formats_supported: { "dc+sd-jwt": {} },
					jwks: { keys: [protocol.publicKey] },
				},
			});
			for (const publication of ["overlap", "missing-signer", "wrong-material"] as const) {
				let calls = 0;
				const trustChain = await f.anchorKeyChain(publication);
				const result = await CredentialIssuerRole.verifyProviderAttestation(
					"custom",
					f.ids.subject,
					f.anchors,
					{
						...f.options,
						trustChain,
						offline: true,
						verifyAttestation: () => {
							calls++;
							return true;
						},
					},
				);
				const valid = publication === "overlap";
				t.equal(result.ok, valid);
				t.equal(calls, valid ? 1 : 0);
				if (!result.ok) t.true(result.error.description.includes("TA EC self-signature invalid"));
			}
		});
	});
	module("wallet / chain loops", () => {
		test("rejects cyclic provider evidence before attestation verification", async (t) => {
			const protocol = await generateSigningKey();
			const f = await trustChainPaths({
				openid_wallet_provider: {
					vp_formats_supported: { "dc+sd-jwt": {} },
					jwks: { keys: [protocol.publicKey] },
				},
			});
			for (const cyclic of [false, true]) {
				let calls = 0;
				const trustChain = await f.chain(
					cyclic ? ["subject", "a", "b", "a", "anchor"] : ["subject", "a", "b", "anchor"],
				);
				const result = await CredentialIssuerRole.verifyProviderAttestation(
					"custom",
					f.ids.subject,
					f.anchors,
					{
						...f.options,
						trustChain,
						offline: true,
						verifyAttestation: () => {
							calls++;
							return true;
						},
					},
				);
				t.equal(result.ok, !cyclic);
				t.equal(calls, cyclic ? 0 : 1);
				if (!result.ok) t.true(result.error.description.includes("Loop detected"));
			}
		});
	});
};
