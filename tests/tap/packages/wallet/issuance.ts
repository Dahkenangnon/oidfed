import type QUnit from "qunit";
import {
	createClientAttestationProof,
	createClientAttestationRequestHeaders,
	decodeApplicationJwt,
	MemoryFederationStorage,
	type Result,
	verifyApplicationJwt,
} from "../../../../packages/core/src/index.js";
import {
	CredentialIssuerRole as Issuer,
	WalletProviderRole as Provider,
	CredentialVerifierRole as Verifier,
	WalletInstance,
} from "../../../../packages/wallet/src/index.js";
import {
	FixtureCrypto,
	fixtureRoleContext,
	SigningEntryFixture,
} from "../../fixtures/software-crypto.js";
import { atomicCache } from "../../fixtures/status-cache.js";
import { walletFederation } from "../../fixtures/wallet.js";

function value<T>(result: Result<T>) {
	if (!result.ok) throw new Error(result.error.description);
	return result.value;
}
async function setup(config?: Parameters<typeof walletFederation>[0]) {
	const f = await walletFederation(config);
	const signer = new SigningEntryFixture(f.protocol.provider.privateKey);
	const holder = new SigningEntryFixture(f.protocol.issuer.privateKey);
	const params = {
		subject: "shared-wallet-client",
		confirmationKey: f.protocol.issuer.publicKey,
		expiresAt: 2000,
	};
	const options = {
		...f.options,
		walletProfile: "draft-06" as const,
		offline: true,
		trustAnchors: f.anchors,
		entityChains: f.chains,
	};
	const chain = f.chains.get(f.ids.provider)!;
	const sign = (typ: string, claims: Record<string, unknown>, header = {}, key = signer) =>
		key.signJwt(new TextEncoder().encode(JSON.stringify(claims)), { typ, alg: "ES256", ...header });
	const headers = async (attestationJwt: string, audience = f.ids.server) => {
		const popJwt = value(
			await createClientAttestationProof({ audience }, holder, {
				...f.options,
				profile: "draft-12",
			}),
		);
		return value(createClientAttestationRequestHeaders({ attestationJwt, popJwt }));
	};
	const keyClaims = {
		iat: 1500,
		attested_keys: [f.protocol.issuer.publicKey, f.protocol.verifier.publicKey],
	};
	return { f, signer, holder, params, options, chain, sign, headers, keyClaims };
}

export default (QUnit: QUnit) => {
	const { test, module } = QUnit;
	module("Wallet issuance under draft 06", () => {
		test("a wallet refreshes provider trust and creates a new dedicated proof for every request", async (t) => {
			const { f, signer, holder, params, options, chain } = await setup();
			const wallet = new WalletInstance(options);
			const trust = await wallet.discoverWalletProvider(f.ids.provider, { trustChain: chain });
			t.true(trust.ok);
			t.deepEqual(
				await Issuer.discoverWalletProvider(f.ids.provider, f.anchors, {
					...options,
					trustChain: chain,
				}),
				trust,
			);
			t.false((await wallet.discoverCredentialIssuer(f.ids.provider, { trustChain: chain })).ok);
			const attestationJwt = value(
				await Provider.createWalletAttestation(f.ids.provider, params, signer, {
					...options,
					trustChain: chain,
				}),
			);
			const input = {
				attestationJwt,
				instanceSigner: holder,
				audience: f.ids.server,
				challenge: "current",
			};
			const restricted = new WalletInstance({ ...options, allowedAlgorithms: [] });
			t.false(
				(
					await restricted.createWalletAuthenticationHeaders(input, {
						allowedAlgorithms: ["ES256"],
					})
				).ok,
			);
			// Reusing the attestation must still produce a fresh proof for each endpoint call.
			const first = value(await wallet.createWalletAuthenticationHeaders(input));
			const second = value(await wallet.createWalletAuthenticationHeaders(input));
			t.equal(first.get("OAuth-Client-Attestation"), attestationJwt);
			t.notEqual(
				first.get("OAuth-Client-Attestation-PoP"),
				second.get("OAuth-Client-Attestation-PoP"),
			);
			t.false((await wallet.createWalletAuthenticationHeaders({ ...input, audience: "" })).ok);
			t.deepEqual(f.requests, []);
		});
		test("Wallet §7.1 Example 1 supplies partial verifier metadata", (t) => {
			const metadata = {
				jwks: {
					keys: [
						{
							kty: "EC",
							crv: "P-256",
							use: "sig",
							kid: "verifier-key-1",
							x: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
							y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
						},
					],
				},
				request_uris: ["https://credential-verifier.example.it/request"],
				response_uris: ["https://credential-verifier.example.it/response"],
				redirect_uris: ["https://credential-verifier.example.it/cb"],
				dcql_queries: [
					{
						credentials: [
							{
								id: "pid",
								format: "dc+sd-jwt",
								meta: { vct_values: ["https://credentials.example.com/pid"] },
								claims: [
									{ path: ["given_name"] },
									{ path: ["family_name"] },
									{ path: ["birth_date"] },
								],
							},
						],
					},
				],
			};
			t.true(Verifier.parsePublicationMetadata(metadata).success);
			t.false(Verifier.parseMetadata(metadata).success);
			t.true(
				Verifier.parseMetadata({ ...metadata, vp_formats_supported: { "dc+sd-jwt": {} } }).success,
			);
		});
		test("the AS authenticates a fresh dedicated proof for each PAR and Token request", async (t) => {
			const { f, signer, params, options, chain, headers } = await setup();
			const jwt = value(
				await Provider.createWalletAttestation(f.ids.provider, params, signer, {
					...options,
					trustChain: chain,
				}),
			);
			const auth = {
				...options,
				clientId: params.subject,
				audience: f.ids.server,
				storage: new MemoryFederationStorage({
					namespace: "wallet-auth",
					engine: f.options.engine,
					clock: f.clock,
				}),
				acceptWallet: () => true,
			};
			for (const endpoint of ["PAR", "Token"]) {
				const request = await headers(jwt);
				const result = value(await Issuer.authenticateWalletRequest(request, f.anchors, auth));
				t.equal(result.provider.entityId, f.ids.provider, endpoint);
				t.equal(result.attestation.iat, 1500);
				t.false(
					(await Issuer.authenticateWalletRequest(request, f.anchors, auth)).ok,
					"proof replay",
				);
			}
			const fresh = await headers(jwt);
			const denied = await Issuer.authenticateWalletRequest(fresh, f.anchors, {
				...auth,
				acceptWallet: () => ({ error: "use_fresh_attestation" }),
			});
			t.true(!denied.ok && denied.error.attestationError === "use_fresh_attestation");
			t.false(
				(
					await Issuer.authenticateWalletRequest(fresh, f.anchors, {
						...auth,
						audience: f.ids.issuer,
					})
				).ok,
			);
			fresh.delete("OAuth-Client-Attestation-PoP");
			t.false((await Issuer.authenticateWalletRequest(fresh, f.anchors, auth)).ok);
			t.deepEqual(f.requests, []);
		});
		test("request authentication validates the profile and reads headers before invoking wallet policy", async (t) => {
			const { f, signer, holder, params, options } = await setup();
			const jwt = value(
				await Provider.createWalletAttestation(f.ids.provider, params, signer, options),
			);
			const proof = value(
				await createClientAttestationProof({ audience: f.ids.server, challenge: "test" }, holder, {
					...f.options,
					profile: "draft-12",
				}),
			);
			const fields = value(
				createClientAttestationRequestHeaders({ attestationJwt: jwt, popJwt: proof }),
			);
			let accepted = 0;
			let consumed = 0;
			const auth = {
				...f.options,
				offline: true,
				audience: f.ids.server,
				replay: {
					mode: "challenge" as const,
					consume: () => {
						consumed++;
						return true;
					},
				},
				acceptWallet: () => {
					accepted++;
					return true;
				},
			};
			for (const headers of [
				null,
				{},
				{
					get() {
						throw new Error("unreadable");
					},
				},
				new Headers(),
			]) {
				t.false((await Issuer.authenticateWalletRequest(headers as Headers, f.anchors, auth)).ok);
			}
			t.false(
				(
					await Issuer.authenticateWalletRequest(fields, f.anchors, {
						...auth,
						walletProfile: "unknown" as "draft-06",
					})
				).ok,
			);
			t.equal(accepted, 0);
			t.equal(consumed, 0);
			for (const profile of [
				{},
				{ walletProfile: undefined },
				{ walletProfile: "draft-06" as const },
			])
				t.true(
					(await Issuer.authenticateWalletRequest(fields, f.anchors, { ...auth, ...profile })).ok,
				);
			t.equal(accepted, 3);
			t.equal(consumed, 3);
		});

		test("draft-07 treats undefined draft options as omitted", async (t) => {
			const { f, signer, holder, params } = await setup();
			const jwt = value(
				await Provider.createWalletAttestation(f.ids.provider, params, signer, f.options),
			);
			const proof = value(
				await createClientAttestationProof(
					{ audience: f.ids.server, clientId: params.subject },
					holder,
					f.options,
				),
			);
			const auth = {
				...f.options,
				offline: true,
				audience: f.ids.server,
				acceptWallet: () => true,
				replay: { mode: "freshness-only" as const },
			};
			for (const extra of [
				{},
				{ walletProfile: undefined },
				{ providerKeySource: undefined },
				{ attestationStatus: undefined },
			])
				t.true((await Issuer.authenticateWallet(jwt, proof, f.anchors, { ...auth, ...extra })).ok);
			for (const extra of [
				{ walletProfile: "draft-06" },
				{ providerKeySource: "protocol" },
				{ attestationStatus: {} },
			]) {
				const result = await Issuer.authenticateWallet(jwt, proof, f.anchors, {
					...auth,
					...extra,
				});
				t.equal(
					!result.ok && result.error.description,
					"Use authenticateWalletRequest for Wallet draft 06",
				);
			}
		});
		test("both attestations reject a bad embedded chain despite valid local provider evidence", async (t) => {
			const { f, sign, headers, options, keyClaims, params } = await setup();
			const claims = {
				iss: f.ids.provider,
				iat: 1500,
				exp: 2000,
				sub: params.subject,
				cnf: { jwk: params.confirmationKey },
			};
			for (const chain of [[], ["malformed"], f.chains.get(f.ids.issuer)]) {
				const jwt = await sign("oauth-client-attestation+jwt", claims, { trust_chain: chain });
				t.false((await Issuer.verifyWalletAttestation(jwt, f.anchors, options)).ok);
				const key = await sign("key-attestation+jwt", keyClaims, { trust_chain: chain });
				t.false(
					(
						await Issuer.verifyKeyAttestation(key, f.anchors, {
							...options,
							providerId: f.ids.provider,
							proofType: "attestation",
						})
					).ok,
				);
			}
			// The protected chain can identify an issuer-less attestation only after its provider path validates.
			const { iss: _, ...issless } = claims;
			const jwt = await sign("oauth-client-attestation+jwt", issless, {
				trust_chain: f.chains.get(f.ids.provider),
			});
			const verified = value(await Issuer.verifyWalletAttestation(jwt, f.anchors, options));
			t.equal(verified.provider.entityId, f.ids.provider);
			t.false(Object.hasOwn(verified.attestation, "iss"), "preserve the signed claims");
			const { engine: _engine, ...bound } = options;
			const role = new Issuer({ trustAnchors: f.anchors, options: bound });
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: f.ids.issuer,
					crypto: FixtureCrypto.fromJWK(f.keys.issuer.privateKey),
				}),
			);
			t.false(Object.hasOwn(value(await role.verifyWalletAttestation(jwt)).attestation, "iss"));
			const auth = await Issuer.authenticateWalletRequest(await headers(jwt), f.anchors, {
				...options,
				audience: f.ids.server,
				replay: { mode: "freshness-only" },
				acceptWallet: ({ provider }) => provider.entityId === f.ids.provider,
			});
			t.true(auth.ok, JSON.stringify(auth));
			const unidentified = await sign("oauth-client-attestation+jwt", issless);
			t.false((await Issuer.verifyWalletAttestation(unidentified, f.anchors, options)).ok);
			t.deepEqual(f.requests, []);
		});
		test("using a Federation Entity Key for Wallet Attestation requires an explicit choice", async (t) => {
			const { f, options, params, chain } = await setup();
			const signer = new SigningEntryFixture(f.keys.provider.privateKey);
			const explicit = { ...options, providerKeySource: "federation" as const, trustChain: chain };
			const jwt = value(
				await Provider.createWalletAttestation(f.ids.provider, params, signer, explicit),
			);
			const absent = await Provider.createWalletAttestation(
				f.ids.provider,
				params,
				new SigningEntryFixture(f.protocol.provider.privateKey),
				explicit,
			);
			t.equal(
				!absent.ok && absent.error.description,
				"Signer is absent from the provider's authenticated Federation Entity Keys",
			);
			t.false((await Issuer.verifyWalletAttestation(jwt, f.anchors, options)).ok);
			t.true((await Issuer.verifyWalletAttestation(jwt, f.anchors, explicit)).ok);
			t.false(
				(
					await Provider.createWalletAttestation(f.ids.provider, params, signer, {
						...options,
						trustChain: chain,
					})
				).ok,
			);
			f.setTime(5000);
			const expired = await Provider.createWalletAttestation(
				f.ids.provider,
				{ ...params, expiresAt: 6000 },
				signer,
				{ ...explicit, clockSkewSeconds: 60 },
			);
			t.equal(
				!expired.ok && expired.error.description,
				"Signing evidence expired or was cancelled",
			);
		});
		test("Wallet protocol signing keys may omit kid, but a different explicit kid is ineligible", async (t) => {
			const { signer } = await setup();
			const { kid, ...material } = signer.signer.publicJwk;
			for (const key of [material, { ...material, kid }, { ...material, kid: "another" }]) {
				const { f, options, params, headers } = await setup({
					providerMetadata: { jwks: { keys: [key] } },
				});
				const jwt = value(
					await Provider.createWalletAttestation(f.ids.provider, params, signer, options),
				);
				const accepted = !("kid" in key) || key.kid === kid;
				t.equal((await Issuer.verifyWalletAttestation(jwt, f.anchors, options)).ok, accepted);
				t.equal(
					(
						await Issuer.authenticateWalletRequest(await headers(jwt), f.anchors, {
							...options,
							audience: f.ids.server,
							replay: { mode: "freshness-only" },
							acceptWallet: () => true,
						})
					).ok,
					accepted,
				);
			}
		});
		test("typed status is checked on issuance and before wallet acceptance, including offline cache hits", async (t) => {
			const { f, options, params, signer, sign, headers } = await setup();
			const uri = "https://provider.example/status";
			const list = await sign("statuslist+jwt", {
				iat: 1500,
				exp: 1700,
				sub: uri,
				status_list: { bits: 1, lst: "eNpjAgAAAwAD" },
			});
			f.routes.set(
				uri,
				() => new Response(list, { headers: { "content-type": "application/statuslist+jwt" } }),
			);
			const cache = { store: atomicCache(f.clock).store, scope: "wallet-instances" };
			// The same signed list covers both indices, so online and cached checks see identical status data.
			const issue = (idx: number) =>
				Provider.createWalletAttestation(
					f.ids.provider,
					{ ...params, status: { status_list: { idx, uri } } },
					signer,
					options,
				);
			t.false((await issue(-1)).ok);
			const valid = value(await issue(0));
			const online = value(
				await Issuer.verifyWalletAttestation(valid, f.anchors, {
					...options,
					offline: false,
					attestationStatus: { cache },
				}),
			);
			t.equal(online.expiresAt, 1700);
			t.equal(online.status?.kind, "checked");
			t.true(
				(
					await Issuer.verifyWalletAttestation(valid, f.anchors, {
						...options,
						attestationStatus: { cache },
					})
				).ok,
			);
			const { iss: _issuer, ...claimsWithoutIssuer } = value(
				decodeApplicationJwt(valid, {}),
			).payload;
			const withChain = await sign("oauth-client-attestation+jwt", claimsWithoutIssuer, {
				trust_chain: f.chains.get(f.ids.provider),
			});
			const authenticated = value(
				await Issuer.authenticateWalletRequest(await headers(withChain), f.anchors, {
					...options,
					attestationStatus: { cache },
					audience: f.ids.server,
					replay: { mode: "freshness-only" },
					acceptWallet: ({ provider }) => provider.entityId === f.ids.provider,
				}),
			);
			t.equal(authenticated.status?.kind, "checked");
			t.false(Object.hasOwn(authenticated.attestation, "iss"));
			const revoked = value(await issue(1));
			const localOptions = {
				...options,
				offline: false,
				httpClient: undefined,
				attestationStatus: { cache, allowUnavailable: true },
			};
			const before = f.requests.length;
			const reused = value(await Issuer.verifyWalletAttestation(valid, f.anchors, localOptions));
			t.propContains(reused.status, { kind: "checked", source: "cache", expiresAt: 1700 });
			t.equal(reused.expiresAt, 1700);
			const denied = await Issuer.verifyWalletAttestation(revoked, f.anchors, localOptions);
			t.true(!denied.ok && denied.error.description.includes("status: 1"));
			const brokenCache = {
				...cache,
				store: { ...cache.store, get: async () => ({ broken: true }) },
			};
			const corrupt = await Issuer.verifyWalletAttestation(valid, f.anchors, {
				...localOptions,
				attestationStatus: { cache: brokenCache, allowUnavailable: true },
			});
			t.true(!corrupt.ok && corrupt.error.description.includes("ordering_unavailable"));
			f.setTime(1700);
			const expired = await Issuer.verifyWalletAttestation(valid, f.anchors, localOptions);
			t.true(!expired.ok && expired.error.description.includes("explicit httpClient"));
			f.setTime(1500);
			t.equal(f.requests.length, before);
			let calls = 0;
			let consumed = false;
			const challenged = value(
				await createClientAttestationProof(
					{ audience: f.ids.server, challenge: "once" },
					new SigningEntryFixture(f.protocol.issuer.privateKey),
					{ ...f.options, profile: "draft-12" },
				),
			);
			const revokedHeaders = value(
				createClientAttestationRequestHeaders({ attestationJwt: revoked, popJwt: challenged }),
			);
			const result = await Issuer.authenticateWalletRequest(revokedHeaders, f.anchors, {
				...options,
				attestationStatus: { cache, allowUnavailable: true },
				audience: f.ids.server,
				replay: {
					mode: "challenge",
					consume: () => {
						consumed = true;
						return true;
					},
				},
				acceptWallet: () => {
					calls++;
					return true;
				},
			});
			t.true(!result.ok && result.error.description.includes("status: 1"), JSON.stringify(result));
			t.equal(!result.ok && result.error.attestationError, "invalid_client_attestation");
			t.false(consumed);
			t.equal(calls, 0);
			const request = await headers(valid);
			const unavailable = {
				...options,
				offline: false,
				audience: f.ids.server,
				httpClient: async () => new Response(null, { status: 503 }),
				replay: { mode: "freshness-only" as const },
				attestationStatus: { allowUnavailable: true },
				acceptWallet: () => {
					calls++;
					return true;
				},
			};
			t.false(
				(
					await Issuer.authenticateWalletRequest(request, f.anchors, {
						...unavailable,
						maxTotalFetches: 0,
					})
				).ok,
			);
			t.equal(calls, 0);
			t.true((await Issuer.authenticateWalletRequest(request, f.anchors, unavailable)).ok);
			t.equal(calls, 1);
			t.false(
				(await Issuer.verifyWalletAttestation(valid, f.anchors, options)).ok,
				"unavailable by default",
			);
			t.true(
				(
					await Issuer.verifyWalletAttestation(valid, f.anchors, {
						...options,
						attestationStatus: { allowUnavailable: true },
					})
				).ok,
			);
		});
		test("authorizing a federation key for the wallet does not extend its authority to status lists", async (t) => {
			const { f, options, params, sign } = await setup();
			const uri = "https://provider.example/status";
			const federationSigner = new SigningEntryFixture(f.keys.provider.privateKey);
			const jwt = value(
				await Provider.createWalletAttestation(
					f.ids.provider,
					{ ...params, status: { status_list: { uri, idx: 0 } } },
					federationSigner,
					{ ...options, providerKeySource: "federation" },
				),
			);
			const statusClaims = {
				iat: 1500,
				exp: 1700,
				sub: uri,
				status_list: { bits: 1, lst: "eNpjAgAAAwAD" },
			};
			let list = await sign("statuslist+jwt", statusClaims, {}, federationSigner);
			f.routes.set(
				uri,
				() => new Response(list, { headers: { "content-type": "application/statuslist+jwt" } }),
			);
			const receiver = { ...options, offline: false, providerKeySource: "federation" as const };
			t.false((await Issuer.verifyWalletAttestation(jwt, f.anchors, receiver)).ok);
			list = await sign("statuslist+jwt", statusClaims);
			t.true((await Issuer.verifyWalletAttestation(jwt, f.anchors, receiver)).ok);
		});

		test("fresh and cached status must remain usable through acceptance and replay", async (t) => {
			for (const offline of [false, true]) {
				for (const advance of ["accept", "replay", "valid"]) {
					const { f, options, params, signer, holder, sign } = await setup();
					const uri = "https://provider.example/status";
					const list = await sign("statuslist+jwt", {
						sub: uri,
						iat: 1500,
						exp: 1800,
						status_list: { bits: 1, lst: "eNpjAgAAAwAD" },
					});
					f.routes.set(
						uri,
						() => new Response(list, { headers: { "content-type": "application/statuslist+jwt" } }),
					);
					const cache = { store: atomicCache(f.clock).store, scope: "wallets", maxAgeSeconds: 5 };
					const jwt = value(
						await Provider.createWalletAttestation(
							f.ids.provider,
							{ ...params, status: { status_list: { idx: 0, uri } } },
							signer,
							options,
						),
					);
					if (offline)
						t.equal(
							value(
								await Issuer.verifyWalletAttestation(jwt, f.anchors, {
									...options,
									offline: false,
									attestationStatus: { cache },
								}),
							).expiresAt,
							1505,
						);
					const proof = value(
						await createClientAttestationProof(
							{ audience: f.ids.server, challenge: "single-use" },
							holder,
							{ ...f.options, profile: "draft-12" },
						),
					);
					const fields = value(
						createClientAttestationRequestHeaders({ attestationJwt: jwt, popJwt: proof }),
					);
					let accepted = false;
					let consumed = false;
					const result = await Issuer.authenticateWalletRequest(fields, f.anchors, {
						...options,
						offline,
						audience: f.ids.server,
						attestationStatus: { cache },
						acceptWallet: (verified) => {
							accepted = true;
							t.equal(verified.expiresAt, 1505);
							if (advance === "accept") f.setTime(1505);
							return true;
						},
						replay: {
							mode: "challenge",
							consume: () => {
								consumed = true;
								f.setTime(advance === "valid" ? 1504 : 1505);
								return true;
							},
						},
					});
					t.true(accepted);
					t.equal(consumed, advance !== "accept");
					if (advance === "valid") t.equal(value(result).expiresAt, 1505);
					else
						t.equal(
							!result.ok && result.error.description,
							advance === "accept"
								? "Wallet Attestation evidence expired during acceptance"
								: "Wallet authentication evidence expired",
						);
				}
			}
		});

		test("status signer keys are needed only for a retrieved list", async (t) => {
			const { f, options, params } = await setup({ providerMetadata: { jwks: undefined } });
			const uri = "https://provider.example/status";
			const signer = new SigningEntryFixture(f.keys.provider.privateKey);
			const receiver = {
				...options,
				providerKeySource: "federation" as const,
				attestationStatus: { allowUnavailable: true },
			};
			const jwt = value(
				await Provider.createWalletAttestation(
					f.ids.provider,
					{
						...params,
						status: { status_list: { uri, idx: 0 } },
					},
					signer,
					receiver,
				),
			);
			const offline = value(await Issuer.verifyWalletAttestation(jwt, f.anchors, receiver));
			t.equal(offline.status?.kind, "unavailable");
			t.deepEqual(f.requests, []);
			const list = await signer.signJwt(
				new TextEncoder().encode(
					JSON.stringify({
						sub: uri,
						iat: 1500,
						exp: 1800,
						status_list: { bits: 1, lst: "eNpjAgAAAwAD" },
					}),
				),
				{ typ: "statuslist+jwt", alg: signer.alg },
			);
			f.routes.set(
				uri,
				() => new Response(list, { headers: { "content-type": "application/statuslist+jwt" } }),
			);
			t.false(
				(await Issuer.verifyWalletAttestation(jwt, f.anchors, { ...receiver, offline: false })).ok,
			);
			const custom = await Issuer.verifyWalletAttestation(jwt, f.anchors, {
				...receiver,
				offline: false,
				attestationStatus: { resolveSignerKeys: () => signer.publishedJwks },
			});
			t.true(custom.ok);
		});
		test("a supplied provider chain binds the Key Attestation signer without an embedded chain", async (t) => {
			const { f, sign, options, keyClaims, chain } = await setup();
			const jwt = await sign("key-attestation+jwt", keyClaims);
			const base = { ...options, trustChain: chain, proofType: "attestation" as const };
			t.equal(
				value(await Issuer.verifyKeyAttestation(jwt, f.anchors, base)).provider?.entityId,
				f.ids.provider,
			);
			let calls = 0;
			const resolveSignerKeys = ({ provider }: { provider?: { entityId: string } }) => {
				calls++;
				t.equal(provider?.entityId, f.ids.provider);
				return { jwks: { keys: [f.protocol.provider.publicKey] } };
			};
			t.true(
				(await Issuer.verifyKeyAttestation(jwt, f.anchors, { ...base, resolveSignerKeys })).ok,
			);
			for (const trustChain of [[], ["malformed"], f.chains.get(f.ids.issuer)!]) {
				t.false(
					(
						await Issuer.verifyKeyAttestation(jwt, f.anchors, {
							...base,
							trustChain,
							resolveSignerKeys,
						})
					).ok,
				);
			}
			t.false(
				(
					await Issuer.verifyKeyAttestation(jwt, f.anchors, {
						...base,
						providerId: f.ids.issuer,
						resolveSignerKeys,
					})
				).ok,
			);
			t.equal(calls, 1);
			t.false(
				(
					await Issuer.verifyKeyAttestation(jwt, f.anchors, {
						...base,
						allowedAlgorithms: ["ES384"],
					})
				).ok,
			);
			t.deepEqual(f.requests, []);
		});
		test("Key Attestation acceptance applies JWT leeway and respects independent trust deadlines", async (t) => {
			const { f, sign, keyClaims, chain, options } = await setup();
			const verify = async (exp: number, skew: number, signerDeadline?: number) => {
				const jwt = await sign(
					"key-attestation+jwt",
					{ ...keyClaims, iat: 1400, exp },
					{ trust_chain: chain },
				);
				return Issuer.verifyKeyAttestation(jwt, f.anchors, {
					...options,
					proofType: "jwt",
					clockSkewSeconds: skew,
					...(signerDeadline !== undefined && {
						resolveSignerKeys: () => ({
							jwks: { keys: [f.protocol.provider.publicKey] },
							expiresAt: signerDeadline,
						}),
					}),
				});
			};
			const receipt = value(await verify(1490, 60));
			t.equal(receipt.claims.exp, 1490);
			t.equal(receipt.expiresAt, 1550);
			t.false((await verify(1500, 0)).ok);
			t.false((await verify(1440, 60)).ok);
			t.equal(value(await verify(5001, 60)).expiresAt, 5000, "Provider chain caps acceptance");
			t.equal(value(await verify(1490, 60, 1510)).expiresAt, 1510, "Signer policy caps acceptance");
			t.false((await verify(1490, 60, 1500)).ok);
			const jwt = await sign(
				"key-attestation+jwt",
				{ ...keyClaims, exp: 1500 },
				{ trust_chain: chain },
			);
			const delayed = await Issuer.verifyKeyAttestation(jwt, f.anchors, {
				...options,
				proofType: "jwt",
				clockSkewSeconds: 60,
				chainSelection: (chains) => {
					f.setTime(1560);
					return chains[0]!;
				},
			});
			t.equal(
				!delayed.ok && delayed.error.description,
				"Key Attestation evidence expired during path selection",
			);
		});

		test("Key Attestation binds a provider issuer and preserves independent signer identifiers", async (t) => {
			const { f, sign, keyClaims, chain, options, holder } = await setup();
			const base = { ...options, proofType: "attestation" as const };
			const issue = (iss: unknown, independent = false) =>
				sign(
					"key-attestation+jwt",
					{ ...keyClaims, iss },
					{ trust_chain: chain },
					independent ? holder : undefined,
				);
			for (const iss of [undefined, f.ids.provider]) {
				const receipt = value(await Issuer.verifyKeyAttestation(await issue(iss), f.anchors, base));
				t.strictEqual(receipt.claims.iss, iss);
			}
			const conflict = await Issuer.verifyKeyAttestation(
				await issue(f.ids.server),
				f.anchors,
				base,
			);
			t.true(!conflict.ok && conflict.error.description.includes("issuer does not match"));
			const independent = { ...base, resolveSignerKeys: () => ({ jwks: holder.publishedJwks }) };
			for (const iss of [
				"Secure Element",
				"urn:storage:Device%2F42",
				"tag://[::1]/key",
				"tag://[v1.a]/key",
			]) {
				const receipt = value(
					await Issuer.verifyKeyAttestation(await issue(iss, true), f.anchors, independent),
				);
				t.equal(receipt.claims.iss, iss);
				t.equal(receipt.provider?.entityId, f.ids.provider);
			}
			for (const iss of [
				42,
				"1bad:issuer",
				"urn:space here",
				"urn:bad%escape",
				"tag://[not-ip]/key",
				"tag://host:port",
			]) {
				const result = await Issuer.verifyKeyAttestation(
					await issue(iss, true),
					f.anchors,
					independent,
				);
				t.true(!result.ok && result.error.description.includes("Invalid Key Attestation claims"));
			}
		});
		test("standalone and embedded Key Attestations have different expiry and outer proof contracts", async (t) => {
			const { f, sign, options, keyClaims, chain, holder } = await setup();
			const jwt = await sign("key-attestation+jwt", keyClaims, { trust_chain: chain });
			const standalone = value(
				await Issuer.verifyKeyAttestation(jwt, f.anchors, { ...options, proofType: "attestation" }),
			);
			t.equal(standalone.claims.attested_keys.length, 2);
			t.equal(standalone.provider?.entityId, f.ids.provider);
			const restricted = await sign(
				"key-attestation+jwt",
				{ ...keyClaims, aud: [f.ids.issuer] },
				{ trust_chain: chain },
			);
			for (const expectedAudience of [undefined, f.ids.server, f.ids.issuer]) {
				const receipt = await Issuer.verifyKeyAttestation(restricted, f.anchors, {
					...options,
					proofType: "attestation",
					expectedAudience,
				});
				t.equal(receipt.ok, expectedAudience === f.ids.issuer);
			}
			t.false(
				(await Issuer.verifyKeyAttestation(jwt, f.anchors, { ...options, proofType: "jwt" })).ok,
			);
			// A VCI host with a nonce endpoint validates both signed objects in the same request.
			async function acceptsProof(proofJwt: string) {
				const { header } = value(decodeApplicationJwt(proofJwt, {}));
				if (typeof header.kid !== "string" || typeof header.key_attestation !== "string")
					return false;
				const evidence = await Issuer.verifyKeyAttestation(header.key_attestation, f.anchors, {
					...options,
					proofType: "jwt",
				});
				if (!evidence.ok || evidence.value.claims.nonce !== "current") return false;
				const verified = await verifyApplicationJwt(
					proofJwt,
					{ keys: evidence.value.claims.attested_keys },
					"openid4vci-proof+jwt",
					options,
					f.ids.issuer,
				);
				return verified.ok && verified.value.nonce === "current";
			}
			const outer = { iat: 1500, aud: f.ids.issuer, nonce: "current" };
			for (const nonce of [undefined, "stale", "current"]) {
				const embedded = await sign(
					"key-attestation+jwt",
					{ ...keyClaims, exp: 1800, nonce },
					{ trust_chain: chain },
				);
				t.equal(
					await acceptsProof(
						await sign(
							"openid4vci-proof+jwt",
							outer,
							{ kid: holder.kid, key_attestation: embedded },
							holder,
						),
					),
					nonce === "current",
				);
			}
			const embedded = await sign(
				"key-attestation+jwt",
				{ ...keyClaims, exp: 1800, nonce: "current" },
				{ trust_chain: chain },
			);
			t.false(
				await acceptsProof(
					await sign("openid4vci-proof+jwt", outer, {
						kid: holder.kid,
						key_attestation: embedded,
					}),
				),
				"unattested outer signer",
			);
			for (const claims of [
				{ ...keyClaims, exp: 1450 },
				{ ...keyClaims, attested_keys: [] },
				{ ...keyClaims, attested_keys: [f.protocol.issuer.privateKey] },
			]) {
				const invalid = await sign("key-attestation+jwt", claims, { trust_chain: chain });
				t.false(
					(
						await Issuer.verifyKeyAttestation(invalid, f.anchors, {
							...options,
							proofType: "attestation",
						})
					).ok,
				);
			}
			t.deepEqual(f.requests, []);
		});
		test("an independent Key Attestation signer must be authorized by host policy", async (t) => {
			const { f, sign, options, keyClaims, chain, holder } = await setup();
			const base = { ...options, proofType: "attestation" as const };
			const signer = { jwks: { keys: [f.protocol.issuer.publicKey] }, expiresAt: 1600 };
			const jwt = await sign("key-attestation+jwt", keyClaims, { trust_chain: chain }, holder);
			t.false((await Issuer.verifyKeyAttestation(jwt, f.anchors, base)).ok);
			const bound = value(
				await Issuer.verifyKeyAttestation(jwt, f.anchors, {
					...base,
					resolveSignerKeys: ({ provider }) =>
						provider?.entityId === f.ids.provider ? signer : undefined,
				}),
			);
			t.equal(bound.keySource, "host");
			t.equal(bound.expiresAt, 1600);
			const external = await sign(
				"key-attestation+jwt",
				keyClaims,
				{ kid: f.protocol.issuer.publicKey.kid },
				holder,
			);
			t.false((await Issuer.verifyKeyAttestation(external, new Map(), base)).ok);
			const local = value(
				await Issuer.verifyKeyAttestation(external, new Map(), {
					...base,
					resolveSignerKeys: ({ header, offline, provider }) =>
						offline && header.kid === f.protocol.issuer.publicKey.kid && !provider
							? signer
							: undefined,
				}),
			);
			t.strictEqual(local.provider, undefined);
			t.deepEqual(f.requests, []);
		});
	});
};
