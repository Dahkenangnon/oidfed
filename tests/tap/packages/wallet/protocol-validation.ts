import type { KeyringEntry } from "@oidfed/crypto";
import { StaticKeyring } from "@oidfed/crypto";
import type QUnit from "qunit";
import {
	algorithmRegistry,
	createProfileEngine,
	profileAlgorithm,
	profileSigner,
} from "../../../../docs/examples/custom-crypto.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import {
	CredentialIssuerRole,
	CredentialVerifierRole,
	WalletProviderRole,
} from "../../../../packages/wallet/src/index.js";
import { replayStorage } from "../../../storage-fixtures.js";
import {
	generateSigningKey,
	instrumentSigningEntry,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { trustChainPaths } from "../../fixtures/trust-chain-paths.js";
import { walletFederation } from "../../fixtures/wallet.js";
import { attestation, proof, token } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { test } = QUnit;
	test("binds wallet issuers to effective protocol keys and supports a registered format", async (t) => {
		const p256 = new SigningEntryFixture((await generateSigningKey()).privateKey);
		const published = profileSigner("wallet-profile", p256.signer);
		const other = profileSigner(
			"other-profile",
			new SigningEntryFixture((await generateSigningKey()).privateKey).signer,
		);
		const ring = new StaticKeyring({ algorithmRegistry, signers: { published, other } });
		const active = await ring.entry("published");
		let calls = 0;
		const wrong = instrumentSigningEntry(await ring.entry("other"), async () => {
			calls++;
			throw new Error("A mismatch must stop before signing");
		});
		const f = await walletFederation({
			providerMetadata: { jwks: active.publishedJwks },
			verifierMetadata: { jwks: (await ring.entry("other")).publishedJwks },
			verifierOverride: { jwks: active.publishedJwks },
		});
		const options = {
			...f.options,
			engine: createProfileEngine(testEngine),
			algorithmRegistry,
			allowedAlgorithms: [profileAlgorithm],
			trustAnchors: f.anchors,
			offline: true,
		};
		const params = {
			subject: "wallet",
			confirmationKey: f.protocol.issuer.publicKey,
			expiresAt: 3000,
		};
		const attestationOptions = { ...options, trustChain: f.chains.get(f.ids.provider)! };
		const requestOptions = { ...options, trustChain: f.chains.get(f.ids.verifier)! };
		const failedAttestation = await WalletProviderRole.createWalletAttestation(
			f.ids.provider,
			params,
			wrong,
			attestationOptions,
		);
		t.false(failedAttestation.ok);
		if (!failedAttestation.ok)
			t.true(failedAttestation.error.description.includes("authenticated protocol JWKS"));
		const failedRequest = await CredentialVerifierRole.createAuthorizationRequest(
			f.ids.verifier,
			f.requestPayload,
			wrong,
			requestOptions,
		);
		t.false(failedRequest.ok);
		if (!failedRequest.ok)
			t.true(failedRequest.error.description.includes("authenticated protocol JWKS"));
		t.equal(calls, 0);
		const issued = await WalletProviderRole.createWalletAttestation(
			f.ids.provider,
			params,
			active,
			attestationOptions,
		);
		t.true(issued.ok, issued.ok ? "issued profile attestation" : issued.error.description);
		if (issued.ok)
			t.true(
				(await CredentialIssuerRole.verifyWalletAttestation(issued.value, f.anchors, options)).ok,
			);
		const request = await CredentialVerifierRole.createAuthorizationRequest(
			f.ids.verifier,
			f.requestPayload,
			active,
			requestOptions,
		);
		t.true(request.ok, request.ok ? "signed profile Request Object" : request.error.description);
		if (request.ok) {
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id, request: request.value },
				f.anchors,
				options,
			);
			t.true(prepared.ok, prepared.ok ? "profile request prepared" : prepared.error.description);
			if (prepared.ok) {
				const checked = await CredentialVerifierRole.completeAuthorizationRequest(
					prepared.value,
					request.value,
				);
				t.true(
					checked.ok,
					checked.ok ? "verified profile Request Object" : checked.error.description,
				);
			}
		}
	});
	test("verifier request validation applies the registered signing algorithm to mixed-use metadata", async (t) => {
		const signer = new SigningEntryFixture((await generateSigningKey()).privateKey);
		const { use: _, ...signingKey } = profileSigner("profile-sign", signer.signer).publicJwk;
		const encryptionKey = {
			...(await generateSigningKey()).publicKey,
			alg: "ECDH-ES",
			use: "enc",
			kid: "enc",
		};
		const metadata = {
			vp_formats_supported: { "dc+sd-jwt": {} },
			jwks: { keys: [signingKey, encryptionKey] },
		};
		t.false(CredentialVerifierRole.parseMetadata(metadata, { algorithmRegistry }).success);
		const f = await walletFederation({ verifierMetadata: metadata });
		const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
			{ client_id: f.requestPayload.client_id },
			f.anchors,
			{
				...f.options,
				engine: createProfileEngine(testEngine),
				algorithmRegistry,
				trustChain: f.chains.get(f.ids.verifier),
				offline: true,
			},
		);
		t.false(prepared.ok);
		if (!prepared.ok)
			t.true(/use|mixed/i.test(prepared.error.description), prepared.error.description);
	});
	test("request chain carriers preserve precedence and offline validation", async (t) => {
		const f = await walletFederation();
		const chain = f.chains.get(f.ids.verifier);
		for (const carrier of ["header", "payload"]) {
			const jwt = await token(
				{ ...f.requestPayload, ...(carrier === "payload" ? { trust_chain: chain } : {}) },
				f.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
				carrier === "header" ? { trust_chain: chain } : {},
			);
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id, request: jwt },
				f.anchors,
				{ engine: testEngine, clock: f.clock, offline: true },
			);
			t.true(prepared.ok, carrier);
			if (prepared.ok) {
				const result = await CredentialVerifierRole.completeAuthorizationRequest(
					prepared.value,
					jwt,
				);
				t.true(result.ok);
				if (result.ok) t.false(Object.hasOwn(result.value.request, "trust_chain"));
			}
		}
		const malformed = await token(
			{ ...f.requestPayload, trust_chain: chain },
			f.protocol.verifier.privateKey,
			"oauth-authz-req+jwt",
			{ trust_chain: null },
		);
		t.false(
			(
				await CredentialVerifierRole.prepareAuthorizationRequest(
					{ client_id: f.requestPayload.client_id, request: malformed },
					f.anchors,
					{ ...f.options },
				)
			).ok,
		);
	});
	test("outer request failures identify parameters before federation discovery", async (t) => {
		const f = await walletFederation();
		for (const request of [
			{ request_uri: "http://verifier.example/request" },
			{ request_uri: "https://user@verifier.example/request" },
			{ request_uri: `${f.ids.verifier}/request`, request_uri_method: "POST" },
		]) {
			const result = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id, ...request } as never,
				f.anchors,
				{ engine: testEngine, clock: f.clock, httpClient: f.httpClient },
			);
			t.false(result.ok);
			if (!result.ok) t.true(result.error.description.includes("request_uri"));
		}
		t.equal(f.requests.length, 0);
	});
	test("request freshness is optional and checked after application callbacks", async (t) => {
		const f = await walletFederation();
		const withoutDates = { ...f.requestPayload } as Record<string, unknown>;
		delete withoutDates.exp;
		delete withoutDates.iat;
		const run = async (payload: Record<string, unknown>, options: Record<string, unknown> = {}) => {
			const jwt = await token(payload, f.protocol.verifier.privateKey, "oauth-authz-req+jwt");
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id, request: jwt },
				f.anchors,
				{ ...f.options, ...options },
			);
			return prepared.ok
				? CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt)
				: prepared;
		};
		t.true((await run(withoutDates)).ok);
		t.false((await run(withoutDates, { maxRequestAgeSeconds: 100 })).ok);
		t.true((await run({ ...f.requestPayload, iat: 1499 }, { maxRequestAgeSeconds: 10 })).ok);
		t.false((await run({ ...f.requestPayload, iat: 1400 }, { maxRequestAgeSeconds: 10 })).ok);
		t.false((await run({ ...f.requestPayload, iat: 1600 }, { maxRequestAgeSeconds: 10 })).ok);
		t.false(
			(
				await CredentialVerifierRole.createAuthorizationRequest(
					f.ids.verifier,
					{ ...f.requestPayload, exp: 1 },
					new SigningEntryFixture(f.protocol.verifier.privateKey),
					{ ...f.options },
				)
			).ok,
		);
		const delayed = await run(
			{ ...f.requestPayload, exp: 1501 },
			{
				queryPolicy: () => {
					f.setTime(1502);
					return true;
				},
			},
		);
		t.false(delayed.ok);
		f.setTime(1500);
		const signer = new SigningEntryFixture(f.protocol.verifier.privateKey);
		const slowSigner: KeyringEntry = instrumentSigningEntry(signer, async (payload, header) => {
			const jwt = await signer.signJwt(payload, header);
			f.setTime(1502);
			return jwt;
		});
		t.false(
			(
				await CredentialVerifierRole.createAuthorizationRequest(
					f.ids.verifier,
					{ ...f.requestPayload, exp: 1501 },
					slowSigner,
					{ ...f.options },
				)
			).ok,
			"a signer cannot return a request whose validity window has elapsed",
		);
	});
	for (const stage of [
		"later candidate",
		"later candidate with custom selection",
		"selection",
	] as const) {
		test(`request freshness is rechecked after ${stage}`, async (t) => {
			const wallet = await walletFederation();
			const f = await trustChainPaths(wallet.metadata.verifier);
			const a = await f.chain(["subject", "a", "anchor"]);
			const b = await f.chain(["subject", "b", "anchor"]);
			const leaf = await f.sign("subject", "subject", {
				authority_hints: [f.ids.a, f.ids.b],
				metadata: wallet.metadata.verifier,
			});
			const documents = new Map([
				[`${f.ids.subject}/.well-known/openid-federation`, leaf],
				[`${f.ids.a}/.well-known/openid-federation`, f.options.entityConfigurations.get(f.ids.a)!],
				[`${f.ids.b}/.well-known/openid-federation`, f.options.entityConfigurations.get(f.ids.b)!],
				[`${f.ids.anchor}/.well-known/openid-federation`, a[3]!],
				[`${f.ids.a}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, a[1]!],
				[`${f.ids.b}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, b[1]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.a)}`, a[2]!],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.b)}`, b[2]!],
			]);
			for (const limit of ["exp", "maximum age", "chain"] as const) {
				const deadline = limit === "exp" ? 2000 : limit === "maximum age" ? 1600 : 5000;
				for (const offset of [-1, 0, 1]) {
					let now = 1500;
					let policies = 0;
					let selections = 0;
					const payload = {
						...wallet.requestPayload,
						client_id: `openid_federation:${f.ids.subject}`,
						exp: limit === "chain" ? 6000 : 2000,
					};
					const jwt = await token(
						payload,
						wallet.protocol.verifier.privateKey,
						"oauth-authz-req+jwt",
					);
					const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
						{ client_id: payload.client_id },
						f.anchors,
						{
							...f.options,
							clock: { now: () => now },
							...(limit === "maximum age"
								? { engine: testEngine, maxRequestAgeSeconds: 200 }
								: { engine: testEngine }),
							httpClient: async (input) => {
								const url = new URL(input instanceof Request ? input.url : String(input));
								url.searchParams.delete("iss");
								const statement = documents.get(url.toString());
								return new Response(statement ?? "missing", {
									status: statement ? 200 : 404,
									headers: { "content-type": "application/entity-statement+jwt" },
								});
							},
							queryPolicy: async () => {
								policies++;
								if (policies === 2 && stage !== "selection") now = deadline + offset;
								return true;
							},
							...(stage !== "later candidate"
								? {
										engine: testEngine,
										chainSelection: (chains: import("@oidfed/core").ValidatedTrustChain[]) => {
											selections++;
											if (stage === "selection") now = deadline + offset;
											return chains[0]!;
										},
									}
								: { engine: testEngine }),
						},
					);
					t.true(prepared.ok, JSON.stringify(prepared));
					if (!prepared.ok) continue;
					const result = await CredentialVerifierRole.completeAuthorizationRequest(
						prepared.value,
						jwt,
					);
					t.equal(policies, 2, "both paths reach contextual validation");
					t.strictEqual(
						result.ok,
						offset < 0,
						`${limit}, offset ${offset}: ${JSON.stringify(result.ok ? "accepted" : result.error)}`,
					);
					if (stage === "selection") t.equal(selections, 1);
					if (stage === "later candidate with custom selection")
						t.equal(selections, offset < 0 ? 1 : 0, "expired evidence never reaches selection");
					if (!result.ok) t.true(result.error.description.toLowerCase().includes("expired"));
				}
			}
		});
	}
	test("format-specific validation keeps extension fields and context objects", async (t) => {
		const { DcqlQuerySchema } = await import("../../../../packages/wallet/src/metadata.js");
		const query = (format: string, meta: Record<string, unknown>, value: unknown) => ({
			credentials: [
				{
					id: "identity",
					format,
					meta,
					claims: [
						{ path: format === "mso_mdoc" ? ["ns", "name"] : ["name"], intent_to_retain: value },
					],
				},
			],
		});
		t.false(
			DcqlQuerySchema.safeParse(query("mso_mdoc", { doctype_value: "org.example" }, "yes")).success,
		);
		t.true(
			DcqlQuerySchema.safeParse(query("mso_mdoc", { doctype_value: "org.example" }, false)).success,
		);
		t.true(
			DcqlQuerySchema.safeParse(
				query("dc+sd-jwt", { vct_values: ["https://example.com/type"] }, "extension"),
			).success,
		);
		t.false(DcqlQuerySchema.safeParse(query("dc+sd-jwt", { vct_values: [""] }, true)).success);
		const f = await walletFederation();
		const parse = (configuration: Record<string, unknown>) =>
			CredentialIssuerRole.parseMetadata({
				...f.metadata.issuer.openid_credential_issuer,
				credential_configurations_supported: { identity: configuration },
			}).success;
		const bound = {
			format: "dc+sd-jwt",
			vct: "https://example.com/type",
			proof_types_supported: { jwt: { proof_signing_alg_values_supported: ["ES256"] } },
		};
		t.false(parse({ ...bound, cryptographic_binding_methods_supported: ["did:web:example.com"] }));
		t.true(
			parse({ ...bound, cryptographic_binding_methods_supported: ["did:web", "custom-method"] }),
		);
		t.false(parse({ format: "ldp_vc", credential_definition: { type: [], "@context": [] } }));
		for (const context of [[], "extension-context", { extension: true }]) {
			t.true(
				parse({
					format: "jwt_vc_json",
					credential_definition: { type: ["VerifiableCredential"], "@context": context },
				}),
			);
			for (const format of ["ldp_vc", "jwt_vc_json-ld"])
				t.false(
					parse({
						format,
						credential_definition: { type: ["VerifiableCredential"], "@context": context },
					}),
				);
		}
		t.true(
			parse({
				format: "ldp_vc",
				credential_definition: {
					type: ["VerifiableCredential", "Example"],
					"@context": [
						"https://www.w3.org/2018/credentials/v1",
						{ Example: "https://example.com/type" },
					],
				},
			}),
		);
	});
	test("confirmation keys are usable and contain one key representation", async (t) => {
		const f = await walletFederation();
		for (const key of [
			{ ...f.protocol.issuer.publicKey, use: "enc" },
			{ ...f.protocol.issuer.publicKey, key_ops: ["sign"] },
			{ ...f.protocol.issuer.publicKey, alg: "ES384" },
			{ kty: "RSA", n: "AQAB" },
		]) {
			const result = await WalletProviderRole.createWalletAttestation(
				f.ids.provider,
				{ subject: "wallet", confirmationKey: key, expiresAt: 4000 },
				new SigningEntryFixture(f.protocol.provider.privateKey),
				{ ...f.options },
			);
			t.false(result.ok);
			const jwt = await token(
				{ ...attestation(f), cnf: { jwk: key } },
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			t.false(
				(
					await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
						...f.options,
					})
				).ok,
			);
		}
		for (const extra of [{ jku: "https://other.example/keys" }, { jwe: "encrypted" }]) {
			const jwt = await token(
				{ ...attestation(f), cnf: { jwk: f.protocol.issuer.publicKey, ...extra } },
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			t.false(
				(
					await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
						...f.options,
					})
				).ok,
			);
		}
		const jwt = await token(
			{ ...attestation(f), cnf: { jwk: f.protocol.issuer.publicKey, extension: { opaque: true } } },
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
	});
	test("authentication rejects local failures before discovery and respects both algorithm policies", async (t) => {
		const f = await walletFederation();
		const jwt = await token(
			attestation(f),
			f.protocol.provider.privateKey,
			"oauth-client-attestation+jwt",
		);
		const opts = {
			clock: f.clock,
			clockSkewSeconds: 0,
			httpClient: f.httpClient,
			audience: f.ids.server,
			storage: replayStorage(new MemoryReplayStore({ engine: testEngine, clock: f.clock })),
			acceptWallet: () => true,
		};
		for (const body of [
			{ ...proof(f), aud: "https://wrong.example" },
			{ ...proof(f), iat: 1 },
			{ ...proof(f), iss: "wrong" },
		]) {
			const pop = await token(
				body,
				f.protocol.issuer.privateKey,
				"oauth-client-attestation-pop+jwt",
			);
			t.false(
				(
					await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
						...opts,
						engine: testEngine,
					})
				).ok,
			);
		}
		t.false(
			(
				await CredentialIssuerRole.authenticateWallet(jwt, "garbage", f.anchors, {
					...opts,
					engine: testEngine,
				})
			).ok,
		);
		const pop = await token(
			proof(f),
			f.protocol.issuer.privateKey,
			"oauth-client-attestation-pop+jwt",
		);
		t.false(
			(
				await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
					engine: testEngine,
					...opts,
					allowedProofAlgorithms: ["RS256"],
				})
			).ok,
		);
		t.false(
			(
				await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
					engine: testEngine,
					...opts,
					allowedAttestationAlgorithms: ["RS256"],
				})
			).ok,
		);
		t.equal(f.requests.length, 0);
		t.true(
			(
				await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
					engine: testEngine,
					...opts,
					allowedProofAlgorithms: ["ES256"],
					allowedAttestationAlgorithms: ["ES256"],
				})
			).ok,
		);
	});
	test("partial issuer discovery returns diagnostics without hiding global limits", async (t) => {
		const f = await walletFederation({
			issuerMetadata: {
				authorization_servers: [
					"https://server.example",
					"https://missing.example",
					"https://server.example",
				],
			},
		});
		t.false(
			(
				await CredentialIssuerRole.discover(f.ids.issuer, f.anchors, {
					...f.options,
				})
			).ok,
		);
		const result = await CredentialIssuerRole.discover(f.ids.issuer, f.anchors, {
			...f.options,
			authorizationServerPolicy: "available",
		});
		t.true(result.ok);
		if (result.ok) {
			t.equal(result.value.authorizationServers.length, 1);
			t.equal(result.value.authorizationServerErrors[0]?.entityId, "https://missing.example");
		}
		const limited = await CredentialIssuerRole.discover(f.ids.issuer, f.anchors, {
			engine: testEngine,
			clock: f.clock,
			httpClient: f.httpClient,
			maxTotalFetches: 3,
			authorizationServerPolicy: "available",
		});
		t.false(limited.ok);
		const none = await walletFederation({
			issuerMetadata: { authorization_servers: ["https://missing.example"] },
		});
		t.false(
			(
				await CredentialIssuerRole.discover(none.ids.issuer, none.anchors, {
					...none.options,
					authorizationServerPolicy: "available",
				})
			).ok,
		);
	});
	test("concatenated attestation syntax consumes the complete input", async (t) => {
		const { parseConcatenatedClientAttestation } = await import("@oidfed/core");
		const f = await walletFederation();
		const jwt = await token(
				attestation(f),
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			),
			pop = await token(proof(f), f.protocol.issuer.privateKey, "oauth-client-attestation-pop+jwt");
		const result = parseConcatenatedClientAttestation(`${jwt}~${pop}`);
		t.true(result.ok);
		if (result.ok) t.deepEqual(result.value, { attestationJwt: jwt, popJwt: pop });
		for (const value of [
			jwt,
			`${jwt}~`,
			`~${pop}`,
			`${jwt}~${pop}~${jwt}`,
			`${jwt}~bad`,
			`${jwt}~${pop} `,
			`${jwt.slice(0, jwt.lastIndexOf(".") + 1)}A~${pop}`,
			`${jwt}~${pop.slice(0, pop.lastIndexOf(".") + 1)}AAAAA`,
		])
			t.false(parseConcatenatedClientAttestation(value).ok);
		t.false(parseConcatenatedClientAttestation(`${jwt}~${pop}`, { maxResponseBytes: 10 }).ok);
	});

	test("object-valued wallet policy crosses an intermediate without merging key sets", async (t) => {
		const { validateTrustChain } = await import("../../../../packages/core/src/index.js");
		const f = await trustChainPaths({
			openid_credential_verifier: { vp_formats_supported: { "dc+sd-jwt": {} } },
		});
		const governedKeys = { keys: [f.keys.b.publicKey] };
		const chain = await f.chain(["subject", "a", "anchor"]);
		chain[2] = await f.sign("anchor", "a", {
			metadata_policy: { openid_credential_verifier: { jwks: { value: governedKeys } } },
		});
		const valid = await validateTrustChain(chain, f.anchors, { ...f.options });
		t.true(
			(
				await CredentialVerifierRole.discover(f.ids.subject, f.anchors, {
					...f.options,
					trustChain: chain,
					offline: true,
				})
			).ok,
		);
		t.true(valid.valid, JSON.stringify(valid.errors));
		if (valid.valid)
			t.deepEqual(valid.chain.resolvedMetadata.openid_credential_verifier?.jwks, governedKeys);
		chain[1] = await f.sign("a", "subject", {
			metadata_policy: {
				openid_credential_verifier: { jwks: { value: { keys: [f.keys.subject.publicKey] } } },
			},
		});
		const conflict = await validateTrustChain(chain, f.anchors, {
			...f.options,
		});
		t.false(conflict.valid, "conflicting complete objects invalidate the policy");
		chain[1] = await f.sign("a", "subject");
		chain[2] = await f.sign("anchor", "a", {
			metadata_policy: { openid_credential_verifier: { jwks: { value: { keys: [] } } } },
		});
		t.false(
			(
				await CredentialVerifierRole.discover(f.ids.subject, f.anchors, {
					...f.options,
					trustChain: chain,
					offline: true,
				})
			).ok,
			"wallet effective key validation still rejects empty keys",
		);
	});
	test("invalid wallet fetch budgets return failure promises consistently", async (t) => {
		for (const maxTotalFetches of [-1, NaN, Infinity, 1.5]) {
			const options = { maxTotalFetches };
			const anchors = new Map();
			const calls = [
				() =>
					WalletProviderRole.discover("https://p.example", anchors, {
						...options,
						engine: testEngine,
					}),
				() =>
					CredentialIssuerRole.discover("https://i.example", anchors, {
						...options,
						engine: testEngine,
					}),
				() =>
					CredentialVerifierRole.discover("https://v.example", anchors, {
						...options,
						engine: testEngine,
					}),
				() =>
					CredentialIssuerRole.verifyWalletAttestation("bad", anchors, {
						...options,
						engine: testEngine,
					}),
				() =>
					CredentialVerifierRole.prepareAuthorizationRequest(
						{ client_id: "openid_federation:https://v.example", request: "bad" },
						anchors,
						{ ...options, engine: testEngine },
					),
			];
			for (const call of calls) {
				const promise = call();
				t.ok(promise instanceof Promise);
				const result = await promise;
				t.false(result.ok);
				if (!result.ok) t.true(result.error.description.includes("maxTotalFetches"));
			}
		}
	});
	test("JSON credential description paths start at an object and retain nested wildcards", async (t) => {
		const f = await walletFederation();
		const issuer = await CredentialIssuerRole.discover(f.ids.issuer, f.anchors, {
			...f.options,
		});
		t.true(issuer.ok);
		if (!issuer.ok) return;
		for (const path of [[0], [null], ["names", null, "given"], ["names", 0, "given"]]) {
			const parsed = CredentialIssuerRole.parseMetadata({
				...issuer.value.metadata,
				credential_configurations_supported: {
					identity: {
						format: "dc+sd-jwt",
						vct: "https://example.com/identity",
						credential_metadata: { claims: [{ path }] },
					},
				},
			});
			t.equal(parsed.success, typeof path[0] === "string");
		}
	});
	test("present attestation audiences require an explicit recipient", async (t) => {
		const f = await walletFederation();
		for (const aud of [undefined, f.ids.server, [f.ids.server], "https://other.example", []]) {
			const jwt = await token(
				{ ...attestation(f), ...(aud === undefined ? {} : { aud }) },
				f.protocol.provider.privateKey,
				"oauth-client-attestation+jwt",
			);
			const result = await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
				...f.options,
				expectedAudience: f.ids.server,
			});
			t.equal(
				result.ok,
				aud === undefined ||
					aud === f.ids.server ||
					(Array.isArray(aud) && aud.includes(f.ids.server)),
			);
			if (aud !== undefined)
				t.false(
					(
						await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
							...f.options,
						})
					).ok,
				);
		}
	});
	test("a PoP kid hint can accompany a kid-less confirmation key", async (t) => {
		const f = await walletFederation();
		const { kid: _kid, ...publicKey } = f.protocol.issuer.publicKey;
		const jwt = await token(
			{ ...attestation(f), cnf: { jwk: publicKey } },
			f.protocol.provider.privateKey,
			"oauth-client-attestation+jwt",
		);
		const pop = await token(
			proof(f),
			f.protocol.issuer.privateKey,
			"oauth-client-attestation-pop+jwt",
			{ kid: "hint" },
		);
		t.true(
			(
				await CredentialIssuerRole.authenticateWallet(jwt, pop, f.anchors, {
					...f.options,
					audience: f.ids.server,
					storage: replayStorage(
						new MemoryReplayStore({ engine: testEngine, clock: f.options.clock }),
					),
					acceptWallet: () => true,
				})
			).ok,
		);
		const mismatched = await token(
			{ ...attestation(f), cnf: { jwk: { ...publicKey, kid: "other" } } },
			f.protocol.provider.privateKey,
			"oauth-client-attestation+jwt",
		);
		t.false(
			(
				await CredentialIssuerRole.authenticateWallet(mismatched, pop, f.anchors, {
					...f.options,
					audience: f.ids.server,
					storage: replayStorage(
						new MemoryReplayStore({ engine: testEngine, clock: f.options.clock }),
					),
					acceptWallet: () => true,
				})
			).ok,
		);
		for (const kid of [42, null, {}, []]) {
			const invalid = await token(
				proof(f),
				f.protocol.issuer.privateKey,
				"oauth-client-attestation-pop+jwt",
				{ kid },
			);
			t.false(
				(
					await CredentialIssuerRole.authenticateWallet(jwt, invalid, f.anchors, {
						...f.options,
						audience: f.ids.server,
						storage: replayStorage(
							new MemoryReplayStore({ engine: testEngine, clock: f.options.clock }),
						),
						acceptWallet: () => true,
					})
				).ok,
				"a PoP key hint must be a string",
			);
		}
	});
};
