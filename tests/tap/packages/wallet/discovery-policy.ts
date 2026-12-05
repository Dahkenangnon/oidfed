import type QUnit from "qunit";
import {
	decodeEntityStatement,
	err,
	InternalErrorCode,
	ok,
	signEntityStatement,
	signTrustMark,
} from "../../../../packages/core/src/index.js";
import {
	CredentialIssuerRole,
	CredentialVerifierRole,
	WalletProviderRole,
} from "../../../../packages/wallet/src/index.js";
import {
	FixtureCrypto,
	fixtureRoleContext,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { trustChainPaths } from "../../fixtures/trust-chain-paths.js";
import { walletFederation } from "../../fixtures/wallet.js";
import { token } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("wallet / configurable trust establishment", () => {
		test("wallet assessments do not impose wallet metadata on accreditation issuers", async (t) => {
			const f = await walletFederation();
			const type = "https://marks.example/accreditation";
			const original = f.chains.get(f.ids.provider)!;
			const provider = decodeEntityStatement(original[0]!);
			const anchor = decodeEntityStatement(original[2]!);
			if (!provider.ok || !anchor.ok) throw new Error("Invalid fixture");
			const jwt = await signTrustMark({
				issuer: f.ids.anchor,
				subject: f.ids.provider,
				trustMarkType: type,
				signer: new SigningEntryFixture(f.keys.anchor.privateKey),
				clock: f.clock,
			});
			const ec = await signEntityStatement(
				{ ...provider.value.payload, trust_marks: [{ trust_mark_type: type, trust_mark: jwt }] },
				new SigningEntryFixture(f.keys.provider.privateKey),
			);
			for (const authorized of [true, false]) {
				const root = await signEntityStatement(
					{
						...anchor.value.payload,
						trust_mark_issuers: { [type]: [authorized ? f.ids.anchor : f.ids.issuer] },
					},
					new SigningEntryFixture(f.keys.anchor.privateKey),
				);
				for (const custom of [false, true]) {
					const subjects: string[] = [];
					const result = await WalletProviderRole.assessEntity(
						f.ids.provider,
						"openid_wallet_provider",
						f.anchors,
						{
							...f.options,
							trustChain: [ec, original[1]!, root],
							trustMarkVerification: { mode: "resolve" },
							httpClient: async () =>
								new Response(root, {
									headers: { "content-type": "application/entity-statement+jwt" },
								}),
							...(custom
								? {
										engine: testEngine,
										chainSelection: (chains: import("@oidfed/core").ValidatedTrustChain[]) => {
											subjects.push(chains[0]!.entityId);
											return chains[0]!;
										},
									}
								: { engine: testEngine }),
						},
					);
					t.true(result.ok, JSON.stringify(result));
					if (!result.ok || result.value.kind !== "local") continue;
					t.strictEqual(
						result.value.discovery.trustChain.trustMarkEvaluations[0]?.status,
						authorized ? "verified" : "invalid",
					);
					if (custom) {
						t.true(subjects.includes(f.ids.provider));
						t.strictEqual(subjects.includes(f.ids.anchor), authorized);
					}
				}
			}
		});
		test("request selection runs only after signature and effective endpoint policy checks", async (t) => {
			const wallet = await walletFederation();
			const f = await trustChainPaths(wallet.metadata.verifier);
			const a = await f.chain(["subject", "a", "anchor"]);
			const b = await f.chain(["subject", "b", "anchor"]);
			const leaf = await f.sign("subject", "subject", {
				authority_hints: [f.ids.a, f.ids.b],
				metadata: wallet.metadata.verifier,
			});
			a[0] = leaf;
			b[0] = leaf;
			a[1] = await f.sign("a", "subject", {
				metadata: {
					openid_credential_verifier: { response_uris: ["https://blocked.example/response"] },
				},
			});
			const documents = new Map([
				[`${f.ids.subject}/.well-known/openid-federation`, leaf],
				[
					`${f.ids.a}/.well-known/openid-federation`,
					f.options.entityConfigurations.get(f.ids.a) as string,
				],
				[
					`${f.ids.b}/.well-known/openid-federation`,
					f.options.entityConfigurations.get(f.ids.b) as string,
				],
				[`${f.ids.anchor}/.well-known/openid-federation`, a[3] as string],
				[`${f.ids.a}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, a[1] as string],
				[`${f.ids.b}/fetch?sub=${encodeURIComponent(f.ids.subject)}`, b[1] as string],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.a)}`, a[2] as string],
				[`${f.ids.anchor}/fetch?sub=${encodeURIComponent(f.ids.b)}`, b[2] as string],
			]);
			let selections = 0;
			const options = {
				...f.options,
				chainSelection: (chains: import("@oidfed/core").ValidatedTrustChain[]) => {
					selections++;
					t.strictEqual(chains.length, 1, "ineligible request paths cannot be selected");
					return chains[0] as import("@oidfed/core").ValidatedTrustChain;
				},
				httpClient: async (input: string | URL | Request) => {
					const url = new URL(input instanceof Request ? input.url : input.toString());
					url.searchParams.delete("iss");
					const jwt = documents.get(url.toString());
					return new Response(jwt ?? "missing", {
						status: jwt ? 200 : 404,
						headers: { "content-type": "application/entity-statement+jwt" },
					});
				},
			};
			const payload = { ...wallet.requestPayload, client_id: `openid_federation:${f.ids.subject}` };
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: payload.client_id },
				f.anchors,
				{ ...options },
			);
			t.true(prepared.ok, JSON.stringify(prepared));
			t.strictEqual(selections, 0, "selection waits for the signed request");
			if (!prepared.ok) return;
			const result = await CredentialVerifierRole.completeAuthorizationRequest(
				prepared.value,
				await token(payload, wallet.protocol.verifier.privateKey, "oauth-authz-req+jwt"),
			);
			t.true(result.ok, JSON.stringify(result));
			t.strictEqual(selections, 1);
			if (result.ok)
				t.strictEqual(String(result.value.trustChain.statements[1]?.payload.iss), String(f.ids.b));
			const { chainSelection: _, ...defaults } = options;
			for (const hinted of [false, true]) {
				const jwt = await token(
					payload,
					wallet.protocol.verifier.privateKey,
					"oauth-authz-req+jwt",
					hinted ? { trust_chain: a } : {},
				);
				const prep = await CredentialVerifierRole.prepareAuthorizationRequest(
					{ client_id: payload.client_id, request: jwt },
					f.anchors,
					{ ...defaults },
				);
				t.true(prep.ok, JSON.stringify(prep));
				if (!prep.ok) continue;
				const checked = await CredentialVerifierRole.completeAuthorizationRequest(prep.value, jwt);
				t.true(checked.ok, `default selection, hinted=${hinted}: ${JSON.stringify(checked)}`);
				if (checked.ok)
					t.strictEqual(
						String(checked.value.trustChain.statements[1]?.payload.iss),
						String(f.ids.b),
					);
			}
			for (const hint of [a, b]) {
				const jwt = await token(
					payload,
					wallet.protocol.verifier.privateKey,
					"oauth-authz-req+jwt",
					{ trust_chain: hint },
				);
				let fetches = 0;
				const offline = {
					...defaults,
					offline: true,
					maxTotalFetches: 0,
					httpClient: async () => {
						fetches++;
						throw new Error("No transport");
					},
				};
				const prep = await CredentialVerifierRole.prepareAuthorizationRequest(
					{ client_id: payload.client_id, request: jwt },
					f.anchors,
					{ ...offline },
				);
				t.true(prep.ok, JSON.stringify(prep));
				if (prep.ok)
					t.strictEqual(
						(await CredentialVerifierRole.completeAuthorizationRequest(prep.value, jwt)).ok,
						hint === b,
						"offline hint uses only its own permissions",
					);
				t.strictEqual(fetches, 0);
				if (hint === a) {
					const supplied = await CredentialVerifierRole.prepareAuthorizationRequest(
						{ client_id: payload.client_id, request: jwt },
						f.anchors,
						{ ...defaults, trustChain: a },
					);
					t.true(supplied.ok);
					if (supplied.ok)
						t.false(
							(await CredentialVerifierRole.completeAuthorizationRequest(supplied.value, jwt)).ok,
							"explicit evidence never falls back to another path",
						);
				}
			}
			const partial = { ...options, maxAuthorityHints: 1 };
			t.false(
				(
					await CredentialVerifierRole.discover(f.ids.subject, f.anchors, {
						...partial,
					})
				).ok,
			);
			t.false(
				(
					await CredentialVerifierRole.prepareAuthorizationRequest(
						{ client_id: payload.client_id },
						f.anchors,
						{ ...partial },
					)
				).ok,
			);
			t.strictEqual(selections, 1, "incomplete discovery never invokes custom selection");
			const issuer = await walletFederation({
				issuerMetadata: { authorization_servers: [f.ids.subject] },
			});
			let serverSelections = 0;
			const asLeaf = await f.sign("subject", "subject", {
				authority_hints: [f.ids.a, f.ids.b],
				metadata: {
					oauth_authorization_server: {
						issuer: f.ids.subject,
						token_endpoint: `${f.ids.subject}/token`,
						response_types_supported: [],
						grant_types_supported: ["client_credentials"],
						authorization_details_types_supported: ["openid_credential"],
					},
				},
			});
			documents.set(`${f.ids.subject}/.well-known/openid-federation`, asLeaf);
			const asResult = await CredentialIssuerRole.discover(
				issuer.ids.issuer,
				new Map([...f.anchors, ...issuer.anchors]),
				{
					...partial,
					entityChains: new Map([[issuer.ids.issuer, issuer.chains.get(issuer.ids.issuer)!]]),
					chainSelection: (chains) => {
						if (chains[0]?.entityId === f.ids.subject) serverSelections++;
						return chains[0]!;
					},
				},
			);
			t.false(asResult.ok, "external AS discovery preserves incompleteness");
			t.strictEqual(serverSelections, 0);
			documents.set(`${f.ids.subject}/.well-known/openid-federation`, leaf);
			const hintJwt = await token(
				payload,
				wallet.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
				{ trust_chain: a },
			);
			let transport = 0;
			const limited = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: payload.client_id, request: hintJwt },
				f.anchors,
				{
					...defaults,
					maxTotalFetches: 1,
					httpClient: async (input) => {
						transport++;
						return defaults.httpClient(input);
					},
				},
			);
			t.true(limited.ok, "preparing the hint needs no transport");
			if (limited.ok)
				t.false(
					(await CredentialVerifierRole.completeAuthorizationRequest(limited.value, hintJwt)).ok,
					"fallback cannot escape the shared budget",
				);
			t.strictEqual(transport, 1);
			const controller = new AbortController();
			const cancellable = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: payload.client_id },
				f.anchors,
				{ ...defaults, signal: controller.signal },
			);
			controller.abort();
			if (cancellable.ok)
				t.false(
					(
						await CredentialVerifierRole.completeAuthorizationRequest(
							cancellable.value,
							await token(payload, wallet.protocol.verifier.privateKey, "oauth-authz-req+jwt"),
						)
					).ok,
				);
		});
		test("role assessments apply protocol metadata validation and role defaults", async (t) => {
			const f = await walletFederation();
			let selected = 0;
			const role = new WalletProviderRole({
				trustAnchors: f.anchors,
				options: {
					...f.options,
					chainSelection: (chains) => {
						selected++;
						return chains[0] as import("@oidfed/core").ValidatedTrustChain;
					},
				},
			});
			await role.initialize(
				fixtureRoleContext(role, {
					entityId: f.ids.provider,
					crypto: FixtureCrypto.fromJWK(f.keys.provider.privateKey),
					options: f.options,
					trustAnchors: f.anchors,
				}),
			);
			t.true((await role.assessEntity(f.ids.provider, "openid_wallet_provider")).ok);
			t.strictEqual(selected, 1);
			t.false((await role.assessEntity(f.ids.provider, "openid_credential_verifier")).ok);
		});
	});

	module("wallet / supplied accreditation evidence", () => {
		test("offline discovery carries profile checks and original JWT evidence", async (t) => {
			const f = await walletFederation();
			const type = "https://framework.example/merchant";
			let checks = 0;
			const profiles = [
				{
					typ: "merchant+jwt",
					trustMarkTypes: [type],
					validateClaims: () => {
						checks++;
						return ok(undefined);
					},
				},
			];
			const jwt = await signTrustMark({
				issuer: f.ids.issuer,
				subject: f.ids.verifier,
				trustMarkType: type,
				signer: new SigningEntryFixture(f.keys.issuer.privateKey),
				clock: f.clock,
				typ: "merchant+jwt",
				trustMarkProfiles: profiles,
			});
			const original = f.chains.get(f.ids.verifier)!;
			const decoded = decodeEntityStatement(original[0]!);
			if (!decoded.ok) throw new Error(decoded.error.description);
			const ec = await signEntityStatement(
				{ ...decoded.value.payload, trust_marks: [{ trust_mark_type: type, trust_mark: jwt }] },
				new SigningEntryFixture(f.keys.verifier.privateKey),
			);
			checks = 0;
			const result = await CredentialVerifierRole.discover(f.ids.verifier, f.anchors, {
				...f.options,
				offline: true,
				trustChain: [ec, ...original.slice(1)],
				trustMarkProfiles: profiles,
				trustMarkVerification: {
					issuerEvidence: [
						{
							kind: "out-of-band",
							issuer: f.ids.issuer,
							allowedTrustMarkTypes: [type],
							keys: { keys: [f.keys.issuer.publicKey] },
						},
					],
				},
			});
			t.true(result.ok, result.ok ? "accepted" : result.error.description);
			t.true(checks > 0, "profile callback reached through role discovery");
			if (result.ok) t.equal(result.value.trustChain.trustMarks[0]?.jwt, jwt);
		});
	});
	module("wallet / custom constraints", () => {
		test("role discovery applies checks to supplied offline chains", async (t) => {
			const f = await walletFederation();
			const original = f.chains.get(f.ids.verifier)!;
			const decoded = decodeEntityStatement(original[1]!);
			if (!decoded.ok) throw Error("fixture");
			const ss = await signEntityStatement(
				{ ...decoded.value.payload, constraints: { custom: true } },
				new SigningEntryFixture(f.keys.anchor.privateKey),
			);
			const chain = [original[0]!, ss, ...original.slice(2)];
			for (const accepted of [true, false]) {
				let calls = 0;
				const result = await CredentialVerifierRole.discover(f.ids.verifier, f.anchors, {
					...f.options,
					offline: true,
					trustChain: chain,
					customConstraintChecks: [
						{
							name: "custom",
							check() {
								calls++;
								return accepted
									? ok(undefined)
									: err({ code: InternalErrorCode.ConstraintViolation, description: "denied" });
							},
						},
					],
				});
				t.equal(result.ok, accepted);
				t.true(calls > 0);
			}
		});
	});
};
