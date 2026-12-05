import type QUnit from "qunit";
import {
	CredentialIssuerRole,
	CredentialVerifierRole,
	WalletProviderRole,
} from "../../../../packages/wallet/src/index.js";
import { SigningEntryFixture } from "../../fixtures/software-crypto.js";
import { walletFederation, walletQuery } from "../../fixtures/wallet.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("wallet / metadata", () => {
		test("applies URL rules according to each wallet metadata field", async (t) => {
			const f = await walletFederation();
			const credentials = ["user@", "user:secret@", ":secret@", "@", ":@", "%75ser:%73ecret@"];
			for (const [role, metadata, fields] of [
				[
					WalletProviderRole,
					f.metadata.provider.openid_wallet_provider,
					["jwks_uri", "signed_jwks_uri"],
				],
				[
					CredentialIssuerRole,
					f.metadata.issuer.openid_credential_issuer,
					[
						"credential_issuer",
						"authorization_servers",
						"credential_endpoint",
						"nonce_endpoint",
						"deferred_credential_endpoint",
						"notification_endpoint",
						"jwks_uri",
						"signed_jwks_uri",
					],
				],
				[
					CredentialVerifierRole,
					f.metadata.verifier.openid_credential_verifier,
					["request_uris", "response_uris", "redirect_uris", "jwks_uri", "signed_jwks_uri"],
				],
			] as const) {
				for (const field of fields) {
					const array = field.endsWith("_uris") || field === "authorization_servers";
					for (const credential of credentials) {
						const uri = `https://${credential}verifier.example/path`;
						t.false(
							role.parseMetadata({ ...metadata, [field]: array ? [uri] : uri }).success,
							`${field} rejects userinfo`,
						);
					}
				}
			}
			const base = f.metadata.verifier.openid_credential_verifier;
			for (const uri of [
				"\u0000https://@verifier.example/path",
				"https:@verifier.example/path",
				"https:\\@verifier.example/path",
				"https://\t@verifier.example/path",
			])
				t.false(
					CredentialVerifierRole.parseMetadata({ ...base, request_uris: [uri] }).success,
					"rejects empty userinfo in forms accepted by the URL parser",
				);
			for (const suffix of ["#fragment", "#"]) {
				const uri = `https://verifier.example/path${suffix}`;
				t.false(CredentialVerifierRole.parseMetadata({ ...base, response_uris: [uri] }).success);
				for (const field of ["redirect_uris", "request_uris", "jwks_uri", "signed_jwks_uri"])
					t.true(
						CredentialVerifierRole.parseMetadata({
							...base,
							[field]: field.endsWith("_uris") ? [uri] : uri,
						}).success,
						`${field} permits fragments`,
					);
			}
			for (const uri of [
				"HTTPS://verifier.example/path",
				"https://verifier.example/path%23part?email=a@b",
				"https://verifier.example/@path?value=1",
			]) {
				const parsed = CredentialVerifierRole.parseMetadata({ ...base, response_uris: [uri] });
				t.true(parsed.success);
				if (parsed.success)
					t.deepEqual(parsed.data.response_uris, [uri], "preserves the registered string");
			}
			for (const field of [
				"credential_endpoint",
				"nonce_endpoint",
				"deferred_credential_endpoint",
				"notification_endpoint",
			])
				t.true(
					CredentialIssuerRole.parseMetadata({
						...f.metadata.issuer.openid_credential_issuer,
						[field]: "https://issuer.example/path#fragment",
					}).success,
					`${field} keeps its existing fragment handling`,
				);
		});
		test("validates issuer claim paths according to their credential format", async (t) => {
			const f = await walletFederation();
			const configuration = (format: string, paths: unknown[][]) => ({
				...f.metadata.issuer.openid_credential_issuer,
				credential_configurations_supported: {
					one: {
						format,
						doctype: "example.id",
						vct: "https://example.com/identity",
						credential_metadata: { claims: paths.map((path) => ({ path })) },
					},
				},
			});
			for (const paths of [
				[["namespace", "element", -1]],
				[
					["namespace", "element", -1],
					["namespace", "element", "name"],
					["namespace", "element", 0],
				],
				[["namespace", "element", null, "name"]],
				[
					["namespace", "element", 0],
					["namespace", "element", 1],
				],
			])
				t.true(
					CredentialIssuerRole.parseMetadata(configuration("mso_mdoc", paths)).success,
					JSON.stringify(paths),
				);
			for (const paths of [
				[["namespace"]],
				[["namespace", 0]],
				[[0, "element"]],
				[["namespace", "element", -0.5]],
				[
					["namespace", "element", -1],
					["namespace", "element", -1],
				],
				[
					["namespace", "element", null],
					["namespace", "element", 0],
				],
				[
					["namespace", "element", null],
					["namespace", "element", "name"],
				],
				[
					["namespace", "element", -1],
					["namespace", "element", null],
				],
			])
				t.false(
					CredentialIssuerRole.parseMetadata(configuration("mso_mdoc", paths)).success,
					JSON.stringify(paths),
				);
			t.false(
				CredentialIssuerRole.parseMetadata(configuration("dc+sd-jwt", [["name", -1]])).success,
			);
			const query = (path: unknown[]) => ({
				vp_formats_supported: {},
				dcql_queries: [
					{
						credentials: [
							{
								id: "mdoc",
								format: "mso_mdoc",
								meta: { doctype_value: "example.id" },
								claims: [{ path }],
							},
						],
					},
				],
			});
			t.true(CredentialVerifierRole.parseMetadata(query(["namespace", "element"])).success);
			t.false(CredentialVerifierRole.parseMetadata(query(["namespace", "element", -1])).success);
			t.false(
				CredentialVerifierRole.parseMetadata({
					vp_formats_supported: {},
					dcql_queries: [
						{ credentials: [{ ...walletQuery.credentials[0], claims: [{ path: ["name", -1] }] }] },
					],
				}).success,
			);
			const discovered = await walletFederation({
				issuerMetadata: configuration("mso_mdoc", [["namespace", "element", -1]]),
			});
			t.true(
				(
					await CredentialIssuerRole.discover(discovered.ids.issuer, discovered.anchors, {
						...discovered.options,
						offline: true,
					})
				).ok,
			);
		});
		test("allows empty claim-set alternatives while retaining credential-set and reference rules", async (t) => {
			const f = await walletFederation();
			const credential = {
				...walletQuery.credentials[0]!,
				claims: [{ id: "name", path: ["name"] }],
				claim_sets: [["name"], []],
			};
			const query = { credentials: [credential] };
			t.true(
				CredentialVerifierRole.parseMetadata({ vp_formats_supported: {}, dcql_queries: [query] })
					.success,
			);
			for (const invalid of [
				{ credentials: [{ ...credential, claim_sets: [] }] },
				{ credentials: [{ ...credential, claim_sets: [["missing"], []] }] },
				{ credentials: [{ ...credential, claims: undefined }] },
				{ credentials: [{ ...credential, claims: [{ path: ["name"] }] }] },
				{ ...query, credential_sets: [{ options: [[]] }] },
			])
				t.false(
					CredentialVerifierRole.parseMetadata({
						vp_formats_supported: {},
						dcql_queries: [invalid],
					}).success,
					JSON.stringify(invalid),
				);
			const signed = await CredentialVerifierRole.createAuthorizationRequest(
				f.ids.verifier,
				{ ...f.requestPayload, dcql_query: query },
				new SigningEntryFixture(f.protocol.verifier.privateKey),
				{ ...f.options },
			);
			t.true(signed.ok, JSON.stringify(signed));
			if (!signed.ok) return;
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...f.options },
			);
			t.true(prepared.ok);
			if (!prepared.ok) return;
			t.true(
				(await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, signed.value))
					.ok,
			);
		});
		test("preserves BCP47 locales and optional claim display names while rejecting contradictory descriptions", async (t) => {
			const f = await walletFederation();
			const issuer = f.metadata.issuer.openid_credential_issuer!;
			const configuration = (credential_metadata: Record<string, unknown>) => ({
				...issuer,
				credential_configurations_supported: { one: { format: "custom", credential_metadata } },
			});
			for (const locale of ["en-US", "x-private", "i-klingon"]) {
				t.true(
					CredentialIssuerRole.parseMetadata(
						configuration({
							display: [{ name: "Identity", locale }],
							claims: [{ path: ["name"], display: [{ locale }] }],
						}),
					).success,
					locale,
				);
			}
			for (const credential_metadata of [
				{
					display: [
						{ name: "one", locale: "en" },
						{ name: "two", locale: "EN" },
					],
				},
				{ claims: [{ path: ["name"], display: [{ locale: "en" }, { locale: "EN" }] }] },
				{ claims: [{ path: ["name"] }, { path: ["name"] }] },
				{ claims: [{ path: ["names", null, "given"] }, { path: ["names", 0, "given"] }] },
				{ claims: [{ path: ["names", "given"] }, { path: ["names", 0] }] },
			])
				t.false(
					CredentialIssuerRole.parseMetadata(configuration(credential_metadata)).success,
					JSON.stringify(credential_metadata),
				);
			t.true(
				CredentialIssuerRole.parseMetadata(
					configuration({
						claims: [{ path: ["names", 0] }, { path: ["names", 1] }, { path: ["family"] }],
					}),
				).success,
			);
			t.true(
				CredentialIssuerRole.parseMetadata({
					...issuer,
					credential_configurations_supported: {
						vc: {
							format: "jwt_vc_json",
							credential_definition: { type: ["VerifiableCredential"] },
						},
					},
				}).success,
			);
			t.false(
				CredentialIssuerRole.parseMetadata({
					...issuer,
					credential_configurations_supported: {
						vc: { format: "ldp_vc", credential_definition: { type: ["VerifiableCredential"] } },
					},
				}).success,
			);
		});
		test("requires role capabilities and preserves extensions", async (t) => {
			const f = await walletFederation();
			for (const [Role, name] of [
				[WalletProviderRole, "provider"],
				[CredentialIssuerRole, "issuer"],
				[CredentialVerifierRole, "verifier"],
			] as const) {
				t.false(Role.parseMetadata({}).success);
				const metadata = Object.values(f.metadata[name])[0]!;
				const result = Role.parseMetadata({ ...metadata, custom: { extension: true } });
				t.true(result.success, name);
				if (result.success) t.deepEqual(result.data.custom, { extension: true });
			}
		});
		test("rejects malformed verifier keys, endpoint lists, and query references", async (t) => {
			const f = await walletFederation();
			const metadata = f.metadata.verifier.openid_credential_verifier!;
			for (const invalid of [
				{ request_uris: [] },
				{ request_uris: ["http://bad.example"] },
				{ request_uris: ["not-a-url"] },
				{ redirect_uris: [] },
				{ redirect_uris: [""] },
				{ response_uris: [] },
				{ response_uris: ["not-a-url"] },
				{ jwks: { keys: [f.protocol.verifier.privateKey] } },
				{ jwks: { keys: [f.protocol.verifier.publicKey, f.protocol.verifier.publicKey] } },
				{ dcql_queries: [] },
				{ dcql_queries: [{}] },
				{
					dcql_queries: [{ credentials: [walletQuery.credentials[0], walletQuery.credentials[0]] }],
				},
				{ dcql_queries: [{ ...walletQuery, credential_sets: [{ options: [["missing"]] }] }] },
				{
					dcql_queries: [
						{ credentials: [{ ...walletQuery.credentials[0], claims: [{ path: [-1] }] }] },
					],
				},
				{
					dcql_queries: [
						{
							credentials: [
								{
									...walletQuery.credentials[0],
									claims: [{ path: ["name"] }],
									claim_sets: [["missing"]],
								},
							],
						},
					],
				},
				{
					dcql_queries: [
						{
							credentials: [
								{ id: "mdoc", format: "mso_mdoc", meta: {}, claims: [{ path: ["one"] }] },
							],
						},
					],
				},
				{ dcql_queries: [{ credentials: [{ id: "w3c", format: "jwt_vc_json", meta: {} }] }] },
				{ dcql_queries: [{ credentials: [{ id: "sd", format: "dc+sd-jwt", meta: {} }] }] },
			])
				t.false(
					CredentialVerifierRole.parseMetadata({ ...metadata, ...invalid }).success,
					JSON.stringify(invalid),
				);
		});
		test("keeps optional keys and extensible formats optional", (t) => {
			t.true(
				CredentialVerifierRole.parseMetadata({
					vp_formats_supported: { future_format: { custom: true } },
				}).success,
			);
			t.true(
				WalletProviderRole.parseMetadata({
					vp_formats_supported: {},
					client_id_prefixes_supported: ["custom_prefix"],
				}).success,
			);
			t.false(
				WalletProviderRole.parseMetadata({
					vp_formats_supported: {},
					client_id_prefixes_supported: [],
				}).success,
			);
		});
		test("validates issuer URL, encryption, batch, proof, and format conditions", async (t) => {
			const f = await walletFederation();
			const metadata = f.metadata.issuer.openid_credential_issuer!;
			for (const invalid of [
				{ credential_issuer: `${f.ids.issuer}?` },
				{ credential_issuer: `${f.ids.issuer}#` },
				{ credential_issuer: "http://issuer.example" },
				{ authorization_servers: [] },
				{ credential_request_encryption: {} },
				{ credential_response_encryption: {} },
				{ batch_credential_issuance: { batch_size: 1 } },
				{ display: [{ locale: "en" }, { locale: "en" }] },
				{ display: [{ locale: "invalid tag" }] },
				{ credential_configurations_supported: { one: { format: "dc+sd-jwt" } } },
				{ credential_configurations_supported: { one: { format: "mso_mdoc" } } },
				{ credential_configurations_supported: { one: { format: "jwt_vc_json" } } },
				{
					credential_configurations_supported: {
						one: { format: "custom", cryptographic_binding_methods_supported: ["jwk"] },
					},
				},
				{
					credential_configurations_supported: {
						one: { format: "custom", proof_types_supported: {} },
					},
				},
			])
				t.false(
					CredentialIssuerRole.parseMetadata({ ...metadata, ...invalid }).success,
					JSON.stringify(invalid),
				);
			t.true(
				CredentialIssuerRole.parseMetadata({
					...metadata,
					credential_endpoint: `${f.ids.issuer}/endpoint?version=1`,
				}).success,
			);
		});
	});
};
