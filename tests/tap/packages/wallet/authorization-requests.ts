import type { KeyringEntry } from "@oidfed/crypto";
import { decodeProtectedHeader } from "jose";
import type QUnit from "qunit";
import {
	decodeEntityStatement,
	entityId,
	signEntityStatement,
	validateTrustChain,
} from "../../../../packages/core/src/index.js";
import {
	CredentialVerifierRole,
	type DcqlQuery,
	type PreparedAuthorizationRequest,
} from "../../../../packages/wallet/src/index.js";
import {
	FixtureCrypto,
	fixtureRoleContext,
	generateSigningKey,
	instrumentSigningEntry,
	PurposeBindingsFixture,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { walletFederation, walletQuery } from "../../fixtures/wallet.js";
import { token } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("wallet / federation-backed requests", () => {
		test("normalizes requests with deeply nested DCQL extensions without traversing them", async (t) => {
			const f = await walletFederation();
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...f.options },
			);
			t.true(prepared.ok);
			if (!prepared.ok) return;
			for (const depth of [8, 12000]) {
				const queryJson = JSON.stringify({
					credentials: [
						{
							...walletQuery.credentials[0],
							claims: [
								{ id: "first", path: ["name"] },
								{ id: "alias", path: ["name"] },
							],
							claim_sets: [["alias"]],
						},
					],
					extension: "DEEP_EXTENSION",
				}).replace('"DEEP_EXTENSION"', `${"[".repeat(depth)}0${"]".repeat(depth)}`);
				for (const scoped of [false, true]) {
					const original = JSON.parse(queryJson) as DcqlQuery;
					const payload = scoped
						? JSON.stringify({ ...f.requestPayload, dcql_query: undefined, scope: "identity" })
						: JSON.stringify({ ...f.requestPayload, dcql_query: "SIGNED_QUERY" }).replace(
								'"SIGNED_QUERY"',
								queryJson,
							);
					const signer = new SigningEntryFixture(f.protocol.verifier.privateKey);
					const jwt = await signer.signJwt(new TextEncoder().encode(payload), {
						alg: signer.alg,
						kid: signer.kid,
						typ: "oauth-authz-req+jwt",
					});
					const result = await CredentialVerifierRole.completeAuthorizationRequest(
						prepared.value,
						jwt,
						scoped ? { scopeQuery: original } : {},
					);
					t.true(result.ok, `depth ${depth}, scope ${scoped}`);
					if (!result.ok) continue;
					const query = result.value.effectiveQueries[0]!;
					t.equal(query.credentials[0]?.claims?.length, 1, "duplicate paths are still normalized");
					t.deepEqual(query.credentials[0]?.claim_sets, [["first"]]);
					let extension: unknown = query.extension;
					for (let i = 0; i < depth; i++) {
						if (!Array.isArray(extension)) break;
						extension = extension[0];
					}
					t.strictEqual(extension, 0, "opaque extension content is preserved");
					t.equal(original.credentials[0]?.claims?.length, 2, "scope input is unchanged");
					t.deepEqual(original.credentials[0]?.claim_sets, [["alias"]]);
				}
			}
		});
		test("request completion contains unexpected processing exceptions", async (t) => {
			const f = await walletFederation();
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...f.options },
			);
			t.true(prepared.ok);
			if (!prepared.ok) return;
			const jwt = await token(
				{ ...f.requestPayload, dcql_query: undefined, scope: "identity" },
				f.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
			);
			const result = await CredentialVerifierRole.completeAuthorizationRequest(
				prepared.value,
				jwt,
				{
					get scopeQuery(): DcqlQuery {
						throw new Error("private application details");
					},
				},
			);
			t.false(result.ok);
			if (!result.ok) t.equal(result.error.description, "Wallet request completion failed");
			t.true(
				(
					await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt, {
						scopeQuery: walletQuery,
					})
				).ok,
				"failed completion does not corrupt the preparation",
			);
		});

		test("validates selected queries and scope mappings even when metadata supplies scenarios", async (t) => {
			for (const config of [
				{ verifierMetadata: { dcql_queries: [walletQuery] } },
				{ policy: { dcql_queries: { value: [walletQuery] } } },
			]) {
				const f = await walletFederation(config);
				let policies = 0;
				const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
					{ client_id: f.requestPayload.client_id },
					f.anchors,
					{
						...f.options,
						queryPolicy: () => {
							policies++;
							return true;
						},
					},
				);
				t.true(prepared.ok, JSON.stringify(prepared));
				if (!prepared.ok) continue;
				const sign = (changes: Record<string, unknown>) =>
					token(
						{ ...f.requestPayload, ...changes },
						f.protocol.verifier.privateKey,
						"oauth-authz-req+jwt",
					);
				for (const dcql_query of [{}, null, { credentials: [] }]) {
					t.false(
						(
							await CredentialVerifierRole.completeAuthorizationRequest(
								prepared.value,
								await sign({ dcql_query }),
							)
						).ok,
						JSON.stringify(dcql_query),
					);
				}
				const scoped = await sign({ dcql_query: undefined, scope: "identity_scope" });
				t.false(
					(await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, scoped)).ok,
				);
				t.equal(policies, 0, "Invalid active queries do not reach framework policy");
				t.true(
					(
						await CredentialVerifierRole.completeAuthorizationRequest(
							prepared.value,
							await sign({}),
						)
					).ok,
				);
				t.true(
					(
						await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, scoped, {
							scopeQuery: walletQuery,
						})
					).ok,
				);
				t.equal(policies, 2);
			}
		});
		test("binds transaction data to the active query without widening it to published scenarios", async (t) => {
			const { base64url } = await import("jose");
			const education = { credentials: [{ ...walletQuery.credentials[0]!, id: "education" }] };
			for (const superior of [false, true]) {
				const f = await walletFederation(
					superior
						? { verifierOverride: { dcql_queries: [walletQuery] } }
						: { verifierMetadata: { dcql_queries: [walletQuery, education] } },
				);
				let calls = 0;
				const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
					{ client_id: f.requestPayload.client_id },
					f.anchors,
					{
						...f.options,
						verifyTransactionData: ({ queries }) => {
							calls++;
							t.deepEqual(queries, superior ? [walletQuery] : [education]);
							return true;
						},
					},
				);
				t.true(prepared.ok);
				if (!prepared.ok) continue;
				for (const id of ["identity", "education"]) {
					const jwt = await token(
						{
							...f.requestPayload,
							dcql_query: superior ? "ignored" : education,
							transaction_data: [
								base64url.encode(JSON.stringify({ type: "payment", credential_ids: [id] })),
							],
						},
						f.protocol.verifier.privateKey,
						"oauth-authz-req+jwt",
					);
					const checked = await CredentialVerifierRole.completeAuthorizationRequest(
						prepared.value,
						jwt,
					);
					t.equal(
						checked.ok,
						id === (superior ? "identity" : "education"),
						`${superior ? "superior" : "leaf"}: ${id}`,
					);
				}
				t.equal(calls, 1, "Unrequested credential IDs never reach the callback");
			}
		});
		test("uses the mapped scope query for transaction binding even with published metadata", async (t) => {
			const { base64url } = await import("jose");
			const f = await walletFederation({ verifierMetadata: { dcql_queries: [walletQuery] } });
			const selected = { credentials: [{ ...walletQuery.credentials[0]!, id: "selected" }] };
			let calls = 0;
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{
					...f.options,
					verifyTransactionData: ({ queries }) => {
						calls++;
						t.deepEqual(queries, [selected]);
						return true;
					},
				},
			);
			t.true(prepared.ok);
			if (!prepared.ok) return;
			const sign = (dcql_query: unknown, scope: string | undefined) =>
				token(
					{
						...f.requestPayload,
						dcql_query,
						scope,
						transaction_data: [
							base64url.encode(JSON.stringify({ type: "payment", credential_ids: ["selected"] })),
						],
					},
					f.protocol.verifier.privateKey,
					"oauth-authz-req+jwt",
				);
			const scoped = await sign(undefined, "identity_scope");
			t.false(
				(await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, scoped)).ok,
			);
			t.equal(calls, 0);
			t.true(
				(
					await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, scoped, {
						scopeQuery: selected,
					})
				).ok,
			);
			t.true(
				(
					await CredentialVerifierRole.completeAuthorizationRequest(
						prepared.value,
						await sign(selected, undefined),
					)
				).ok,
			);
			t.false(
				(
					await CredentialVerifierRole.completeAuthorizationRequest(
						prepared.value,
						await sign({}, undefined),
					)
				).ok,
			);
			t.equal(calls, 2);
		});
		test("rejects overflowing NumericDates while accepting finite fractional dates", async (t) => {
			const f = await walletFederation();
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...f.options },
			);
			if (!prepared.ok) {
				t.true(prepared.ok);
				return;
			}
			const payload = JSON.stringify(f.requestPayload).replace('"exp":2000', '"exp":1e309');
			const jwt = await new SigningEntryFixture(f.protocol.verifier.privateKey).signJwt(
				new TextEncoder().encode(payload),
				{ typ: "oauth-authz-req+jwt", alg: "ES256" },
			);
			t.false((await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt)).ok);
			const valid = await token(
				{ ...f.requestPayload, exp: 2000.5 },
				f.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
			);
			t.true((await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, valid)).ok);
		});
		// Effective metadata can authorize several scenarios while the signed request selects just one.
		test("keeps a leaf-published scenario list separate from the selected request query", async (t) => {
			const selected = { credentials: [{ ...walletQuery.credentials[0]!, id: "education" }] };
			const f = await walletFederation({
				verifierMetadata: { dcql_queries: [walletQuery, selected] },
			});
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...f.options },
			);
			if (!prepared.ok) {
				t.true(prepared.ok);
				return;
			}
			const jwt = await token(
				{ ...f.requestPayload, dcql_query: selected },
				f.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
			);
			const checked = await CredentialVerifierRole.completeAuthorizationRequest(
				prepared.value,
				jwt,
			);
			t.true(checked.ok, JSON.stringify(checked));
			if (!checked.ok) return;
			t.equal(checked.value.querySource, "verifier_metadata");
			t.deepEqual(checked.value.request.dcql_query, selected);
			t.deepEqual(checked.value.effectiveQueries, [walletQuery, selected]);
			t.deepEqual(checked.value.activeQueries, [selected]);
			t.deepEqual(checked.value.authorizedScenarios, [walletQuery, selected]);
		});
		test("restricts attached request chains to the target Wallet's shared anchors before signing", async (t) => {
			const f = await walletFederation();
			const original = f.chains.get(f.ids.verifier);
			if (!original) throw new Error("Missing verifier fixture chain");
			const leaf = decodeEntityStatement(original[0]!);
			if (!leaf.ok) throw new Error(leaf.error.description);
			const anchorB = entityId("https://wallet-anchor-b.example");
			const keyB = await generateSigningKey();
			const leafEc = await signEntityStatement(
				{ ...leaf.value.payload, authority_hints: [f.ids.anchor, anchorB] },
				new SigningEntryFixture(f.keys.verifier.privateKey),
			);
			const statementB = await signEntityStatement(
				{
					iss: anchorB,
					sub: f.ids.verifier,
					iat: 1000,
					exp: 5000,
					jwks: { keys: [f.keys.verifier.publicKey] },
				},
				new SigningEntryFixture(keyB.privateKey),
			);
			const configurationB = await signEntityStatement(
				{
					iss: anchorB,
					sub: anchorB,
					iat: 1000,
					exp: 5000,
					jwks: { keys: [keyB.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${anchorB}/fetch`,
							federation_list_endpoint: `${anchorB}/list`,
						},
					},
				},
				new SigningEntryFixture(keyB.privateKey),
			);
			const chainA = [leafEc, ...original.slice(1)];
			const chainB = [leafEc, statementB, configurationB];
			const localPins = new Map(f.anchors);
			localPins.set(anchorB, { jwks: { keys: [keyB.publicKey] } });
			const walletAcceptedAnchorIds = new Set<string>([anchorB]);
			const sharedPins = new Map([...localPins].filter(([id]) => walletAcceptedAnchorIds.has(id)));
			const emptyPins: typeof sharedPins = new Map();
			t.equal(sharedPins.size, 1);
			t.equal(
				localPins.size,
				2,
				"restricting this request preserves the verifier's other local pins",
			);
			let requests = 0;
			const localOptions = {
				clock: f.clock,
				clockSkewSeconds: 0,
				offline: true,
				httpClient: async () => {
					requests++;
					throw new Error("Supplied direct chains must validate offline");
				},
			};
			for (const chain of [chainA, chainB]) {
				const validated = await validateTrustChain(chain, localPins, {
					...localOptions,
					engine: testEngine,
				});
				t.true(validated.valid, JSON.stringify(validated.errors));
			}

			const signer = new SigningEntryFixture(f.protocol.verifier.privateKey);
			let signatures = 0;
			const countingSigner: KeyringEntry = instrumentSigningEntry(signer, (...args) => {
				signatures++;
				return signer.signJwt(...args);
			});
			const instance = new CredentialVerifierRole({
				trustAnchors: localPins,
				signing: new PurposeBindingsFixture({ authorizationRequestSigner: countingSigner }),
			});
			await instance.initialize(
				fixtureRoleContext(instance, {
					entityId: f.ids.verifier,
					crypto: FixtureCrypto.fromJWK(f.keys.verifier.privateKey),
				}),
			);
			for (const useInstance of [false, true]) {
				for (const scenario of [
					{
						chain: chainA,
						pins: sharedPins,
						accepted: false,
						name: "chain A outside the Wallet's anchors",
					},
					{
						chain: chainB,
						pins: sharedPins,
						accepted: true,
						name: "chain B shared with the Wallet",
					},
					{ chain: chainB, pins: emptyPins, accepted: false, name: "no shared anchor" },
				]) {
					signatures = 0;
					const options = {
						...localOptions,
						trustChain: scenario.chain,
						trustAnchors: scenario.pins,
					};
					if (useInstance && !scenario.pins.size) {
						// Instance methods reject missing anchor configuration synchronously.
						await t.rejects(
							(() => instance.createAuthorizationRequest(f.requestPayload, options))(),
							/Pinned trust anchors are required/,
						);
						t.equal(signatures, 0);
						continue;
					}
					const created = useInstance
						? await instance.createAuthorizationRequest(f.requestPayload, options)
						: await CredentialVerifierRole.createAuthorizationRequest(
								f.ids.verifier,
								f.requestPayload,
								countingSigner,
								{ ...options, engine: testEngine },
							);
					t.equal(
						created.ok,
						scenario.accepted,
						`${useInstance ? "instance" : "static"}: ${scenario.name}: ${JSON.stringify(created)}`,
					);
					t.equal(signatures, scenario.accepted ? 1 : 0);
					if (!created.ok) continue;
					t.deepEqual(decodeProtectedHeader(created.value).trust_chain, chainB);
					// No caller-provided chain or entityChains may replace the embedded evidence.
					const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
						{ client_id: f.requestPayload.client_id, request: created.value },
						sharedPins,
						{ ...localOptions, engine: testEngine },
					);
					t.true(prepared.ok, JSON.stringify(prepared));
					if (!prepared.ok) continue;
					const completed = await CredentialVerifierRole.completeAuthorizationRequest(
						prepared.value,
						created.value,
					);
					t.true(completed.ok, JSON.stringify(completed));
					if (completed.ok) t.equal(completed.value.trustChain.trustAnchorId, anchorB);
				}
			}
			t.equal(requests, 0, "creation and receiver validation use only supplied evidence");
		});
		test("creates chain-carrying requests with contextual policy without weakening chain validation", async (t) => {
			const f = await walletFederation({ policy: { dcql_queries: { essential: true } } });
			const signer = new SigningEntryFixture(f.protocol.verifier.privateKey);
			const options = {
				...f.options,
				trustChain: f.chains.get(f.ids.verifier)!,
				trustAnchors: f.anchors,
			};
			const request = { ...f.requestPayload, client_metadata: { dcql_query: walletQuery } };
			t.true(
				(
					await CredentialVerifierRole.createAuthorizationRequest(f.ids.verifier, request, signer, {
						...options,
					})
				).ok,
			);
			t.false(
				(
					await CredentialVerifierRole.createAuthorizationRequest(
						f.ids.verifier,
						f.requestPayload,
						signer,
						{ ...options },
					)
				).ok,
			);
			t.false(
				(
					await CredentialVerifierRole.createAuthorizationRequest(
						f.ids.verifier,
						{ ...request, client_metadata: { dcql_query: {} } },
						signer,
						{ ...options },
					)
				).ok,
			);
			t.false(
				(
					await CredentialVerifierRole.createAuthorizationRequest(f.ids.verifier, request, signer, {
						...f.options,
						trustChain: options.trustChain,
					})
				).ok,
			);
			t.false(
				(
					await CredentialVerifierRole.createAuthorizationRequest(f.ids.verifier, request, signer, {
						...options,
						trustChain: ["bad"],
					})
				).ok,
			);
			t.false(
				(
					await CredentialVerifierRole.createAuthorizationRequest(
						"http://bad.example",
						request,
						signer,
						{ ...options },
					)
				).ok,
			);
		});
		test("rejects incomplete verifier policy, invalid role metadata, and missing offline evidence during preparation", async (t) => {
			for (const config of [
				{ policy: { required_endpoint: { essential: true } } },
				{ verifierMetadata: { vp_formats_supported: undefined } },
			]) {
				const f = await walletFederation(config);
				t.false(
					(
						await CredentialVerifierRole.prepareAuthorizationRequest(
							{ client_id: f.requestPayload.client_id },
							f.anchors,
							{ ...f.options },
						)
					).ok,
				);
			}
			const f = await walletFederation();
			t.false(
				(
					await CredentialVerifierRole.prepareAuthorizationRequest(
						{ client_id: f.requestPayload.client_id },
						f.anchors,
						{ engine: testEngine, offline: true },
					)
				).ok,
			);
		});
		test("rejects malformed query creation and expiry during query authorization", async (t) => {
			const f = await walletFederation();
			const signer = new SigningEntryFixture(f.protocol.verifier.privateKey);
			for (const change of [
				{ nonce: undefined },
				{ dcql_query: undefined },
				{ scope: "also" },
				{ dcql_query: {} },
			])
				t.false(
					(
						await CredentialVerifierRole.createAuthorizationRequest(
							f.ids.verifier,
							{ ...f.requestPayload, ...change },
							signer,
							{ ...f.options },
						)
					).ok,
				);
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{
					...f.options,
					queryPolicy: () => {
						f.setTime(5000);
						return true;
					},
				},
			);
			if (!prepared.ok) {
				t.true(prepared.ok);
				return;
			}
			const jwt = await token(
				f.requestPayload,
				f.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
			);
			t.false((await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt)).ok);
		});
		test("rejects invalid response parameters before signing and in independently signed requests", async (t) => {
			const f = await walletFederation();
			const signer = new SigningEntryFixture(f.protocol.verifier.privateKey);
			let signatures = 0;
			let requests = 0;
			const countingSigner = instrumentSigningEntry(
				signer,
				(...args: [payload: Uint8Array, header: Readonly<Record<string, unknown>>]) => {
					signatures++;
					return signer.signJwt(...args);
				},
			);
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...f.options },
			);
			t.true(prepared.ok);
			if (!prepared.ok) return;
			const invalid: [Record<string, unknown>, string][] = [];
			for (const field of ["response_uri", "redirect_uri"] as const) {
				for (const suffix of ["#fragment", "#", "?query=value#"]) {
					invalid.push([
						{
							response_uri: undefined,
							response_mode: field === "response_uri" ? "direct_post" : "fragment",
							[field]: `https://verifier.example/path${suffix}`,
						},
						`${field} must not contain a fragment`,
					]);
				}
				for (const userinfo of ["user:secret@", "@", ":@"]) {
					invalid.push([
						{
							response_uri: undefined,
							response_mode: field === "response_uri" ? "direct_post" : "fragment",
							[field]: `https://${userinfo}verifier.example/path`,
						},
						`${field} must be an HTTPS URL`,
					]);
				}
			}
			for (const mode of ["direct_post", "direct_post.jwt"]) {
				invalid.push([
					{ response_mode: mode, response_uri: undefined },
					`${mode} response mode requires response_uri`,
				]);
				for (const uri of ["", "not-a-url", "http://verifier.example/response"])
					invalid.push([
						{ response_mode: mode, response_uri: uri },
						"response_uri must be an HTTPS URL",
					]);
				invalid.push([
					{ response_mode: mode, redirect_uri: `${f.ids.verifier}/done`, response_uri: undefined },
					`${mode} requests cannot include redirect_uri`,
				]);
			}
			for (const mode of ["direct_post", "direct_post.jwt", "fragment", "custom"])
				invalid.push([
					{ response_mode: mode, redirect_uri: `${f.ids.verifier}/done` },
					"response_uri and redirect_uri cannot appear together",
				]);
			invalid.push([
				{ response_mode: "fragment", response_uri: undefined },
				"fragment response mode requires redirect_uri",
			]);
			for (const uri of ["", "not-a-url", "http://verifier.example/done"])
				invalid.push([
					{ response_mode: "fragment", response_uri: undefined, redirect_uri: uri },
					"redirect_uri must be an HTTPS URL",
				]);
			for (const [change, description] of invalid) {
				const payload = { ...f.requestPayload, ...change };
				for (const trustChain of [undefined, ["invalid chain must not be inspected"]]) {
					const created = await CredentialVerifierRole.createAuthorizationRequest(
						f.ids.verifier,
						payload,
						countingSigner,
						{
							...f.options,
							trustChain,
							trustAnchors: f.anchors,
							httpClient: async () => {
								requests++;
								throw new Error("Unexpected discovery");
							},
						},
					);
					t.false(created.ok, description);
					if (!created.ok) {
						t.equal(created.error.code, "invalid_request");
						t.equal(created.error.description, description);
					}
				}
				const jwt = await token(payload, f.protocol.verifier.privateKey, "oauth-authz-req+jwt");
				const checked = await CredentialVerifierRole.completeAuthorizationRequest(
					prepared.value,
					jwt,
				);
				t.false(checked.ok, description);
				if (!checked.ok) {
					t.equal(checked.error.code, "invalid_request");
					t.equal(checked.error.description, description);
				}
			}
			t.equal(signatures, 0, "invalid requests never reach the signer");
			t.equal(requests, 0, "invalid requests never trigger discovery");
		});

		test("response parameter checks preserve supported modes, exact endpoints, and later redirects", async (t) => {
			const f = await walletFederation();
			const signer = new SigningEntryFixture(f.protocol.verifier.privateKey);
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...f.options },
			);
			t.true(prepared.ok);
			if (!prepared.ok) return;
			for (const change of [
				{},
				{ response_mode: "direct_post.jwt" },
				{
					response_mode: "fragment",
					response_uri: undefined,
					redirect_uri: `${f.ids.verifier}/done`,
				},
				{ response_mode: "custom", response_uri: undefined },
				{ response_mode: "custom" },
				{
					response_mode: "custom",
					response_uri: undefined,
					redirect_uri: `${f.ids.verifier}/done`,
				},
			]) {
				const payload = { ...f.requestPayload, ...change };
				const created = await CredentialVerifierRole.createAuthorizationRequest(
					f.ids.verifier,
					payload,
					signer,
					{
						engine: testEngine,
						clock: f.clock,
						httpClient: async () => {
							throw new Error("Unexpected discovery");
						},
					},
				);
				t.true(created.ok, JSON.stringify(change));
				if (!created.ok) continue;
				const checked = await CredentialVerifierRole.completeAuthorizationRequest(
					prepared.value,
					created.value,
				);
				t.true(checked.ok, JSON.stringify(checked));
				if (!checked.ok) continue;
				t.equal(checked.value.request.response_uri, payload.response_uri);
				t.equal(checked.value.request.redirect_uri, payload.redirect_uri);
				if (payload.response_mode.startsWith("direct_post")) {
					t.true(
						CredentialVerifierRole.validateResponseRedirect(checked.value, `${f.ids.verifier}/done`)
							.ok,
					);
					t.false(
						CredentialVerifierRole.validateResponseRedirect(
							checked.value,
							`${f.ids.verifier}/done/`,
						).ok,
					);
				}
			}
			for (const change of [
				{ response_uri: `${f.ids.verifier}/response/` },
				{
					response_mode: "fragment",
					response_uri: undefined,
					redirect_uri: `${f.ids.verifier}/done/`,
				},
			]) {
				const created = await CredentialVerifierRole.createAuthorizationRequest(
					f.ids.verifier,
					{ ...f.requestPayload, ...change },
					signer,
					{ ...f.options },
				);
				t.true(created.ok, "creation validates syntax without claiming endpoint authorization");
				if (!created.ok) continue;
				const checked = await CredentialVerifierRole.completeAuthorizationRequest(
					prepared.value,
					created.value,
				);
				t.false(checked.ok, "receiving wallet enforces the exact registered endpoint");
				if (!checked.ok) t.true(checked.error.description.includes("Endpoint is not registered"));
			}
		});

		test("preserves Request Object hashes and registered post-submission fragments", async (t) => {
			const requestUri = "https://verifier.example/request#content-hash";
			const redirectUri = "https://verifier.example/done#session";
			for (const responseUri of [
				"HTTPS://verifier.example/response",
				"https://verifier.example/@response%23part?email=a@b",
			]) {
				const f = await walletFederation({
					verifierMetadata: {
						request_uris: [requestUri],
						response_uris: [responseUri],
						redirect_uris: [redirectUri],
					},
				});
				const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
					{ client_id: f.requestPayload.client_id, request_uri: requestUri },
					f.anchors,
					{ ...f.options },
				);
				t.true(prepared.ok, JSON.stringify(prepared));
				if (!prepared.ok) continue;
				t.equal(prepared.value.requestUri, requestUri);
				const created = await CredentialVerifierRole.createAuthorizationRequest(
					f.ids.verifier,
					{ ...f.requestPayload, response_uri: responseUri },
					new SigningEntryFixture(f.protocol.verifier.privateKey),
					{ ...f.options },
				);
				t.true(created.ok);
				if (!created.ok) continue;
				const checked = await CredentialVerifierRole.completeAuthorizationRequest(
					prepared.value,
					created.value,
				);
				t.true(checked.ok, JSON.stringify(checked));
				if (!checked.ok) continue;
				t.equal(checked.value.request.response_uri, responseUri);
				t.true(CredentialVerifierRole.validateResponseRedirect(checked.value, redirectUri).ok);
				t.false(
					CredentialVerifierRole.validateResponseRedirect(checked.value, `${redirectUri}-other`).ok,
				);
				const jwt = await token(
					{
						...f.requestPayload,
						response_mode: "fragment",
						response_uri: undefined,
						redirect_uri: redirectUri,
					},
					f.protocol.verifier.privateKey,
					"oauth-authz-req+jwt",
				);
				const invalid = await CredentialVerifierRole.completeAuthorizationRequest(
					prepared.value,
					jwt,
				);
				t.false(
					invalid.ok,
					"registration for a later redirect does not authorize a request fragment",
				);
				if (!invalid.ok)
					t.equal(invalid.error.description, "redirect_uri must not contain a fragment");
			}
		});

		test("validates endpoint URLs in effective superior metadata", async (t) => {
			for (const metadata of [
				{ response_uris: ["https://verifier.example/response#fragment"] },
				{ response_uris: ["https://verifier.example/response#"] },
				{ request_uris: ["https://@verifier.example/request"] },
				{ redirect_uris: ["https://user:secret@verifier.example/done"] },
			]) {
				const f = await walletFederation({ verifierOverride: metadata });
				const result = await CredentialVerifierRole.prepareAuthorizationRequest(
					{ client_id: f.requestPayload.client_id },
					f.anchors,
					{ ...f.options },
				);
				t.false(result.ok, "superior overrides receive endpoint validation");
				if (!result.ok) {
					t.equal(result.error.code, "ERR_TRUST_CHAIN_INVALID");
					t.true(result.error.description.includes(Object.keys(metadata)[0]!));
					t.true(/fragment|userinfo/.test(result.error.description));
					t.false(result.error.description.includes("secret"));
				}
			}
		});

		test("creates Request Objects and verifies supplied chains entirely offline", async (t) => {
			const f = await walletFederation();
			const created = await CredentialVerifierRole.createAuthorizationRequest(
				f.ids.verifier,
				f.requestPayload,
				new SigningEntryFixture(f.protocol.verifier.privateKey),
				{
					engine: testEngine,
					clock: f.clock,
					trustChain: f.chains.get(f.ids.verifier),
					trustAnchors: f.anchors,
					offline: true,
				},
			);
			t.true(created.ok, JSON.stringify(created));
			if (!created.ok) return;
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id, request: created.value },
				f.anchors,
				{ engine: testEngine, clock: f.clock, offline: true },
			);
			t.true(prepared.ok, JSON.stringify(prepared));
			if (!prepared.ok) return;
			t.true(
				(await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, created.value))
					.ok,
			);
			t.false(
				(
					await CredentialVerifierRole.completeAuthorizationRequest(
						prepared.value,
						`${created.value}x`,
					)
				).ok,
			);
			t.equal(f.requests.length, 0);
		});
		test("supports dynamic wallet audience, fragment delivery, scope mapping, and query policy", async (t) => {
			const f = await walletFederation();
			const payload = {
				...f.requestPayload,
				response_mode: "fragment",
				redirect_uri: `${f.ids.verifier}/done`,
				response_uri: undefined,
				aud: "https://wallet.example",
				scope: "identity_scope",
				dcql_query: undefined,
			};
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{
					...f.options,
					walletIssuer: "https://wallet.example",
					queryPolicy: ({ queries }) => queries[0]?.credentials[0]?.id === "identity",
				},
			);
			if (!prepared.ok) {
				t.true(prepared.ok);
				return;
			}
			const jwt = await token(payload, f.protocol.verifier.privateKey, "oauth-authz-req+jwt");
			t.false(
				(await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt)).ok,
				"Scope requires the application's mapping",
			);
			t.true(
				(
					await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt, {
						scopeQuery: walletQuery,
					})
				).ok,
			);
			const invalid = await token(
				{ ...payload, redirect_uri: undefined },
				f.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
			);
			t.false(
				(
					await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, invalid, {
						scopeQuery: walletQuery,
					})
				).ok,
			);
		});
		test("verifies transaction-data callbacks and rejects unbound or malformed values", async (t) => {
			const f = await walletFederation();
			const { base64url } = await import("jose");
			let calls = 0;
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{
					...f.options,
					verifyTransactionData: ({ data }) => {
						calls++;
						return data[0]?.type === "payment";
					},
				},
			);
			if (!prepared.ok) {
				t.true(prepared.ok);
				return;
			}
			for (const [data, valid] of [
				[{ type: "payment", credential_ids: ["identity"] }, true],
				[{ type: "unsupported", credential_ids: ["identity"] }, false],
				[{ type: "payment", credential_ids: ["missing"] }, false],
			] as const) {
				const jwt = await token(
					{ ...f.requestPayload, transaction_data: [base64url.encode(JSON.stringify(data))] },
					f.protocol.verifier.privateKey,
					"oauth-authz-req+jwt",
				);
				t.equal(
					(await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt)).ok,
					valid,
				);
			}
			for (const data of [[42], ["invalid-json"], []]) {
				const jwt = await token(
					{ ...f.requestPayload, transaction_data: data },
					f.protocol.verifier.privateKey,
					"oauth-authz-req+jwt",
				);
				t.false(
					(await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt)).ok,
				);
			}
			t.equal(calls, 2, "Malformed or unbound data does not reach the verifier");
		});
		test("rejects altered expected nonce, invalid policy input, and expired response redirect evidence", async (t) => {
			const f = await walletFederation();
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...f.options, walletNonce: "expected" },
			);
			if (!prepared.ok) {
				t.true(prepared.ok);
				return;
			}
			const jwt = await token(
				{ ...f.requestPayload, wallet_nonce: "expected" },
				f.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
			);
			t.false(
				(
					await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt, {
						walletNonce: "changed",
					})
				).ok,
			);
			const result = await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt);
			t.true(result.ok);
			if (!result.ok) return;
			(result.value.verifierMetadata.redirect_uris as string[]).push("https://evil.example");
			t.false(
				CredentialVerifierRole.validateResponseRedirect(result.value, "https://evil.example").ok,
				"Returned data cannot change stored endpoint authority",
			);
			t.false(
				CredentialVerifierRole.validateResponseRedirect(
					{ ...result.value },
					`${f.ids.verifier}/done`,
				).ok,
			);
			f.setTime(5000);
			t.false(
				CredentialVerifierRole.validateResponseRedirect(result.value, `${f.ids.verifier}/done`).ok,
			);
		});
		test("prepares an endpoint and verifies a signed request without request metadata keys", async (t) => {
			const f = await walletFederation();
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{
					client_id: f.requestPayload.client_id,
					request_uri: `${f.ids.verifier}/request`,
					request_uri_method: "post",
				},
				f.anchors,
				{ ...f.options },
			);
			t.true(prepared.ok, JSON.stringify(prepared));
			if (!prepared.ok) return;
			const jwt = await token(
				{
					...f.requestPayload,
					iss: "ignored-issuer",
					wallet_nonce: "sent-nonce",
					client_metadata: { jwks: { keys: [f.keys.verifier.publicKey] } },
				},
				f.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
			);
			const checked = await CredentialVerifierRole.completeAuthorizationRequest(
				prepared.value,
				jwt,
				{ walletNonce: "sent-nonce" },
			);
			t.true(checked.ok, JSON.stringify(checked));
			if (checked.ok) {
				t.deepEqual(checked.value.effectiveQueries, [walletQuery]);
				t.notOk(checked.value.request.client_metadata);
				t.true(
					CredentialVerifierRole.validateResponseRedirect(checked.value, `${f.ids.verifier}/done`)
						.ok,
				);
				t.false(
					CredentialVerifierRole.validateResponseRedirect(checked.value, "https://evil.example").ok,
				);
			}
		});
		test("rejects unregistered endpoints before retrieval and malformed delivery", async (t) => {
			const f = await walletFederation();
			for (const input of [
				{ client_id: "unsupported:value" },
				{ client_id: f.requestPayload.client_id, request_uri: "https://evil.example/request" },
				{ client_id: f.requestPayload.client_id, request_uri_method: "post" as const },
				{
					client_id: f.requestPayload.client_id,
					request: "bad",
					request_uri: `${f.ids.verifier}/request`,
				},
			])
				t.false(
					(
						await CredentialVerifierRole.prepareAuthorizationRequest(input, f.anchors, {
							...f.options,
						})
					).ok,
				);
			t.equal(f.requests.length, 0);
		});
		test("rejects Request Object type, key, audience, nonce, client, and endpoint substitution", async (t) => {
			const f = await walletFederation();
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...f.options, walletNonce: "expected" },
			);
			if (!prepared.ok) {
				t.true(prepared.ok);
				return;
			}
			for (const change of [
				{ client_id: `openid_federation:${f.ids.issuer}` },
				{ aud: f.ids.server },
				{ response_uri: "https://evil.example" },
				{ redirect_uri: `${f.ids.verifier}/done` },
				{ nonce: undefined },
				{ wallet_nonce: "wrong" },
				{ transaction_data: ["bad"] },
			]) {
				const jwt = await token(
					{ ...f.requestPayload, wallet_nonce: "expected", ...change },
					f.protocol.verifier.privateKey,
					"oauth-authz-req+jwt",
				);
				t.false(
					(await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt)).ok,
					JSON.stringify(change),
				);
			}
			for (const [key, typ] of [
				[f.keys.verifier.privateKey, "oauth-authz-req+jwt"],
				[f.protocol.verifier.privateKey, "entity-statement+jwt"],
			] as const)
				t.false(
					(
						await CredentialVerifierRole.completeAuthorizationRequest(
							prepared.value,
							await token({ ...f.requestPayload, wallet_nonce: "expected" }, key, typ),
						)
					).ok,
				);
		});
		test("applies contextual DCQL policy only after signature verification", async (t) => {
			const f = await walletFederation({ policy: { dcql_queries: { essential: true } } });
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...f.options },
			);
			t.true(prepared.ok, JSON.stringify(prepared));
			if (!prepared.ok) return;
			const missing = await token(
				f.requestPayload,
				f.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
			);
			t.false(
				(await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, missing)).ok,
			);
			const jwt = await token(
				{
					...f.requestPayload,
					client_metadata: { dcql_query: walletQuery, jwks: { keys: [f.keys.verifier.publicKey] } },
				},
				f.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
			);
			const checked = await CredentialVerifierRole.completeAuthorizationRequest(
				prepared.value,
				jwt,
			);
			t.true(checked.ok, JSON.stringify(checked));
			if (checked.ok) t.deepEqual(checked.value.effectiveQueries, [walletQuery]);
		});
		// Verify both surfaces exposed to the host: its policy callback and the eventual receipt.
		test("superior overrides remove request query lists from callbacks and results", async (t) => {
			const f = await walletFederation({ verifierOverride: { dcql_queries: [walletQuery] } });
			const conflicting = [
				{
					credentials: [
						{
							id: "medical",
							format: "dc+sd-jwt",
							meta: { vct_values: ["https://example.com/medical"] },
						},
					],
				},
			];
			let calls = 0;
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{
					...f.options,
					queryPolicy: ({ request, queries }) => {
						calls++;
						for (const field of ["dcql_query", "dcql_queries", "scope", "client_metadata"])
							t.false(Object.hasOwn(request, field), `callback omits ${field}`);
						t.deepEqual(queries, [walletQuery]);
						t.equal(request.example_extension, "retained");
						return true;
					},
				},
			);
			t.true(prepared.ok);
			if (!prepared.ok) return;
			for (const scoped of [false, true]) {
				for (const plural of [conflicting, "not-a-query-list", null, []]) {
					const jwt = await token(
						{
							...f.requestPayload,
							...(scoped ? { dcql_query: undefined, scope: "overridden_scope" } : {}),
							dcql_queries: plural,
							example_extension: "retained",
							client_metadata: { dcql_queries: conflicting },
						},
						f.protocol.verifier.privateKey,
						"oauth-authz-req+jwt",
					);
					const checked = await CredentialVerifierRole.completeAuthorizationRequest(
						prepared.value,
						jwt,
					);
					t.true(checked.ok, JSON.stringify(checked));
					if (!checked.ok) continue;
					t.equal(checked.value.querySource, "superior_metadata");
					t.deepEqual(checked.value.activeQueries, [walletQuery]);
					t.deepEqual(checked.value.authorizedScenarios, [walletQuery]);
					t.deepEqual(checked.value.effectiveQueries, [walletQuery]);
					for (const field of ["dcql_query", "dcql_queries", "scope", "client_metadata"])
						t.false(Object.hasOwn(checked.value.request, field), `result omits ${field}`);
					t.equal(checked.value.request.example_extension, "retained");
				}
			}
			t.equal(calls, 8);
		});
		test("request query lists stay uninterpreted without a superior override", async (t) => {
			const conflicting = [
				{
					credentials: [
						{
							id: "medical",
							format: "dc+sd-jwt",
							meta: { vct_values: ["https://example.com/medical"] },
						},
					],
				},
			];
			for (const source of ["request", "verifier_metadata", "metadata_policy"] as const) {
				const f = await walletFederation(
					source === "request"
						? {}
						: source === "verifier_metadata"
							? { verifierMetadata: { dcql_queries: [walletQuery] } }
							: { policy: { dcql_queries: { value: [walletQuery] } } },
				);
				for (const plural of [conflicting, "not-a-query-list", null, []]) {
					let calls = 0;
					const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
						{ client_id: f.requestPayload.client_id },
						f.anchors,
						{
							...f.options,
							queryPolicy: ({ request, queries }) => {
								calls++;
								t.deepEqual(request.dcql_queries, plural);
								t.deepEqual(request.dcql_query, walletQuery);
								t.deepEqual(queries, [walletQuery]);
								return true;
							},
						},
					);
					t.true(prepared.ok);
					if (!prepared.ok) continue;
					const jwt = await token(
						{ ...f.requestPayload, dcql_queries: plural },
						f.protocol.verifier.privateKey,
						"oauth-authz-req+jwt",
					);
					const checked = await CredentialVerifierRole.completeAuthorizationRequest(
						prepared.value,
						jwt,
					);
					t.true(checked.ok, JSON.stringify(checked));
					if (!checked.ok) continue;
					t.equal(checked.value.querySource, source);
					t.deepEqual(checked.value.effectiveQueries, [walletQuery]);
					t.deepEqual(checked.value.request.dcql_queries, plural);
					t.deepEqual(checked.value.request.dcql_query, walletQuery);
					t.equal(calls, 1);
				}
			}
		});
		test("a plural query list cannot replace dcql_query or scope", async (t) => {
			for (const override of [false, true]) {
				const f = await walletFederation(
					override ? { verifierOverride: { dcql_queries: [walletQuery] } } : {},
				);
				let calls = 0;
				const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
					{ client_id: f.requestPayload.client_id },
					f.anchors,
					{
						...f.options,
						queryPolicy: () => {
							calls++;
							return true;
						},
					},
				);
				t.true(prepared.ok);
				if (!prepared.ok) continue;
				const jwt = await token(
					{ ...f.requestPayload, dcql_query: undefined, dcql_queries: [walletQuery] },
					f.protocol.verifier.privateKey,
					"oauth-authz-req+jwt",
				);
				const checked = await CredentialVerifierRole.completeAuthorizationRequest(
					prepared.value,
					jwt,
				);
				t.false(checked.ok);
				if (!checked.ok)
					t.equal(checked.error.description, "Exactly one DCQL query or scope is required");
				t.equal(calls, 0);
			}
		});
		test("superior DCQL metadata overrides even malformed request queries", async (t) => {
			const f = await walletFederation({ verifierOverride: { dcql_queries: [walletQuery] } });
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...f.options },
			);
			if (!prepared.ok) {
				t.true(prepared.ok, JSON.stringify(prepared));
				return;
			}
			const checked = await CredentialVerifierRole.completeAuthorizationRequest(
				prepared.value,
				await token(
					{ ...f.requestPayload, dcql_query: "ignored", client_metadata: { dcql_query: false } },
					f.protocol.verifier.privateKey,
					"oauth-authz-req+jwt",
				),
			);
			t.true(checked.ok, JSON.stringify(checked));
			if (checked.ok) t.deepEqual(checked.value.effectiveQueries, [walletQuery]);
		});
		test("superior query overrides do not require a scope mapping and cannot fall back after policy removal", async (t) => {
			const f = await walletFederation({
				verifierOverride: { dcql_queries: [walletQuery] },
				policy: { dcql_queries: { discard: true } },
			});
			const options = {
				...f.options,
				customPolicyOperators: [
					{
						name: "discard",
						order: 100,
						action: "modify" as const,
						apply: () => ({ ok: true as const, value: undefined, removed: true }),
						merge: (_existing: unknown, value: unknown) => ({ ok: true as const, value }),
						canCombineWith: () => true,
					},
				],
			};
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...options },
			);
			t.true(prepared.ok, JSON.stringify(prepared));
			if (prepared.ok) {
				const checked = await CredentialVerifierRole.completeAuthorizationRequest(
					prepared.value,
					await token(
						{ ...f.requestPayload, dcql_queries: [walletQuery] },
						f.protocol.verifier.privateKey,
						"oauth-authz-req+jwt",
					),
				);
				t.false(checked.ok);
				if (!checked.ok)
					t.equal(
						checked.error.description,
						"Superior DCQL metadata did not produce an effective query",
					);
			}
			const retained = await walletFederation({
				verifierOverride: { dcql_queries: [walletQuery] },
			});
			const withOverride = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: retained.requestPayload.client_id },
				retained.anchors,
				{ ...retained.options },
			);
			t.true(withOverride.ok);
			if (!withOverride.ok) return;
			const scoped = await token(
				{ ...retained.requestPayload, dcql_query: undefined, scope: "ignored_scope" },
				retained.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
			);
			const checked = await CredentialVerifierRole.completeAuthorizationRequest(
				withOverride.value,
				scoped,
			);
			t.true(checked.ok, JSON.stringify(checked));
			if (checked.ok) {
				t.deepEqual(checked.value.effectiveQueries, [walletQuery]);
				t.strictEqual(checked.value.request.scope, undefined);
			}
		});
		test("rejects fabricated or expired preparation and a failing framework query policy", async (t) => {
			const f = await walletFederation();
			t.false(
				(
					await CredentialVerifierRole.completeAuthorizationRequest(
						{} as PreparedAuthorizationRequest,
						"anything",
					)
				).ok,
			);
			const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
				{ client_id: f.requestPayload.client_id },
				f.anchors,
				{ ...f.options, queryPolicy: () => false },
			);
			if (!prepared.ok) {
				t.true(prepared.ok);
				return;
			}
			const jwt = await token(
				f.requestPayload,
				f.protocol.verifier.privateKey,
				"oauth-authz-req+jwt",
			);
			t.false((await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt)).ok);
			f.setTime(5000);
			t.false((await CredentialVerifierRole.completeAuthorizationRequest(prepared.value, jwt)).ok);
		});
	});
};
