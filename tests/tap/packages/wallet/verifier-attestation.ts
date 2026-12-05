import { decodeCompactJws } from "@oidfed/crypto";
import type QUnit from "qunit";
import {
	decodeEntityStatement,
	entityId,
	type Result,
	signEntityStatement,
} from "../../../../packages/core/src/index.js";
import {
	type AuthorizationRequestOptions,
	CredentialVerifierInstance,
	combineDcApiSignatures,
	CredentialVerifierProviderRole as Provider,
	CredentialVerifierRole as Verifier,
	type VerifierAttestationParams,
	WalletInstance,
} from "../../../../packages/wallet/src/index.js";
import { trustedPath } from "../../../../packages/wallet/src/trust.js";
import { generateSigningKey, SigningEntryFixture } from "../../fixtures/software-crypto.js";
import { atomicCache } from "../../fixtures/status-cache.js";
import { walletFederation, walletQuery } from "../../fixtures/wallet.js";

function value<T>(result: Result<T>) {
	if (!result.ok) throw new Error(result.error.description);
	return result.value;
}

/** Build independent verifier, terminal and provider signing identities so the tests can vary one trust relationship at a time. */
async function setup(self = false, authorized = true, publishVerifierKey = false) {
	const f = await walletFederation({
		verifierProvider: self ? "self" : "delegated",
		...(!publishVerifierKey && { verifierMetadata: { jwks: undefined } }),
		...(authorized && !self
			? { verifierOverride: { credential_verifier_providers: ["https://provider.example"] } }
			: {}),
	});
	const provider = self ? f.ids.verifier : f.ids.provider;
	const instance = new SigningEntryFixture(f.protocol.issuer.privateKey);
	const issuer = new SigningEntryFixture(f.protocol.provider.privateKey);
	const params = { sub: f.ids.verifier, exp: 1800, cnf: { jwk: f.protocol.issuer.publicKey } };
	const client = `verifier_attestation:${f.ids.verifier}`;
	const issue = (extra: Partial<VerifierAttestationParams> = {}) =>
		Provider.createVerifierAttestation(provider, { ...params, ...extra }, issuer, f.anchors, {
			...f.options,
			offline: true,
			trustChain: f.chains.get(provider)!,
		});
	const config = { ...f.options, trustAnchors: f.anchors, offline: true };
	const terminal = new CredentialVerifierInstance(config);
	const sign = (attestation: string, request = {}) =>
		terminal.createAttestedAuthorizationRequest(
			{
				verifierId: f.ids.verifier,
				request: { ...f.requestPayload, ...request },
				verifierAttestation: attestation,
				instanceSigner: instance,
			},
			{ trustChain: f.chains.get(f.ids.verifier)! },
		);
	const validate = async (
		jwt: string,
		{ engine = config.engine, ...options }: Partial<AuthorizationRequestOptions> = {},
	) => {
		const wallet = new WalletInstance({ ...config, engine });
		const prepared = await wallet.prepareAuthorizationRequest(
			{ client_id: client, request: jwt },
			{ entityChains: new Map(), ...options },
		);
		return prepared.ok ? wallet.completeAuthorizationRequest(prepared.value, jwt) : prepared;
	};
	return { f, provider, issuer, params, client, instance, issue, sign, validate };
}

/** Publish an alternate authority path for one role using the same subject configuration. */
async function secondPath(
	f: Awaited<ReturnType<typeof walletFederation>>,
	role: "provider" | "verifier",
	metadata: Record<string, unknown>,
	alternateFirst: boolean,
	expiresAt?: number,
) {
	const anchor = entityId("https://second-anchor.example");
	const keys = await generateSigningKey();
	const signer = new SigningEntryFixture(keys.privateKey);
	const [leaf, statement] = f.chains.get(f.ids[role])!;
	const hints = [f.ids.anchor, anchor];
	if (alternateFirst) hints.reverse();
	const configuration = await signEntityStatement(
		{ ...value(decodeEntityStatement(leaf!)).payload, authority_hints: hints },
		new SigningEntryFixture(f.keys[role].privateKey),
	);
	const subordinate = await signEntityStatement(
		{
			...value(decodeEntityStatement(statement!)).payload,
			iss: anchor,
			metadata,
			...(expiresAt !== undefined && { exp: expiresAt }),
		},
		signer,
	);
	const root = await signEntityStatement(
		{
			iss: anchor,
			sub: anchor,
			iat: 1000,
			exp: 5000,
			jwks: { keys: [keys.publicKey] },
			metadata: {
				federation_entity: {
					federation_fetch_endpoint: `${anchor}/fetch`,
					federation_list_endpoint: `${anchor}/list`,
				},
			},
		},
		signer,
	);
	for (const [uri, jwt] of [
		[`${f.ids[role]}/.well-known/openid-federation`, configuration],
		[`${anchor}/.well-known/openid-federation`, root],
		[`${anchor}/fetch?sub=${encodeURIComponent(f.ids[role])}`, subordinate],
	] as const)
		f.routes.set(
			uri,
			() => new Response(jwt, { headers: { "content-type": "application/entity-statement+jwt" } }),
		);
	return {
		anchors: new Map(f.anchors).set(anchor, { jwks: { keys: [keys.publicKey] } }),
		anchor,
		chain: [configuration, subordinate, root],
	};
}

function signStatus(
	signer: SigningEntryFixture,
	uri: string,
	list: string,
	kid?: string,
	iss?: string,
) {
	return signer.signJwt(
		new TextEncoder().encode(
			JSON.stringify({
				sub: uri,
				iss,
				iat: 1500,
				exp: 1700,
				status_list: { bits: 1, lst: list },
			}),
		),
		{ typ: "statuslist+jwt", alg: "ES256", ...(kid ? { kid } : {}) },
	);
}

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("Wallet verifier instances", () => {
		// Multiple signatures share a payload. Exercise signer selection and platform-origin binding independently.
		test("validates the selected DC API signer and binds the response to the platform origin", async (t) => {
			const { f, provider, issuer, instance, params, client } = await setup(false, true, true);
			const options = { ...f.options, trustAnchors: f.anchors, offline: true };
			const wallet = new WalletInstance(options);
			const otherWallet = new WalletInstance(options);
			const origin = "https://reader.example";
			const { response_uri, ...base } = f.requestPayload;
			const request = { ...base, response_mode: "dc_api", expected_origins: [origin] };
			const jwt = value(
				await Provider.createVerifierAttestation(provider, params, issuer, f.anchors, {
					...options,
					includeTrustChain: false,
				}),
			);
			t.false(Object.hasOwn(decodeCompactJws(jwt).header, "trust_chain"));
			const terminal = new CredentialVerifierInstance(options);
			const signature = value(
				await terminal.createDcApiSignature({
					verifierId: f.ids.verifier,
					request,
					verifierAttestation: jwt,
					instanceSigner: instance,
				}),
			);
			const verify = (data: typeof signature, signatureIndex = 0, platform = origin) =>
				wallet.verifyDcApiRequest(
					{ protocol: "openid4vp-v1-multisigned", data, signatureIndex },
					platform,
					options,
				);
			const organization = value(
				await Verifier.createDcApiSignature(
					f.ids.verifier,
					request,
					new SigningEntryFixture(f.protocol.verifier.privateKey),
					options,
				),
			);
			const combined = value(combineDcApiSignatures(organization, signature));
			t.equal(value(await verify(combined, 0)).clientId, base.client_id);
			const broken = {
				...combined,
				signatures: [
					{ ...organization.signatures[0]!, signature: "invalid" },
					signature.signatures[0]!,
				],
			};
			t.false((await verify(broken, 0)).ok);
			t.true((await verify(broken, 1)).ok);
			const checked = value(await verify(combined, 1));
			t.equal(checked.clientId, client);
			t.equal(checked.signatureIndex, 1);
			t.equal(checked.responseAudience, `origin:${origin}`);
			t.deepEqual(checked.result.activeQueries, [walletQuery]);
			t.false((await verify(combined, 1, "https://another.example")).ok);
			t.false((await verify(combined, 2)).ok);
			t.false(
				(
					await verify({
						...signature,
						signatures: [{ ...signature.signatures[0]!, header: { client_id: client } }],
					})
				).ok,
			);
			t.false(combineDcApiSignatures(signature, { ...signature, payload: "different" }).ok);
			const terminalRequest = value(
				await terminal.createAttestedAuthorizationRequest({
					verifierId: f.ids.verifier,
					request,
					verifierAttestation: jwt,
					instanceSigner: instance,
				}),
			);
			const compact = {
				protocol: "openid4vp-v1-signed" as const,
				data: { request: terminalRequest },
			};
			t.true((await wallet.verifyDcApiRequest(compact, origin, options)).ok);
			t.false((await wallet.verifyDcApiRequest(compact, "https://another.example", options)).ok);
			const prepared = value(
				await wallet.prepareAuthorizationRequest(
					{ client_id: client, request: terminalRequest },
					options,
				),
			);
			t.false((await otherWallet.completeAuthorizationRequest(prepared, terminalRequest)).ok);
			t.false(otherWallet.validateResponseRedirect(checked.result, response_uri).ok);
			t.deepEqual(f.requests, []);
			// Sign independently so creation defaults cannot mask receiver-side audience failures.
			const terminalHeader = decodeCompactJws(terminalRequest).header;
			const multiPart = signature.signatures[0]!;
			const multiJwt = decodeCompactJws(
				[multiPart.protected, signature.payload, multiPart.signature].join("."),
			);
			const dynamic = "https://wallet.example";
			for (const aud of [
				undefined,
				"https://self-issued.me/v2",
				dynamic,
				"https://other.example",
			]) {
				const encode = (payload: Record<string, unknown>) =>
					new TextEncoder().encode(JSON.stringify({ ...payload, aud }));
				const single = await instance.signJwt(
					encode(decodeCompactJws(terminalRequest).payload),
					terminalHeader,
				);
				const multi = await instance.signJwt(encode(multiJwt.payload), multiJwt.header);
				const [protectedHeader, payload, signatureBytes] = multi.split(".") as [
					string,
					string,
					string,
				];
				const inputs = [
					{ ...compact, data: { request: single } },
					{
						protocol: "openid4vp-v1-multisigned" as const,
						signatureIndex: 0,
						data: {
							payload,
							signatures: [{ protected: protectedHeader, signature: signatureBytes }],
						},
					},
				];
				for (const input of inputs) {
					t.equal(
						(await wallet.verifyDcApiRequest(input, origin, options)).ok,
						aud === "https://self-issued.me/v2",
					);
					t.equal(
						(await wallet.verifyDcApiRequest(input, origin, { ...options, walletIssuer: dynamic }))
							.ok,
						aud === dynamic,
					);
				}
			}
			const swapped = {
				...combined,
				signatures: [
					{ ...organization.signatures[0]!, protected: signature.signatures[0]!.protected },
				],
			};
			t.false((await verify(swapped)).ok, "each signature authenticates its own signer evidence");
			const [protectedHeader, payload, signatureBytes] = terminalRequest.split(".");
			t.false(
				(
					await verify({
						payload: payload!,
						signatures: [{ protected: protectedHeader!, signature: signatureBytes! }],
					})
				).ok,
				"client_id in a general JWS payload",
			);
			const encryptedRequest = value(
				await terminal.createAttestedAuthorizationRequest({
					verifierId: f.ids.verifier,
					request: { ...request, response_mode: "dc_api.jwt" },
					verifierAttestation: jwt,
					instanceSigner: instance,
				}),
			);
			const discovered = await wallet.verifyDcApiRequest(
				{ protocol: "openid4vp-v1-signed", data: { request: encryptedRequest } },
				origin,
				{ ...options, offline: false, entityChains: new Map() },
			);
			t.true(discovered.ok, JSON.stringify(discovered));
			t.true(
				f.requests.some((uri) => uri.startsWith(`${provider}/`)),
				"the omitted provider chain was discovered online",
			);
		});
		test("profile claims survive issuance and are available to wallet policy after authentication", async (t) => {
			const { issue, sign, validate, issuer, params, provider } = await setup();
			const extension = { example_assurance: { level: "reviewed" } };
			const issued = value(await issue({ additionalClaims: extension }));
			t.deepEqual(decodeCompactJws(issued).payload.example_assurance, extension.example_assurance);
			const { header, payload } = decodeCompactJws(issued);
			// A peer can define a claim without using our issuance options.
			const peer = await issuer.signJwt(
				new TextEncoder().encode(
					JSON.stringify({
						...payload,
						example_region: "north",
					}),
				),
				header,
			);
			const jwt = value(await sign(peer));
			const result = await validate(jwt, {
				queryPolicy: ({ verifierAttestation }) =>
					verifierAttestation?.provider.entityId === provider &&
					verifierAttestation.claims.example_region === "north",
			});
			t.deepEqual(
				value(result).verifierAttestation?.claims.example_assurance,
				extension.example_assurance,
			);
			t.false(
				(
					await validate(jwt, {
						queryPolicy: ({ verifierAttestation }) =>
							verifierAttestation?.claims.example_region === "south",
					})
				).ok,
			);
			for (const key of ["iss", "sub", "cnf", "exp", "status", "dcql_queries", "redirect_uris"]) {
				t.false((await issue({ additionalClaims: { [key]: "replacement" } })).ok, key);
			}
			t.false((await issue({ ...params, ...extension })).ok, "unknown issuance option");
		});
		test("two independent chains authorize delegated and self-issued attestations offline", async (t) => {
			for (const self of [false, true]) {
				const { f, provider, issue, sign, validate, client } = await setup(self);
				const attestation = value(
					await issue({ iat: 1499, nbf: 1500, dcql_queries: [walletQuery] }),
				);
				const request = value(
					await sign(attestation, {
						client_metadata: { redirect_uris: ["https://wrong.example"] },
					}),
				);
				t.strictEqual(decodeCompactJws(request).header.jwt, attestation);
				const result = value(await validate(request));
				t.equal(result.verifierAttestation?.provider.entityId, provider);
				t.equal(result.trustChain.entityId, f.ids.verifier);
				t.equal(result.request.client_id, client);
				t.strictEqual(result.request.client_metadata, undefined);
				t.true(Verifier.validateResponseRedirect(result, `${f.ids.verifier}/done`).ok);
				f.setTime(1800);
				t.false(Verifier.validateResponseRedirect(result, `${f.ids.verifier}/done`).ok);
				t.deepEqual(f.requests, []);
			}
		});
		test("refuses unauthorized providers on both sides and checks the instance signer", async (t) => {
			const { f, provider, issue, sign, validate, issuer, params } = await setup(false, false);
			t.false((await issue()).ok);
			const jwt = await issuer.signJwt(
				new TextEncoder().encode(JSON.stringify({ iss: provider, ...params })),
				{ typ: "verifier-attestation+jwt", alg: "ES256", trust_chain: f.chains.get(provider) },
			);
			t.false((await validate(value(await sign(jwt)))).ok);
			t.false(
				(
					await Verifier.createAttestedAuthorizationRequest(
						f.ids.verifier,
						f.requestPayload,
						jwt,
						issuer,
						f.options,
					)
				).ok,
			);
		});
		test("enforces instance query and redirect limits, including direct-post continuation", async (t) => {
			const { f, issue, sign, validate } = await setup();
			const denied = value(
				await issue({
					dcql_queries: [{ credentials: [{ ...walletQuery.credentials[0]!, id: "other" }] }],
				}),
			);
			t.false((await validate(value(await sign(denied)))).ok);
			const narrow = value(await issue({ redirect_uris: ["https://verifier.example/other"] }));
			for (const response_mode of ["direct_post", "direct_post.jwt"]) {
				const denied = await validate(value(await sign(narrow, { response_mode })));
				t.propContains(denied, {
					ok: false,
					error: { description: "Redirect is outside the Verifier Attestation constraints" },
				});
			}
			const permitted = value(await issue({ redirect_uris: [f.requestPayload.response_uri] }));
			const checked = value(await validate(value(await sign(permitted))));
			t.false(Verifier.validateResponseRedirect(checked, `${f.ids.verifier}/done`).ok);
			t.false(Verifier.validateResponseRedirect(checked, `${f.ids.verifier}/other`).ok);
			t.false(
				(
					await validate(
						value(
							await sign(narrow, {
								response_mode: "fragment",
								response_uri: undefined,
								redirect_uri: `${f.ids.verifier}/done`,
							}),
						),
					)
				).ok,
			);
		});
		test("status checks use provider protocol keys and distinguish revoked from unavailable", async (t) => {
			const { f, issuer, issue, sign, validate } = await setup();
			const uri = "https://provider.example/status";
			const list = await signStatus(issuer, uri, "eNpjAgAAAwAD");
			f.routes.set(
				uri,
				() => new Response(list, { headers: { "content-type": "application/statuslist+jwt" } }),
			);
			for (const idx of [0, 1]) {
				const cache = { store: atomicCache(f.clock).store, scope: "verifier-instances" };
				const request = value(
					await sign(value(await issue({ status: { status_list: { idx, uri } } }))),
				);
				const before = f.requests.length;
				t.equal(
					(
						await validate(request, {
							offline: false,
							attestationStatus: { allowUnavailable: true, cache },
						})
					).ok,
					idx === 0,
				);
				t.deepEqual(f.requests.slice(before), [uri], "retrieve the list once");
				const reads = f.requests.length;
				const cached = await validate(request, { attestationStatus: { cache } });
				t.equal(cached.ok, idx === 0);
				if (cached.ok)
					t.propContains(cached.value.verifierAttestation?.status, { source: "cache" });
				const checkLocal = () =>
					validate(request, {
						offline: false,
						httpClient: undefined,
						entityChains: f.chains,
						attestationStatus: { cache, allowUnavailable: true },
					});
				const local = await checkLocal();
				if (idx === 0)
					t.propContains(value(local).verifierAttestation?.status, {
						kind: "checked",
						source: "cache",
						expiresAt: 1700,
					});
				else t.true(!local.ok && local.error.description.includes("status: 1"));
				const damaged = await validate(request, {
					offline: false,
					httpClient: undefined,
					entityChains: f.chains,
					attestationStatus: {
						cache: { ...cache, store: { ...cache.store, get: async () => ({ broken: true }) } },
						allowUnavailable: true,
					},
				});
				t.true(!damaged.ok && damaged.error.description.includes("ordering_unavailable"));
				f.setTime(1700);
				const expired = await checkLocal();
				t.true(!expired.ok && expired.error.description.includes("explicit httpClient"));
				f.setTime(1500);
				t.equal(f.requests.length, reads);
				t.false((await validate(request)).ok, "cache miss fails by default");
				t.true((await validate(request, { attestationStatus: { allowUnavailable: true } })).ok);
			}
			t.false((await issue({ status: { status_list: { uri, idx: -1 } } })).ok);
		});
		test("checked list expiry bounds callbacks, final selection, and redirect validation", async (t) => {
			const { f, issuer, issue, sign, validate } = await setup();
			const uri = "https://provider.example/status";
			const list = await signStatus(issuer, uri, "eNpjAgAAAwAD");
			f.routes.set(
				uri,
				() => new Response(list, { headers: { "content-type": "application/statuslist+jwt" } }),
			);
			const request = value(
				await sign(value(await issue({ status: { status_list: { idx: 0, uri } } }))),
			);
			const attestationStatus = {
				cache: { store: atomicCache(f.clock).store, scope: "expiry" },
				allowUnavailable: true,
			};
			const checked = value(
				await validate(request, {
					offline: false,
					attestationStatus,
					queryPolicy: () => {
						f.setTime(1699);
						return true;
					},
				}),
			);
			t.propContains(checked.verifierAttestation?.status, { source: "network", expiresAt: 1700 });
			t.true(Verifier.validateResponseRedirect(checked, `${f.ids.verifier}/done`).ok);
			f.setTime(1700);
			t.false(Verifier.validateResponseRedirect(checked, `${f.ids.verifier}/done`).ok);
			for (const expireDuring of ["policy", "selection"]) {
				f.setTime(1699);
				let policyRan = false;
				const cached = await validate(request, {
					attestationStatus,
					queryPolicy: () => {
						policyRan = true;
						if (expireDuring === "policy") f.setTime(1700);
						return true;
					},
					chainSelection: (chains) => {
						if (policyRan && expireDuring === "selection") f.setTime(1700);
						return chains[0]!;
					},
				});
				t.true(policyRan);
				t.false(cached.ok, expireDuring);
			}
			t.deepEqual(f.requests, [uri]);
		});
		test("the built-in signer policy binds a present list issuer on retrieval and cache reuse", async (t) => {
			const { f, provider, issuer, issue, sign, validate } = await setup();
			const uri = `${provider}/status`;
			const jwt = value(
				await sign(value(await issue({ status: { status_list: { uri, idx: 0 } } }))),
			);
			for (const iss of [undefined, provider, "https://status-issuer.example"]) {
				const list = await signStatus(issuer, uri, "eNpjAgAAAwAD", undefined, iss);
				f.routes.set(
					uri,
					() => new Response(list, { headers: { "content-type": "application/statuslist+jwt" } }),
				);
				const cache = { store: atomicCache(f.clock).store, scope: "test-provider" };
				const allowed = iss === undefined || iss === provider;
				const attestationStatus = { cache, allowUnavailable: true };
				t.equal((await validate(jwt, { offline: false, attestationStatus })).ok, allowed);
				if (!allowed) {
					let reads = 0;
					f.routes.set(uri, () =>
						++reads === 1
							? new Response(list, { headers: { "content-type": "application/statuslist+jwt" } })
							: new Response(null, { status: 503 }),
					);
					t.false((await validate(jwt, { offline: false, attestationStatus })).ok);
					t.equal(reads, 1, "a rejected signer never retries as an unavailable list");
					f.routes.set(
						uri,
						() => new Response(list, { headers: { "content-type": "application/statuslist+jwt" } }),
					);
					const delegated = await validate(jwt, {
						offline: false,
						attestationStatus: {
							cache,
							resolveSignerKeys: ({ attesterId, statusIssuer, listUri }) =>
								attesterId === provider && statusIssuer === iss && listUri === uri
									? { keys: [issuer.signer.publicJwk] }
									: undefined,
						},
					});
					t.true(delegated.ok, "framework explicitly authorizes the separate issuer");
				}
				const reads = f.requests.length;
				t.equal(
					(await validate(jwt, { attestationStatus })).ok,
					allowed,
					"cached token is authenticated against the active policy",
				);
				t.equal(f.requests.length, reads);
			}
		});

		test("attestation dates reject before provider discovery with the configured skew", async (t) => {
			const { f, issuer, provider, params, instance, client, validate } = await setup();
			for (const embedded of [true, false]) {
				for (const [dates, accepted] of [
					[{ exp: 1490 }, false],
					[{ exp: 1491 }, true],
					[{ nbf: 1510 }, true],
					[{ nbf: 1511 }, false],
				] as const) {
					const token = await issuer.signJwt(
						new TextEncoder().encode(JSON.stringify({ iss: provider, ...params, ...dates })),
						{
							alg: "ES256",
							typ: "verifier-attestation+jwt",
							...(embedded ? { trust_chain: f.chains.get(provider) } : {}),
						},
					);
					const request = await instance.signJwt(
						new TextEncoder().encode(JSON.stringify({ ...f.requestPayload, client_id: client })),
						{
							alg: "ES256",
							typ: "oauth-authz-req+jwt",
							jwt: token,
							trust_chain: f.chains.get(f.ids.verifier),
						},
					);
					f.requests.length = 0;
					const result = await validate(request, { offline: false, clockSkewSeconds: 10 });
					t.equal(result.ok, accepted);
					if (!accepted) t.deepEqual(f.requests, [], "a time failure never starts discovery");
				}
			}
		});

		test("expiry during the provider signature check ends verification without discovery", async (t) => {
			const { f, issue, sign, validate, issuer } = await setup();
			const request = value(await sign(value(await issue())));
			let providerChecks = 0;
			const result = await validate(request, {
				offline: false,
				engine: {
					...f.options.engine,
					async verify(input) {
						const valid = await f.options.engine.verify(input);
						if (input.key.kid === issuer.signer.publicJwk.kid) {
							providerChecks++;
							f.setTime(1800);
						}
						return valid;
					},
				},
			});
			t.false(result.ok);
			t.equal(providerChecks, 1);
			t.deepEqual(f.requests, []);
		});
		test("provider chain selection sees only paths which authenticate the signed attestation", async (t) => {
			for (const alternateFirst of [true, false]) {
				const { f, params, provider, sign, client } = await setup();
				const alternateKey = new SigningEntryFixture(f.protocol.verifier.privateKey);
				const alternate = await secondPath(
					f,
					"provider",
					{
						openid_credential_verifier_provider: {
							jwks: { keys: [alternateKey.signer.publicJwk] },
						},
					},
					alternateFirst,
				);
				for (const hint of [true, false]) {
					const signed = await alternateKey.signJwt(
						new TextEncoder().encode(JSON.stringify({ iss: provider, ...params })),
						{
							alg: "ES256",
							typ: "verifier-attestation+jwt",
							...(hint ? { trust_chain: f.chains.get(provider) } : {}),
						},
					);
					const request = value(await sign(signed));
					const seen: string[][] = [];
					const options: AuthorizationRequestOptions = {
						...f.options,
						entityChains: new Map(),
						chainSelection: (chains) => {
							if (chains[0]?.entityId === provider) seen.push(chains.map((c) => c.trustAnchorId));
							return chains[0]!;
						},
					};
					async function verify(extra: Partial<AuthorizationRequestOptions>) {
						const handle = await Verifier.prepareAuthorizationRequest(
							{ client_id: client, request },
							alternate.anchors,
							{ ...options, ...extra },
						);
						return handle.ok
							? Verifier.completeAuthorizationRequest(handle.value, request)
							: handle;
					}
					f.requests.length = 0;
					t.false((await verify({ offline: true })).ok);
					t.deepEqual(f.requests, []);
					t.false(
						(await verify({ entityChains: f.chains })).ok,
						"caller evidence remains authoritative",
					);
					t.deepEqual(seen, [], "the stale provider path cannot reach the selector");
					t.true((await verify({})).ok);
					t.deepEqual(seen, [[alternate.anchor]]);
					seen.length = 0;
					t.false((await verify({ maxTotalFetches: 1 })).ok);
					t.deepEqual(seen, [], "partial discovery cannot select a provider");
					const cancelled = new AbortController();
					cancelled.abort();
					t.false((await verify({ signal: cancelled.signal })).ok);
				}
			}
		});
		test("provider paths expiring during acceptance are excluded before yield and selection", async (t) => {
			const { f, provider, issuer } = await setup();
			const alternate = await secondPath(
				f,
				"provider",
				{
					openid_credential_verifier_provider: { jwks: { keys: [issuer.signer.publicJwk] } },
				},
				true,
				1600,
			);
			for (const selection of [false, true])
				for (const allExpired of [false, true]) {
					f.setTime(1500);
					const evaluated: string[] = [];
					const options: AuthorizationRequestOptions = {
						...f.options,
						entityChains: new Map(),
						...(selection && {
							chainSelection(chains) {
								t.deepEqual(
									chains.map((c) => c.trustAnchorId),
									[f.ids.anchor],
								);
								return chains[0]!;
							},
						}),
					};
					const result = await trustedPath(
						"openid_credential_verifier_provider",
						provider,
						alternate.anchors,
						options,
						{
							...(selection ? {} : { chain: alternate.chain }),
							async accept(entity) {
								evaluated.push(entity.trustChain.trustAnchorId);
								await Promise.resolve();
								if (!selection || evaluated.length === 2) f.setTime(allExpired ? 5000 : 1600);
								return { ok: true, value: true };
							},
						},
					);
					t.true(evaluated.includes(alternate.anchor));
					if (allExpired) t.false(result.ok);
					else t.equal(value(result).entity.trustChain.trustAnchorId, f.ids.anchor);
				}
		});
		test("the selected provider path authenticates both the attestation and its list", async (t) => {
			for (const first of [false, true]) {
				const { f, issuer, params, client, sign } = await setup();
				const listSigner = new SigningEntryFixture(f.protocol.verifier.privateKey);
				const alternate = await secondPath(
					f,
					"provider",
					{
						openid_credential_verifier_provider: {
							jwks: { keys: [issuer.signer.publicJwk, listSigner.signer.publicJwk] },
						},
					},
					first,
				);
				const uri = `${f.ids.provider}/status`;
				const list = await signStatus(listSigner, uri, "eNpjAgAAAwAD");
				let reads = 0;
				f.routes.set(uri, () => {
					reads++;
					return new Response(list, { headers: { "content-type": "application/statuslist+jwt" } });
				});
				const inner = await issuer.signJwt(
					new TextEncoder().encode(
						JSON.stringify({
							...params,
							iss: f.ids.provider,
							status: { status_list: { uri, idx: 0 } },
						}),
					),
					{ typ: "verifier-attestation+jwt", alg: "ES256" },
				);
				const jwt = value(await sign(inner));
				for (const select of [false, true]) {
					reads = 0;
					const prepared = value(
						await Verifier.prepareAuthorizationRequest(
							{ client_id: client, request: jwt },
							alternate.anchors,
							{
								...f.options,
								entityChains: new Map(),
								...(select && {
									chainSelection(chains) {
										if (chains[0]?.entityId === f.ids.provider)
											t.deepEqual(
												chains.map((c) => c.trustAnchorId),
												[alternate.anchor],
											);
										return chains[0]!;
									},
								}),
							},
						),
					);
					const result = value(await Verifier.completeAuthorizationRequest(prepared, jwt));
					t.equal(result.verifierAttestation?.provider.trustChain.trustAnchorId, alternate.anchor);
					t.equal(reads, 1);
				}
			}
		});
		test("an authenticated status refusal ends path selection and online fallback", async (t) => {
			const { f, issue, sign, client, instance, issuer, validate } = await setup();
			const uri = "https://provider.example/status";
			const attestation = value(await issue({ status: { status_list: { uri, idx: 1 } } }));
			const signed = value(
				await Verifier.createAttestedAuthorizationRequest(
					f.ids.verifier,
					f.requestPayload,
					attestation,
					instance,
					f.options,
				),
			);
			const alternate = await secondPath(
				f,
				"verifier",
				{ openid_credential_verifier: { credential_verifier_providers: [f.ids.provider] } },
				false,
			);
			const revoked = await signStatus(issuer, uri, "eNpjAgAAAwAD");
			for (const firstRevoked of [false, true]) {
				let reads = 0;
				f.routes.set(uri, () =>
					(++reads === 1) === firstRevoked
						? new Response(revoked, { headers: { "content-type": "application/statuslist+jwt" } })
						: new Response(null, { status: 503 }),
				);
				const handle = value(
					await Verifier.prepareAuthorizationRequest(
						{ client_id: client, request: signed },
						alternate.anchors,
						{
							...f.options,
							entityChains: new Map(),
							attestationStatus: { allowUnavailable: true },
						},
					),
				);
				const completed = await Verifier.completeAuthorizationRequest(handle, signed);
				t.propContains(completed, {
					ok: false,
					error: { description: "Verifier Attestation status: 1" },
				});
				t.equal(reads, firstRevoked ? 1 : 2);
			}
			f.requests.length = 0;
			f.routes.set(
				uri,
				() => new Response(revoked, { headers: { "content-type": "application/statuslist+jwt" } }),
			);
			t.false((await validate(value(await sign(attestation)), { offline: false })).ok);
			t.deepEqual(f.requests, [uri], "an authenticated refusal on a hint never starts discovery");
		});

		test("an audience-restricted attestation requires the configured wallet identity", async (t) => {
			const { f, issue, instance, validate } = await setup();
			const walletIssuer = "https://wallet.example";
			for (const [aud, expected] of [
				[undefined, true],
				[walletIssuer, true],
				[["another", walletIssuer], true],
				["another", false],
			] as const) {
				const inner = value(await issue(aud === undefined ? {} : { aud }));
				t.deepEqual(decodeCompactJws(inner).payload.aud, aud);
				const request = value(
					await Verifier.createAttestedAuthorizationRequest(
						f.ids.verifier,
						f.requestPayload,
						inner,
						instance,
						{ ...f.options, walletIssuer },
					),
				);
				t.equal((await validate(request, { walletIssuer, entityChains: f.chains })).ok, expected);
			}
			const restricted = value(await issue({ aud: "https://self-issued.me/v2" }));
			const staticRequest = value(
				await Verifier.createAttestedAuthorizationRequest(
					f.ids.verifier,
					f.requestPayload,
					restricted,
					instance,
					f.options,
				),
			);
			t.false((await validate(staticRequest, { entityChains: f.chains })).ok);
			for (const aud of ["", [], [""]]) t.false((await issue({ aud })).ok);
		});

		test("online status uses the host transport and authenticated provider key policy", async (t) => {
			const { f, issue, sign, issuer, validate, client } = await setup(true);
			const uri = "https://provider.example/status";
			const request = value(
				await sign(value(await issue({ status: { status_list: { uri, idx: 0 } } }))),
			);
			const jwt = await signStatus(issuer, uri, "eNpjAgAAAwAD", issuer.signer.publicJwk.kid);
			f.routes.set(
				uri,
				() => new Response(jwt, { headers: { "content-type": "application/statuslist+jwt" } }),
			);
			const { httpClient: _hostTransport, ...local } = f.options;
			const prepared = value(
				await Verifier.prepareAuthorizationRequest({ client_id: client, request }, f.anchors, {
					...local,
					attestationStatus: { allowUnavailable: true },
				}),
			);
			t.propContains(await Verifier.completeAuthorizationRequest(prepared, request), {
				ok: false,
				error: { description: "An online status check needs an explicit httpClient" },
			});
			t.deepEqual(f.requests, []);
			t.true(
				(await validate(request, { offline: false })).ok,
				"the signed kid can use an unlabelled provider key",
			);
			const { kid: _label, ...unlabelled } = issuer.signer.publicJwk;
			for (const key of [{ ...issuer.signer.publicJwk, kid: "different" }, unlabelled]) {
				// A custom resolver retains the standalone validator's key-selection policy.
				const keys = { keys: [key] };
				t.false(
					(
						await validate(request, {
							offline: false,
							attestationStatus: { resolveSignerKeys: () => keys },
						})
					).ok,
				);
			}
			const target = `${uri}/current`;
			f.routes.set(uri, () => new Response(null, { status: 302, headers: { location: target } }));
			f.routes.set(
				target,
				() => new Response(jwt, { headers: { "content-type": "application/statuslist+jwt" } }),
			);
			f.requests.length = 0;
			t.false(
				(await validate(request, { offline: false, entityChains: f.chains, maxTotalFetches: 1 }))
					.ok,
			);
			t.deepEqual(f.requests, [uri], "a redirect shares the operation budget");
		});

		test("issuance selects an authorized path and embeds its original signed statements", async (t) => {
			for (const first of [false, true]) {
				for (const role of ["provider", "verifier"] as const) {
					const { f, params, provider, issuer, instance, client } = await setup(
						false,
						role === "provider",
					);
					const rotated = new SigningEntryFixture(f.protocol.verifier.privateKey);
					const alternate = await secondPath(
						f,
						role,
						role === "provider"
							? {
									openid_credential_verifier_provider: {
										jwks: { keys: [rotated.signer.publicJwk] },
									},
								}
							: { openid_credential_verifier: { credential_verifier_providers: [provider] } },
						first,
					);
					const seen: string[][] = [];
					const inner = value(
						await Provider.createVerifierAttestation(
							provider,
							params,
							role === "provider" ? rotated : issuer,
							alternate.anchors,
							{
								...f.options,
								entityChains: new Map(),
								chainSelection: (chains) => {
									seen.push(chains.map((c) => c.trustAnchorId));
									return chains[0]!;
								},
							},
						),
					);
					t.true(seen.some((ids) => ids.length === 1 && ids[0] === alternate.anchor));
					if (role === "provider")
						t.deepEqual(decodeCompactJws(inner).header.trust_chain, alternate.chain);
					const verifierChain =
						role === "verifier" ? alternate.chain : f.chains.get(f.ids.verifier)!;
					const request = value(
						await Verifier.createAttestedAuthorizationRequest(
							f.ids.verifier,
							f.requestPayload,
							inner,
							instance,
							{
								...f.options,
								offline: true,
								trustAnchors: alternate.anchors,
								trustChain: verifierChain,
							},
						),
					);
					f.requests.length = 0;
					const prepared = value(
						await Verifier.prepareAuthorizationRequest(
							{ client_id: client, request },
							alternate.anchors,
							{ ...f.options, entityChains: new Map(), offline: true },
						),
					);
					t.true((await Verifier.completeAuthorizationRequest(prepared, request)).ok);
					t.deepEqual(f.requests, []);
				}
			}
		});

		test("issuance checks a declared instance algorithm and accepts an unlabelled algorithm", async (t) => {
			const { f, params, provider, issuer, issue } = await setup(true);
			const { alg: _algorithm, ...key } = params.cnf.jwk;
			t.true((await issue({ cnf: { jwk: key } })).ok);
			t.false((await issue({ cnf: { jwk: { ...key, alg: "RS256" } } })).ok);
			t.false(
				(
					await Provider.createVerifierAttestation(provider, params, issuer, f.anchors, {
						...f.options,
						allowedAlgorithms: ["PS256"],
					})
				).ok,
			);
		});
		test("rejects empty inline requests before discovery", async (t) => {
			const { f, client } = await setup();
			for (const delivery of [{}, { request_uri: `${f.ids.verifier}/request` }]) {
				const prepared = await Verifier.prepareAuthorizationRequest(
					{ client_id: client, request: "", ...delivery },
					f.anchors,
					{ ...f.options, entityChains: new Map() },
				);
				t.propContains(prepared, {
					ok: false,
					error: { description: "Invalid authorization request parameter: request" },
				});
			}
			t.deepEqual(f.requests, []);
		});
		test("the rebound verifier path must authorize the original retrieval URI", async (t) => {
			const { f, issue, client, instance } = await setup();
			const attestation = value(await issue());
			const uri = `${f.ids.verifier}/request`;
			for (const registered of [false, true]) {
				const alternate = await secondPath(
					f,
					"verifier",
					{
						openid_credential_verifier: {
							credential_verifier_providers: [f.ids.provider],
							request_uris: [registered ? uri : `${f.ids.verifier}/other`],
						},
					},
					false,
				);
				const prepared = value(
					await Verifier.prepareAuthorizationRequest(
						{ client_id: client, request_uri: uri },
						alternate.anchors,
						{ ...f.options, offline: true },
					),
				);
				const jwt = await instance.signJwt(
					new TextEncoder().encode(JSON.stringify({ ...f.requestPayload, client_id: client })),
					{
						alg: "ES256",
						typ: "oauth-authz-req+jwt",
						jwt: attestation,
						trust_chain: alternate.chain,
					},
				);
				const result = await Verifier.completeAuthorizationRequest(prepared, jwt);
				t.propContains(
					result,
					registered
						? { ok: true, value: { trustChain: { trustAnchorId: alternate.anchor } } }
						: { ok: false, error: { description: "Endpoint is not registered in request_uris" } },
				);
			}
			t.deepEqual(f.requests, []);
		});
		test("revalidates the retrieved verifier chain and request URI, including online discovery after a bad hint", async (t) => {
			const { f, issue, client, instance } = await setup();
			const attestation = value(await issue());
			const request = await instance.signJwt(
				new TextEncoder().encode(JSON.stringify({ ...f.requestPayload, client_id: client })),
				{
					typ: "oauth-authz-req+jwt",
					alg: "ES256",
					jwt: attestation,
					trust_chain: f.chains.get(f.ids.provider),
				},
			);
			for (const outer of [
				{ client_id: client },
				{ client_id: client, request },
				{ client_id: client, request_uri: `${f.ids.verifier}/request` },
			]) {
				for (const offline of [true, false]) {
					const options = { ...f.options, offline, entityChains: offline ? f.chains : new Map() };
					const before = f.requests.length;
					const preparation = await Verifier.prepareAuthorizationRequest(outer, f.anchors, options);
					const result = preparation.ok
						? await Verifier.completeAuthorizationRequest(preparation.value, request)
						: preparation;
					t.equal(result.ok, !offline);
					if (offline) t.equal(f.requests.length, before);
				}
			}
			t.true(f.requests.some((url) => url.startsWith(f.ids.verifier)));
		});
		test("binds the protected JWT, both signatures, the verifier identifier, and the provider's validity period", async (t) => {
			const { f, params, provider, issuer, instance, client, validate } = await setup();
			const payload = { iss: provider, ...params };
			const inner = (
				override: Record<string, unknown>,
				signer = issuer,
				typ = "verifier-attestation+jwt",
			) =>
				signer.signJwt(new TextEncoder().encode(JSON.stringify({ ...payload, ...override })), {
					typ,
					alg: "ES256",
					trust_chain: f.chains.get(provider),
				});
			const good = await inner({});
			const wrongProviderHint = await issuer.signJwt(
				new TextEncoder().encode(JSON.stringify(payload)),
				{ typ: "verifier-attestation+jwt", alg: "ES256", trust_chain: f.chains.get(f.ids.issuer) },
			);
			const outer = (jwt: string | undefined, signer = instance, extra = {}) =>
				signer.signJwt(
					new TextEncoder().encode(
						JSON.stringify({ ...f.requestPayload, client_id: client, ...extra }),
					),
					{
						alg: "ES256",
						typ: "oauth-authz-req+jwt",
						jwt,
						trust_chain: f.chains.get(f.ids.verifier),
					},
				);
			for (const [why, request] of [
				["payload-only attestation", await outer(undefined, instance, { jwt: good })],
				["forged attestation", await outer(await inner({}, instance))],
				["wrong request key", await outer(good, issuer)],
				["wrong type", await outer(await inner({}, issuer, "JWT"))],
				["wrong subject", await outer(await inner({ sub: f.ids.issuer }))],
				["future nbf", await outer(await inner({ nbf: 1600 }))],
				["expired", await outer(await inner({ exp: 1500 }))],
				["missing exp", await outer(await inner({ exp: undefined }))],
				["private cnf", await outer(await inner({ cnf: { jwk: f.protocol.issuer.privateKey } }))],
				[
					"changed prefix",
					await outer(good, instance, { client_id: `openid_federation:${f.ids.verifier}` }),
				],
				["protected chain for wrong provider", await outer(wrongProviderHint)],
			] as const)
				t.false((await validate(request)).ok, why);
			t.true(
				(await validate(await outer(wrongProviderHint), { offline: false })).ok,
				"discovery can independently authenticate the provider and both signatures",
			);
			for (const response_mode of ["dc_api", "dc_api.jwt"]) {
				const result = await validate(
					await outer(good, instance, {
						response_mode,
						response_uri: undefined,
						expected_origins: [f.ids.verifier],
					}),
				);
				t.true(!result.ok && result.error.description.includes("verifyDcApiRequest"));
			}
			f.requests.length = 0;
			t.false((await validate(await outer(wrongProviderHint), { entityChains: f.chains })).ok);
			t.deepEqual(
				f.requests,
				[],
				"an invalid embedded provider hint fails offline despite a valid local chain",
			);
		});
		test("default DCQL matching ignores annotations and preserves recognized constraints", async (t) => {
			const { issue, sign, validate } = await setup();
			const base = walletQuery.credentials[0]!;
			const query = {
				credentials: [{ ...base, claims: [{ path: ["name"] }] }],
				credential_sets: [{ options: [["identity"]] }],
			};
			const jwt = value(await issue({ dcql_queries: [query] }));
			const annotated = {
				...query,
				annotation: 42,
				credentials: [
					{
						...base,
						annotation: true,
						meta: { ...base.meta, annotation: true },
						claims: [{ path: ["name"], annotation: true }],
					},
				],
				credential_sets: [{ ...query.credential_sets[0]!, annotation: true }],
			};
			const signed = value(await sign(jwt, { dcql_query: annotated }));
			t.true((await validate(signed)).ok);
			t.true(
				(
					await validate(signed, {
						allowsAttestedQuery: ({ requested }) => requested.annotation === 42,
					})
				).ok,
			);
			const changed = {
				...annotated,
				credentials: [{ ...annotated.credentials[0]!, claims: [{ path: ["address"] }] }],
			};
			t.false((await validate(value(await sign(jwt, { dcql_query: changed })))).ok);
		});
		test("query refinement and Trust Mark policies cannot widen the verifier's configured permissions", async (t) => {
			const f = await walletFederation({
				verifierProvider: "self",
				verifierMetadata: { dcql_queries: [walletQuery] },
			});
			const key = new SigningEntryFixture(f.protocol.issuer.privateKey);
			const issuer = new SigningEntryFixture(f.protocol.provider.privateKey);
			const query = { credentials: [{ ...walletQuery.credentials[0]!, id: "alternate" }] };
			const id = f.ids.verifier;
			const attestation = value(
				await Provider.createVerifierAttestation(
					id,
					{ sub: id, exp: 1800, cnf: { jwk: key.signer.publicJwk }, dcql_queries: [query] },
					issuer,
					f.anchors,
					f.options,
				),
			);
			const request = value(
				await Verifier.createAttestedAuthorizationRequest(
					id,
					{ ...f.requestPayload, dcql_query: query },
					attestation,
					key,
					f.options,
				),
			);
			const check = async (extra: Partial<AuthorizationRequestOptions>) => {
				const prepared = value(
					await Verifier.prepareAuthorizationRequest(
						{ client_id: `verifier_attestation:${id}`, request },
						f.anchors,
						{ ...f.options, offline: true, ...extra },
					),
				);
				return Verifier.completeAuthorizationRequest(prepared, request);
			};
			t.false((await check({})).ok, "attestation alone cannot authorize the query");
			const visited: string[] = [];
			const refined = value(
				await check({
					allowsAttestedQuery: ({ allowed }) => {
						visited.push(allowed[0]!.credentials[0]!.id);
						return true;
					},
				}),
			);
			t.equal(refined.querySource, "request");
			t.deepEqual(refined.effectiveQueries, [query]);
			t.deepEqual(visited, ["identity", "alternate"]);
			t.false(
				(
					await check({
						allowsAttestedQuery: () => true,
						queryPolicy: ({ chain }) => chain.trustMarks.length > 0,
					})
				).ok,
			);
			t.false(
				(
					await check({
						allowsAttestedQuery: () => true,
						queryPolicy: () => {
							f.setTime(1800);
							return true;
						},
					})
				).ok,
				"attestation expired while applying verifier policy",
			);
		});
		test("preparation rejects an unregistered request_uri before retrieval", async (t) => {
			const { f, client } = await setup();
			t.false(
				(
					await Verifier.prepareAuthorizationRequest(
						{ client_id: client, request_uri: "https://other.example/request" },
						f.anchors,
						f.options,
					)
				).ok,
			);
			t.deepEqual(f.requests, []);
		});
	});
};
