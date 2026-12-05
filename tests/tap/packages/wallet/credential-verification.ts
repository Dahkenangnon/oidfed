import { decodeCompactJws } from "@oidfed/crypto";
import type QUnit from "qunit";
import {
	createTrustAnchorSet,
	decodeEntityStatement,
	entityId,
	InternalErrorCode,
	type JWK,
	JwsService,
	signEntityStatement,
	signTrustMark,
} from "../../../../packages/core/src/index.js";
import {
	CredentialVerifierInstance,
	CredentialVerifierRole,
	type FederatedCredentialVerificationOptions,
	WalletInstance,
} from "../../../../packages/wallet/src/index.js";
import {
	FixtureCrypto,
	fixtureRoleContext,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { hierarchicalWalletFederation, walletFederation } from "../../fixtures/wallet.js";

const credentialType = "https://example.com/identity";
type Fixture = Awaited<ReturnType<typeof walletFederation>>;
type Adapter = FederatedCredentialVerificationOptions["credentialAdapter"];

function signCredential(
	issuerId: string,
	key: JWK,
	chain?: readonly string[],
	claims: Record<string, unknown> = {},
	typ = "dc+sd-jwt",
): Promise<string> {
	return new SigningEntryFixture(key).signJwt(
		new TextEncoder().encode(
			JSON.stringify({ iss: issuerId, iat: 1000, exp: 9000, vct: credentialType, ...claims }),
		),
		{ alg: key.alg, kid: key.kid, typ, ...(chain ? { trust_chain: chain } : {}) },
	);
}

function adapter(fixture: Fixture, format = "dc+sd-jwt"): Adapter {
	return {
		inspect(credential) {
			const { header, payload } = decodeCompactJws(credential);
			if (typeof payload.iss !== "string") return undefined;
			return {
				issuerId: payload.iss,
				format,
				...(Array.isArray(header.trust_chain) ? { protectedTrustChain: header.trust_chain } : {}),
			};
		},
		async verify({ credential, keys }, signal) {
			const service = new JwsService({ engine: testEngine, clock: fixture.clock, signal });
			for (const key of keys.keys) {
				const verified = await service.verifyJwt(
					credential,
					{ keys: [key] },
					{
						typ: { expected: format === "jwt_vc_json" ? "JWT" : "dc+sd-jwt" },
						keyId: "allow-missing",
					},
				);
				if (!verified.ok) continue;
				const { header, payload } = verified.value;
				if (typeof payload.iss !== "string") return undefined;
				return {
					issuerId: payload.iss,
					signingKey: key,
					algorithm: String(header.alg),
					validUntil: typeof payload.exp === "number" ? payload.exp : null,
					format,
					...(typeof payload.vct === "string" ? { credentialType: payload.vct } : {}),
					...(Array.isArray(header.trust_chain) ? { protectedTrustChain: header.trust_chain } : {}),
				};
			}
			return undefined;
		},
	};
}

function statementPayload(jwt: string) {
	const parsed = decodeEntityStatement(jwt);
	if (!parsed.ok) throw new Error(parsed.error.description);
	return parsed.value.payload;
}

function chainFor(f: Fixture) {
	const chain = f.chains.get(f.ids.issuer);
	if (!chain) throw new Error("Missing issuer chain fixture");
	return chain;
}

function check(
	f: Fixture,
	jwt: string,
	overrides: Partial<FederatedCredentialVerificationOptions> = {},
) {
	return CredentialVerifierRole.verifyFederatedCredential(jwt, f.anchors, {
		...f.options,
		credentialAdapter: adapter(f),
		...overrides,
	});
}

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("Wallet credential issuer binding", () => {
		test("authenticates the technical HTTPS issuer and reports discovery evidence", async (assert) => {
			const f = await walletFederation();
			const jwt = await signCredential(
				f.ids.issuer,
				f.protocol.issuer.privateKey,
				undefined,
				{
					vc: { issuer: { id: "https://organization.example" } },
				},
				"JWT",
			);
			const result = await check(f, jwt, { credentialAdapter: adapter(f, "jwt_vc_json") });
			assert.propContains(result, {
				ok: true,
				value: { source: "discovery", issuer: { entityId: f.ids.issuer } },
			});
			if (result.ok) assert.propContains(result.value.signingKey, f.protocol.issuer.publicKey);
			assert.true(f.requests.includes(`${f.ids.issuer}/.well-known/openid-federation`));
			assert.false(f.requests.some((url) => url.includes("organization.example")));
		});

		test("instance verification uses the bound host engine and configured anchors", async (assert) => {
			const f = await walletFederation();
			const { engine, ...roleOptions } = f.options;
			let verifications = 0;
			const instance = new CredentialVerifierRole({
				trustAnchors: f.anchors,
				options: roleOptions,
			});
			await instance.initialize(
				fixtureRoleContext(instance, {
					entityId: f.ids.verifier,
					crypto: {
						...FixtureCrypto.fromJWK(f.keys.verifier.privateKey),
						engine: {
							...engine,
							verify: (input) => {
								verifications++;
								return engine.verify(input);
							},
						},
					},
				}),
			);
			const jwt = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey, chainFor(f));
			assert.propContains(
				await instance.verifyFederatedCredential(jwt, {
					offline: true,
					credentialAdapter: adapter(f),
				}),
				{ ok: true, value: { source: "embedded" } },
			);
			assert.true(verifications > 0, "the bound host authenticated the federation evidence");
			assert.deepEqual(f.requests, []);
		});

		test("the JWT adapter requires a string issuer before and after authentication", async (t) => {
			const f = await walletFederation();
			const malformed = await signCredential(
				f.ids.issuer,
				f.protocol.issuer.privateKey,
				undefined,
				{ iss: [f.ids.issuer] },
			);
			const jwtAdapter = adapter(f);
			t.false((await check(f, malformed)).ok);
			t.deepEqual(f.requests, []);
			// Supply a well-formed hint independently to exercise the authenticated receipt as well.
			t.false(
				(
					await check(f, malformed, {
						credentialAdapter: {
							...jwtAdapter,
							inspect: () => ({ issuerId: f.ids.issuer, format: "dc+sd-jwt" }),
						},
					})
				).ok,
			);
		});
		test("rejects unsupported issuers and formats before discovery", async (assert) => {
			const f = await walletFederation();
			const did = await signCredential("did:example:issuer", f.protocol.issuer.privateKey);
			assert.propContains(await check(f, did), {
				ok: false,
				error: {
					reason: "unsupported_identifier",
					description:
						"Wallet Federation credential verification requires a technical HTTPS issuer",
				},
			});
			const jwt = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey);
			assert.propContains(await check(f, jwt, { credentialAdapter: adapter(f, "mso_mdoc") }), {
				ok: false,
				error: {
					reason: "unsupported_format",
					description: "mdoc X.509 credential verification is outside Wallet Federation §8.7",
				},
			});
			assert.deepEqual(f.requests, []);
		});

		test("requires the same issuer and exact key material from the verification receipt", async (assert) => {
			const f = await walletFederation();
			const jwt = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey);
			const ordinary = adapter(f);
			for (const [override, reason] of [
				[{ issuerId: f.ids.verifier }, "receipt_mismatch"],
				[{ format: "other" }, "receipt_mismatch"],
				[{ signingKey: {} as JWK }, "adapter_failure"],
			] as const) {
				const result = await check(f, jwt, {
					credentialAdapter: {
						...ordinary,
						async verify(input, signal) {
							const receipt = await ordinary.verify(input, signal);
							return typeof receipt === "object" ? { ...receipt, ...override } : receipt;
						},
					},
				});
				assert.propContains(result, { ok: false, error: { reason } });
			}
			const foreign = await generateSigningKey();
			const signingKey = { ...foreign.publicKey, kid: f.protocol.issuer.publicKey.kid };
			const foreignJwt = await signCredential(f.ids.issuer, {
				...foreign.privateKey,
				kid: signingKey.kid,
			});
			assert.propContains(await check(f, foreignJwt), {
				ok: false,
				error: { description: "Credential signature verification failed" },
			});
			// A host receipt from verification against a different key set cannot establish membership.
			assert.propContains(
				await check(f, foreignJwt, {
					credentialAdapter: {
						...ordinary,
						verify: (input, signal) =>
							ordinary.verify({ ...input, keys: { keys: [signingKey] } }, signal),
					},
				}),
				{
					ok: false,
					error: {
						description:
							"Verified signing key is missing from the issuer's current openid_credential_issuer.jwks",
					},
				},
			);
		});

		test("accepts a rotation key still published inline and rejects URI-only or encryption keys", async (assert) => {
			const old = await generateSigningKey();
			const next = await generateSigningKey();
			for (const [metadata, accepted] of [
				[{ jwks: { keys: [next.publicKey, old.publicKey] } }, true],
				[{ jwks: undefined, jwks_uri: "https://keys.example/jwks" }, false],
				[{ jwks: undefined, signed_jwks_uri: "https://keys.example/jwks.jwt" }, false],
				[{ jwks: { keys: [{ ...old.publicKey, use: "enc" }] } }, false],
			] as const) {
				const f = await walletFederation({ issuerMetadata: metadata });
				const jwt = await signCredential(f.ids.issuer, old.privateKey);
				const result = await check(f, jwt);
				assert.strictEqual(result.ok, accepted, JSON.stringify(metadata));
				if (!accepted)
					assert.propContains(result, { error: { code: InternalErrorCode.TrustChainInvalid } });
				assert.false(f.requests.some((url) => url.includes("keys.example")));
			}
		});

		test("uses effective issuer JWKS after applying superior metadata", async (assert) => {
			const f = await walletFederation();
			const replacement = await generateSigningKey();
			const [ec, ss, anchor] = chainFor(f);
			const decoded = decodeEntityStatement(ss!);
			if (!decoded.ok) throw new Error(decoded.error.description);
			const policyStatement = await signEntityStatement(
				{
					...decoded.value.payload,
					metadata_policy: {
						openid_credential_issuer: { jwks: { value: { keys: [replacement.publicKey] } } },
					},
				},
				new SigningEntryFixture(f.keys.anchor.privateKey),
			);
			const options = { offline: true };
			const policyChain = [ec!, policyStatement, anchor!];
			const oldJwt = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey, policyChain);
			const newJwt = await signCredential(f.ids.issuer, replacement.privateKey, policyChain);
			assert.false((await check(f, oldJwt, options)).ok);
			assert.propContains(await check(f, newJwt, options), {
				ok: true,
				value: { source: "embedded" },
			});
			assert.deepEqual(f.requests, []);
		});

		test("wallets, terminals and organizational verifiers evaluate identical offline issuer evidence", async (t) => {
			const f = await walletFederation();
			const config = { ...f.options, trustAnchors: f.anchors, offline: true };
			const options = { credentialAdapter: adapter(f) };
			for (const chain of [chainFor(f), undefined]) {
				const credential = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey, chain);
				const expected = await CredentialVerifierRole.verifyFederatedCredential(
					credential,
					f.anchors,
					{ ...config, ...options },
				);
				t.equal(expected.ok, !!chain);
				for (const actor of [new WalletInstance(config), new CredentialVerifierInstance(config)]) {
					t.deepEqual(await actor.verifyFederatedCredential(credential, options), expected);
				}
			}
			t.deepEqual(f.requests, []);
		});
		test("uses only the authenticated protected chain and rejects wrong anchors and expired chains offline", async (assert) => {
			const f = await walletFederation();
			const chain = chainFor(f);
			const signed = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey, chain);
			const plain = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey, undefined, {
				trust_chain: chain,
			});
			const malformed = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey, [""]);
			for (const credential of [plain, malformed]) {
				assert.propContains(await check(f, credential, { offline: true }), {
					ok: false,
					error: { reason: "offline_evidence_required" },
				});
			}
			const ordinary = adapter(f);
			const mismatched = await check(f, signed, {
				offline: true,
				credentialAdapter: {
					...ordinary,
					async verify(input, signal) {
						const receipt = await ordinary.verify(input, signal);
						return typeof receipt === "object"
							? { ...receipt, protectedTrustChain: chain.slice(0, -1) }
							: receipt;
					},
				},
			});
			assert.propContains(mismatched, { ok: false, error: { reason: "receipt_mismatch" } });
			assert.false(
				(
					await CredentialVerifierRole.verifyFederatedCredential(
						signed,
						createTrustAnchorSet([
							{ entityId: f.ids.verifier, jwks: { keys: [f.keys.verifier.publicKey] } },
						]),
						{
							...f.options,
							credentialAdapter: ordinary,
							offline: true,
						},
					)
				).ok,
			);
			const wrong = await signCredential(
				f.ids.issuer,
				f.protocol.issuer.privateKey,
				f.chains.get(f.ids.verifier),
			);
			assert.false((await check(f, wrong, { offline: true })).ok);
			f.setTime(5000);
			assert.false((await check(f, signed, { offline: true })).ok);
			assert.deepEqual(f.requests, []);
		});

		test("ignores a JWS JSON unprotected trust_chain when inspecting the issuer signature", async (assert) => {
			const f = await walletFederation();
			const compact = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey);
			const [protectedHeader, payload, signature] = compact.split(".");
			const original = JSON.stringify({
				protected: protectedHeader,
				payload,
				signature,
				header: { trust_chain: chainFor(f) },
			});
			const signedInput = (credential: string) => {
				const jws = JSON.parse(credential);
				return [jws.protected, jws.payload, jws.signature].join(".");
			};
			const ordinary = adapter(f);
			const credentialAdapter: Adapter = {
				inspect: (credential, signal) => ordinary.inspect(signedInput(credential), signal),
				verify: (input, signal) =>
					ordinary.verify({ ...input, credential: signedInput(input.credential) }, signal),
			};
			assert.propContains(await check(f, original, { offline: true, credentialAdapter }), {
				ok: false,
				error: { description: "Offline credential verification requires a protected trust_chain" },
			});
			assert.deepEqual(f.requests, []);
			assert.propContains(await check(f, original, { credentialAdapter }), {
				ok: true,
				value: { source: "discovery" },
			});
		});

		test("offline intermediates need local Entity Configurations and online discovery is independent", async (assert) => {
			const f = await hierarchicalWalletFederation();
			const chain = chainFor(f);
			const jwt = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey, chain);
			assert.false((await check(f, jwt, { offline: true })).ok);
			assert.propContains(
				await check(f, jwt, { offline: true, entityConfigurations: f.entityConfigurations }),
				{ ok: true, value: { source: "embedded" } },
			);
			const bad = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey, ["invalid"]);
			assert.false((await check(f, bad, { offline: true })).ok);
			assert.deepEqual(f.requests, []);
			assert.propContains(await check(f, bad), { ok: true, value: { source: "discovery" } });
			assert.true(f.requests.length > 0);
		});

		test("requires a subordinate path even when the issuer is pinned", async (assert) => {
			const f = await walletFederation();
			const jwt = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey);
			// A pinned issuer needs authority endpoints on its Entity Configuration as well.
			const [leaf] = chainFor(f);
			const parsed = decodeEntityStatement(leaf!);
			if (!parsed.ok) throw new Error(parsed.error.description);
			const ec = await signEntityStatement(
				{
					...parsed.value.payload,
					metadata: {
						...parsed.value.payload.metadata,
						federation_entity: {
							federation_fetch_endpoint: `${f.ids.issuer}/fetch`,
							federation_list_endpoint: `${f.ids.issuer}/list`,
						},
					},
				},
				new SigningEntryFixture(f.keys.issuer.privateKey),
			);
			f.routes.set(
				`${f.ids.issuer}/.well-known/openid-federation`,
				() => new Response(ec, { headers: { "content-type": "application/entity-statement+jwt" } }),
			);
			const pin = { entityId: f.ids.issuer, jwks: { keys: [f.keys.issuer.publicKey] } };
			const options = { ...f.options, credentialAdapter: adapter(f) };
			assert.false(
				(
					await CredentialVerifierRole.verifyFederatedCredential(
						jwt,
						createTrustAnchorSet([pin]),
						options,
					)
				).ok,
			);
			assert.propContains(
				await CredentialVerifierRole.verifyFederatedCredential(
					jwt,
					createTrustAnchorSet([
						pin,
						{ entityId: f.ids.anchor, jwks: { keys: [f.keys.anchor.publicKey] } },
					]),
					options,
				),
				{ ok: true, value: { issuer: { trustChain: { trustAnchorId: f.ids.anchor } } } },
			);
		});

		test("matches the verified algorithm against the published key and local policy", async (assert) => {
			const key = await generateSigningKey();
			const { alg: _alg, ...published } = key.publicKey;
			const f = await walletFederation({ issuerMetadata: { jwks: { keys: [published] } } });
			const jwt = await signCredential(f.ids.issuer, key.privateKey);
			assert.true((await check(f, jwt, { allowedAlgorithms: ["ES256"] })).ok);
			for (const allowedAlgorithms of [[], ["PS256"]])
				assert.propContains(await check(f, jwt, { allowedAlgorithms }), {
					ok: false,
					error: { reason: "algorithm_disallowed" },
				});
			const ordinaryEc = adapter(f);
			const mislabeled: Adapter = {
				...ordinaryEc,
				async verify(ctx, signal) {
					const receipt = await ordinaryEc.verify(ctx, signal);
					return typeof receipt === "object"
						? { ...receipt, algorithm: { formatSpecific: "ES256" } }
						: receipt;
				},
			};
			assert.propContains(await check(f, jwt, { credentialAdapter: mislabeled }), {
				ok: false,
				error: { reason: "algorithm_disallowed" },
			});
			// Model a non-JOSE adapter after it has verified its format-specific proof.
			const format = "example-proof";
			const name = "example-p256";
			const proofAdapter: Adapter = {
				inspect: () => ({ issuerId: f.ids.issuer, format }),
				verify: () => ({
					issuerId: f.ids.issuer,
					format,
					algorithm: { formatSpecific: name },
					signingKey: published,
					validUntil: null,
				}),
			};
			for (const allowed of [true, false]) {
				const result = await check(f, "example credential", {
					credentialAdapter: proofAdapter,
					allowedAlgorithms: allowed ? [name] : ["ES256"],
				});
				assert.propContains(
					result,
					allowed ? { ok: true } : { ok: false, error: { reason: "algorithm_disallowed" } },
				);
			}
			for (const alg of [name, "another-proof"]) {
				const labeled = await walletFederation({
					issuerMetadata: { jwks: { keys: [{ ...published, alg }] } },
				});
				const result = await check(labeled, "example credential", {
					credentialAdapter: proofAdapter,
					allowedAlgorithms: [name],
				});
				assert.propContains(
					result,
					alg === name ? { ok: true } : { ok: false, error: { reason: "algorithm_disallowed" } },
				);
			}
			const rsa = await generateSigningKey("RS256");
			const g = await walletFederation({
				issuerMetadata: { jwks: { keys: [{ ...rsa.publicKey, alg: "PS256" }] } },
			});
			const rsaJwt = await signCredential(g.ids.issuer, rsa.privateKey);
			const ordinary = adapter(g);
			assert.propContains(
				await check(g, rsaJwt, {
					credentialAdapter: {
						...ordinary,
						verify: (ctx, signal) =>
							ordinary.verify({ ...ctx, keys: { keys: [rsa.publicKey] } }, signal),
					},
				}),
				{ ok: false, error: { reason: "algorithm_disallowed" } },
			);
		});
		test("compares fractional credential and entitlement deadlines at completion", async (assert) => {
			const f = await walletFederation();
			const [leaf, subordinate, root] = f.chains.get(f.ids.issuer)!;
			const markType = "https://marks.example/driving-licence";
			const rootSigner = new SigningEntryFixture(f.keys.anchor.privateKey);
			const mark = await signTrustMark({
				issuer: f.ids.anchor,
				subject: f.ids.issuer,
				trustMarkType: markType,
				signer: rootSigner,
				clock: f.clock,
				ttlSeconds: 1,
			});
			const markedLeaf = await signEntityStatement(
				{
					...statementPayload(leaf!),
					trust_marks: [{ trust_mark_type: markType, trust_mark: mark }],
				},
				new SigningEntryFixture(f.keys.issuer.privateKey),
			);
			const markedRoot = await signEntityStatement(
				{ ...statementPayload(root!), trust_mark_issuers: { [markType]: [f.ids.anchor] } },
				rootSigner,
			);
			const markChain = [markedLeaf, subordinate!, markedRoot];

			const jwt = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey, markChain);
			for (const usesMark of [true, false]) {
				f.setTime(1500);
				const result = await check(f, jwt, {
					offline: true,
					authorizeIssuance: ({ issuer }) => {
						const mark = issuer.trustChain.trustMarks.find(
							(item) => item.trustMarkType === markType,
						);
						assert.strictEqual(mark?.expiresAt, 1501);
						f.setTime(1501);
						return { validUntil: usesMark ? mark!.expiresAt! : null };
					},
				});
				assert.propContains(
					result,
					usesMark ? { ok: false, error: { reason: "evidence_expired" } } : { ok: true },
				);
			}
			f.setTime(1500);
			const expiring = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey, undefined, {
				exp: 1500.5,
			});
			assert.propContains(
				await check(f, expiring, {
					authorizeIssuance: () => {
						f.setTime(1500.5);
						return { validUntil: null };
					},
				}),
				{ ok: false, error: { reason: "evidence_expired" } },
			);
			const unlimited = await signCredential(
				f.ids.issuer,
				f.protocol.issuer.privateKey,
				undefined,
				{ exp: undefined },
			);
			f.setTime(1500);
			assert.propContains(
				await check(f, unlimited, { authorizeIssuance: () => ({ validUntil: null }) }),
				{ ok: true, value: { validUntil: 5000 } },
			);
			assert.propContains(await check(f, expiring), { ok: true, value: { validUntil: 1500.5 } });
			assert.propContains(
				await check(f, expiring, { authorizeIssuance: () => ({ validUntil: 1500.25 }) }),
				{ ok: true, value: { validUntil: 1500.25 } },
			);
			assert.propContains(
				await check(f, unlimited, {
					// @ts-expect-error Exercise the runtime contract for JavaScript hosts.
					authorizeIssuance: () => true,
				}),
				{
					ok: false,
					error: {
						reason: "adapter_failure",
						description:
							"Return false to deny issuance or { validUntil } to approve it. Use null for validUntil when the approval has no expiry.",
					},
				},
			);
		});
		test("keeps signature, selection and entitlement on the same issuer path", async (assert) => {
			const h = await walletFederation();
			const [originLeaf, , originRoot] = h.chains.get(h.ids.issuer)!;
			const otherId = entityId("https://other-anchor.example");
			const otherFederationKey = await generateSigningKey();
			const rotated = await generateSigningKey();
			const otherSigner = new SigningEntryFixture(otherFederationKey.privateKey);
			const otherRoot = await signEntityStatement(
				{
					...statementPayload(originRoot!),
					iss: otherId,
					sub: otherId,
					jwks: { keys: [otherFederationKey.publicKey] },
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${otherId}/fetch`,
							federation_list_endpoint: `${otherId}/list`,
						},
					},
				},
				otherSigner,
			);
			const otherSubordinate = await signEntityStatement(
				{
					iss: otherId,
					sub: h.ids.issuer,
					iat: 1000,
					exp: 5000,
					jwks: { keys: [h.keys.issuer.publicKey] },
					metadata_policy: {
						openid_credential_issuer: { jwks: { value: { keys: [rotated.publicKey] } } },
					},
				},
				otherSigner,
			);
			const response = (jwt: string) => () =>
				new Response(jwt, { headers: { "content-type": "application/entity-statement+jwt" } });

			h.routes.set(`${otherId}/.well-known/openid-federation`, response(otherRoot));
			h.routes.set(
				`${otherId}/fetch?sub=${encodeURIComponent(h.ids.issuer)}`,
				response(otherSubordinate),
			);
			const both = createTrustAnchorSet([
				{ entityId: h.ids.anchor, jwks: { keys: [h.keys.anchor.publicKey] } },
				{ entityId: otherId, jwks: { keys: [otherFederationKey.publicKey] } },
			]);
			const rotatedJwt = await signCredential(h.ids.issuer, rotated.privateKey);

			const ordinary = adapter(h);
			const attempts: string[] = [];
			const credentialAdapter: Adapter = {
				...ordinary,
				async verify(ctx, signal) {
					attempts.push(ctx.issuer.trustChain.trustAnchorId);
					if (!ctx.keys.keys.some((key) => key.kid === rotated.publicKey.kid))
						return "no_matching_key";
					return ordinary.verify(ctx, signal);
				},
			};
			const options = { ...h.options, credentialAdapter };
			let authorized = 0;
			for (const order of [
				[h.ids.anchor, otherId],
				[otherId, h.ids.anchor],
			]) {
				const ec = await signEntityStatement(
					{ ...statementPayload(originLeaf!), authority_hints: order },
					new SigningEntryFixture(h.keys.issuer.privateKey),
				);
				h.routes.set(`${h.ids.issuer}/.well-known/openid-federation`, response(ec));
				const result = await CredentialVerifierRole.verifyFederatedCredential(rotatedJwt, both, {
					...options,
					authorizeIssuance: ({ issuer }) => {
						authorized++;
						assert.strictEqual(issuer.trustChain.trustAnchorId, otherId);
						return { validUntil: null };
					},
				});
				assert.propContains(result, {
					ok: true,
					value: {
						signingKey: rotated.publicKey,
						issuer: { trustChain: { trustAnchorId: otherId } },
					},
				});
			}
			assert.strictEqual(authorized, 2);
			attempts.length = 0;
			const selected = await CredentialVerifierRole.verifyFederatedCredential(rotatedJwt, both, {
				...options,
				chainSelection: (chains) => chains.find((c) => c.trustAnchorId === h.ids.anchor)!,
			});
			assert.propContains(selected, { ok: false, error: { reason: "no_matching_key" } });
			assert.deepEqual([...attempts], [h.ids.anchor]);
			attempts.length = 0;
			const exhausted = await CredentialVerifierRole.verifyFederatedCredential(rotatedJwt, both, {
				...options,
				credentialAdapter: {
					...ordinary,
					verify: ({ issuer }) => {
						attempts.push(issuer.trustChain.trustAnchorId);
						return "no_matching_key";
					},
				},
			});
			assert.propContains(exhausted, { ok: false, error: { reason: "no_matching_key" } });
			assert.deepEqual([...attempts].sort(), [otherId, h.ids.anchor].sort());
			let calls = 0;
			const terminal = await CredentialVerifierRole.verifyFederatedCredential(rotatedJwt, both, {
				...options,
				credentialAdapter: {
					...ordinary,
					verify: () => {
						calls++;
						return undefined;
					},
				},
			});
			assert.propContains(terminal, { ok: false, error: { reason: "signature_invalid" } });
			assert.strictEqual(calls, 1);
			function assertStoppedAtSigningAnchor() {
				// Concurrent discovery may try the anchor without the matching key first.
				const expected = attempts[0] === h.ids.anchor ? [h.ids.anchor, otherId] : [otherId];
				assert.deepEqual([...attempts], expected, "verification stops at the signing anchor");
			}
			attempts.length = 0;
			const disallowed = await CredentialVerifierRole.verifyFederatedCredential(rotatedJwt, both, {
				...options,
				allowedAlgorithms: [],
			});
			assert.propContains(disallowed, { ok: false, error: { reason: "algorithm_disallowed" } });
			assertStoppedAtSigningAnchor();
			attempts.length = 0;
			const denied = await CredentialVerifierRole.verifyFederatedCredential(rotatedJwt, both, {
				...options,
				authorizeIssuance: () => {
					authorized++;
					return false;
				},
			});
			assert.propContains(denied, { ok: false, error: { reason: "entitlement_denied" } });
			assert.strictEqual(authorized, 3);
			assertStoppedAtSigningAnchor();
		});
		test("bounds each callback independently and distinguishes failure reasons", async (assert) => {
			const f = await walletFederation();
			const jwt = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey, chainFor(f));
			const ordinary = adapter(f);
			const delay = () => new Promise<void>((resolve) => setTimeout(resolve, 45));
			const result = await check(f, jwt, {
				offline: true,
				httpTimeoutMs: 100,
				credentialAdapter: {
					async inspect(input, signal) {
						await delay();
						return ordinary.inspect(input, signal);
					},
					async verify(ctx, signal) {
						await delay();
						return ordinary.verify(ctx, signal);
					},
				},
				authorizeIssuance: async () => {
					await delay();
					return { validUntil: null };
				},
			});
			assert.true(result.ok);
			for (const [inspect, reason] of [
				[() => new Promise<never>(() => {}), "timeout"],
				[
					() => {
						throw new Error("private diagnostic");
					},
					"adapter_failure",
				],
			] as const) {
				const outcome = await check(f, jwt, {
					httpTimeoutMs: 10,
					credentialAdapter: { ...ordinary, inspect },
				});
				assert.propContains(outcome, { ok: false, error: { reason } });
				assert.false(JSON.stringify(outcome).includes("private diagnostic"));
			}
			assert.propContains(await check(f, jwt, { signal: AbortSignal.abort() }), {
				ok: false,
				error: { reason: "cancelled" },
			});
		});

		test("passes authenticated entitlement inputs and contains denial, cancellation and expiration", async (assert) => {
			const f = await walletFederation();
			const jwt = await signCredential(f.ids.issuer, f.protocol.issuer.privateKey, chainFor(f));
			assert.false(
				(
					await check(f, jwt, {
						offline: true,
						authorizeIssuance: ({ credential, credentialType: type, format, issuer, offline }) => {
							assert.strictEqual(credential, jwt);
							assert.strictEqual(type, credentialType);
							assert.strictEqual(format, "dc+sd-jwt");
							assert.strictEqual(offline, true);
							assert.strictEqual(issuer.metadata.credential_issuer, f.ids.issuer);
							assert.true(Array.isArray(issuer.trustChain.trustMarks));
							return false;
						},
					})
				).ok,
			);
			assert.false(
				(
					await check(f, jwt, {
						offline: true,
						authorizeIssuance: () => {
							f.setTime(5000);
							return { validUntil: null };
						},
					})
				).ok,
			);
			f.setTime(1500);
			assert.false(
				(
					await check(f, jwt, {
						httpTimeoutMs: 10,
						credentialAdapter: { ...adapter(f), inspect: () => new Promise(() => {}) },
					})
				).ok,
			);
			const controller = new AbortController();
			assert.false(
				(
					await check(f, jwt, {
						offline: true,
						signal: controller.signal,
						credentialAdapter: {
							...adapter(f),
							verify: () => {
								controller.abort();
								return new Promise(() => {});
							},
						},
					})
				).ok,
			);
		});
	});
};
