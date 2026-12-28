/** Exercise one extracted guide example with signed federation evidence and isolated host state. */
import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";
import { pathToFileURL } from "node:url";
import {
	CredentialIssuerRole,
	CredentialVerifierProviderRole,
	WalletInstance,
} from "@oidfed/wallet";
import { FixtureCrypto, SigningEntryFixture } from "../tap/fixtures/software-crypto.ts";
import { atomicCache } from "../tap/fixtures/status-cache.ts";
import {
	hierarchicalWalletFederation,
	walletFederation,
	walletQuery,
} from "../tap/fixtures/wallet.ts";
import { token } from "../tap/packages/wallet/fixtures.ts";

const [name, file] = process.argv.slice(2);
const { example } = await import(pathToFileURL(file));
const providerId = "https://wallet-provider.example";
const createFederation =
	name === "discoverOfflineProvider" ? hierarchicalWalletFederation : walletFederation;
const f = await createFederation({
	providerId,
	verifierId: name === "cachedLigoWiki" ? "https://op.umu.example" : "https://car-rental.example",
	verifierProvider: "delegated",
	verifierOverride: { credential_verifier_providers: [providerId] },
});
const { engine } = f.options;
const config = { engine, trustAnchors: f.anchors, httpClient: f.httpClient, clock: f.clock };
const wallet = new WalletInstance(config);
const providerSigner = new SigningEntryFixture(f.protocol.provider.privateKey);
const holder = new SigningEntryFixture(f.protocol.issuer.privateKey);
const client = f.requestPayload.client_id;
const uri = f.ids.verifier + "/request";
const outer = { client_id: client, request_uri: uri };
const terminalClient = "verifier_attestation:" + f.ids.verifier;

// Some examples use the host's default fetch and wall clock. No request leaves this process.
globalThis.fetch = f.httpClient;
Date.now = () => f.clock.now() * 1000;

function checked(result) {
	assert.ok(result.ok, result.error?.description);
	return result.value;
}
const signedRequest = (claims = {}, header = {}, key = f.protocol.verifier.privateKey) =>
	token({ ...f.requestPayload, ...claims }, key, "oauth-authz-req+jwt", header);
const signWallet = () =>
	token(
		{
			iss: providerId,
			sub: "wallet-solution",
			exp: 2000,
			iat: 1500,
			cnf: { jwk: f.protocol.issuer.publicKey },
		},
		f.protocol.provider.privateKey,
		"oauth-client-attestation+jwt",
	);
async function verifyIssued(jwt, subject) {
	const result = checked(
		await CredentialIssuerRole.verifyWalletAttestation(jwt, f.anchors, {
			...f.options,
			walletProfile: "draft-06",
		}),
	);
	assert.equal(result.provider.entityId, providerId);
	assert.equal(result.attestation.iat, 1500);
	assert.equal(result.attestation.sub, subject);
	assert.deepEqual(result.attestation.cnf.jwk, f.protocol.issuer.publicKey);
}
async function verifyRequest(jwt, id = client, options) {
	const prepared = checked(
		await wallet.prepareAuthorizationRequest({ client_id: id, request: jwt }, options),
	);
	return checked(await wallet.completeAuthorizationRequest(prepared, jwt));
}
async function issueTerminal() {
	return checked(
		await CredentialVerifierProviderRole.createVerifierAttestation(
			providerId,
			{ sub: f.ids.verifier, exp: 1800, cnf: { jwk: holder.signer.publicJwk } },
			providerSigner,
			f.anchors,
			f.options,
		),
	);
}

const cases = {
	async cachedLigoWiki() {
		const { discoverUmeaOp } = await example(
			FixtureCrypto.fromJWK(f.keys.server.privateKey),
			f.anchors,
		);
		checked(await discoverUmeaOp());
		const reads = f.requests.length;
		assert.ok(reads > 0);
		checked(await discoverUmeaOp());
		assert.equal(f.requests.length, reads);
	},
	async discoverCarRental() {
		assert.equal(checked(await example(engine, f.anchors)).entityId, f.ids.verifier);
	},
	async discoverParticipants() {
		const result = await example(engine, f.ids.issuer, providerId, f.anchors);
		assert.equal(result.issuer.entityId, f.ids.issuer);
		assert.equal(result.issuer.authorizationServers[0].entityId, f.ids.issuer);
		assert.equal(result.provider.entityId, providerId);
	},
	async discoverOfflineVerifier() {
		const result = await example(engine, f.anchors, f.chains.get(f.ids.verifier), f.entityConfigurations);
		assert.equal(checked(result).entityId, f.ids.verifier);
		assert.equal(f.requests.length, 0);
	},
	async discoverOfflineProvider() {
		const result = await example(
			engine,
			providerId,
			f.anchors,
			f.chains.get(providerId),
			f.intermediate.id,
			f.entityConfigurations.get(f.intermediate.id),
		);
		assert.equal(checked(result).entityId, providerId);
		assert.equal(f.requests.length, 0);
	},
	async attestWallet() {
		await verifyIssued(
			checked(await example(engine, providerSigner, f.protocol.issuer.publicKey, 2000)),
			"wallet-solution",
		);
	},
	async issueWalletAttestation() {
		await verifyIssued(
			checked(
				await example(
					engine,
					providerId,
					"provisioned-wallet",
					f.protocol.issuer.publicKey,
					providerSigner,
				),
			),
			"provisioned-wallet",
		);
	},
	async checkWalletProvider() {
		assert.equal(
			checked(await example(engine, await signWallet(), f.anchors, f.httpClient)).provider.entityId,
			providerId,
		);
	},
	async inspectKeyAssurance() {
		const jwt = await token(
			{ iat: 1500, attested_keys: [f.protocol.issuer.publicKey] },
			f.protocol.provider.privateKey,
			"key-attestation+jwt",
			{ trust_chain: f.chains.get(providerId) },
		);
		const claims = await example(jwt, f.anchors, f.options, {
			proof_types_supported: { attestation: { proof_signing_alg_values_supported: ["ES256"] } },
		});
		assert.deepEqual(claims.attested_keys, [f.protocol.issuer.publicKey]);
	},
	async statusDeadline() {
		const uri = providerId + "/status";
		const jwt = await token(
			{ sub: uri, iat: 1500, exp: 1700, status_list: { bits: 1, lst: "eNpjAgAAAwAD" } },
			f.protocol.provider.privateKey,
			"statuslist+jwt",
			{ kid: providerSigner.kid },
		);
		f.routes.set(
			uri,
			() => new Response(jwt, { headers: { "content-type": "application/statuslist+jwt" } }),
		);
		const options = {
			engine,
			httpClient: f.httpClient,
			clock: f.clock,
			cache: { scope: "guide", store: atomicCache(f.clock).store, maxAgeSeconds: 5 },
			resolveSignerKeys: () => ({ keys: [f.protocol.provider.publicKey] }),
		};
		const input = { attesterId: providerId, status: { status_list: { idx: 0, uri } } };
		assert.equal(await example(options, input, 1600), 1505);
		assert.equal(await example(options, { ...input, offline: true }, 1502), 1502);
		f.setTime(1504);
		assert.equal(await example(options, { ...input, offline: true }, 1600), 1505);
		f.setTime(1505);
		await assert.rejects(
			example(options, { ...input, offline: true }, 1600),
			/Status not accepted/,
		);
	},
	async verifyPresentationRequest() {
		const jwt = await signedRequest();
		const noRetrieval = () => assert.fail("unexpected retrieval");
		checked(await example(engine, { client_id: client, request: jwt }, f.anchors, noRetrieval));
		checked(
			await example(engine, outer, f.anchors, async (location) => {
				assert.equal(location, uri);
				return jwt;
			}),
		);
		await assert.rejects(
			example(engine, { ...outer, request_uri_method: "post" }, f.anchors, noRetrieval),
			/POST/,
		);
	},
	async receivePresentationRequest() {
		const nonces = new Set();
		for (const echo of ["match", "missing", "wrong"]) {
			let processed = false;
			const call = example(engine, client, uri, f.anchors, {
				async postRequestObject(location, body) {
					assert.equal(location, uri);
					const sent = body.get("wallet_nonce");
					assert.ok(sent && !nonces.has(sent));
					nonces.add(sent);
					return signedRequest(
						echo === "missing" ? {} : { wallet_nonce: echo === "match" ? sent : "other" },
					);
				},
				async process(result) {
					processed = true;
					assert.equal(result.request.nonce, "session-nonce");
				},
			});
			if (echo === "match") await call;
			else await assert.rejects(call, /wallet_nonce does not match/);
			assert.equal(processed, echo === "match");
		}
	},
	async checkResponseRedirect() {
		const validated = await verifyRequest(await signedRequest());
		checked(await example(wallet, validated, f.ids.verifier + "/done"));
		await assert.rejects(example(wallet, validated, f.ids.verifier + "/other"));
	},
	async exactFrameworkQuery() {
		const policy = example(isDeepStrictEqual);
		const context = {
			request: { dcql_query: walletQuery },
			activeQueries: [walletQuery],
			authorizedScenarios: [walletQuery],
		};
		assert.equal(policy(context), true);
		assert.equal(policy({ ...context, authorizedScenarios: [] }), false);
	},
	async prepareTerminalRequest() {
		const jwt = checked(
			await example(
				providerId,
				f.ids.verifier,
				providerSigner,
				holder,
				f.anchors,
				f.options,
				f.requestPayload,
				1800,
			),
		);
		const result = await verifyRequest(jwt, terminalClient);
		assert.equal(result.verifierAttestation.claims.service_area, "north");
		const prepared = checked(
			await wallet.prepareAuthorizationRequest({ ...outer, client_id: terminalClient }),
		);
		const [header, payload] = jwt.split(".");
		const forged = await signedRequest(
			JSON.parse(Buffer.from(payload, "base64url")),
			JSON.parse(Buffer.from(header, "base64url")),
		);
		assert.equal((await wallet.completeAuthorizationRequest(prepared, forged)).ok, false);
	},
	async verifyPlatformRequest() {
		const origin = "https://reader.example";
		const { response_uri, ...base } = f.requestPayload;
		const jwt = await token(
			{
				...base,
				response_mode: "dc_api",
				expected_origins: [origin],
				aud: "https://self-issued.me/v2",
			},
			f.protocol.verifier.privateKey,
			"oauth-authz-req+jwt",
		);
		const input = { protocol: "openid4vp-v1-signed", data: { request: jwt } };
		const result = await example(wallet, input, origin);
		assert.equal(result.nonce, base.nonce);
		assert.equal(result.audience, "origin:" + origin);
		await assert.rejects(example(wallet, input, "https://other.example"));
	},
	async validateRequest() {
		const jwt = await signedRequest({ wallet_nonce: "expected" });
		checked(await example(engine, outer, jwt, f.anchors, "expected"));
		assert.equal((await example(engine, outer, jwt, f.anchors, "different")).ok, false);
	},
	async identifyWalletProvider() {
		const issuer = new CredentialIssuerRole({
			trustAnchors: f.anchors,
			options: { walletProfile: "draft-06" },
		});
		await issuer.initialize({
			entityId: f.ids.issuer,
			crypto: FixtureCrypto.fromJWK(f.keys.issuer.privateKey),
			options: f.options,
		});
		const jwt = await token(
			{ sub: "wallet-solution", exp: 2000, iat: 1500, cnf: { jwk: f.protocol.issuer.publicKey } },
			f.protocol.provider.privateKey,
			"oauth-client-attestation+jwt",
			{ trust_chain: f.chains.get(providerId) },
		);
		assert.deepEqual(await example(issuer, jwt), { providerId, claimedIssuer: undefined });
		assert.deepEqual(await example(issuer, await signWallet()), { providerId, claimedIssuer: providerId });
	},
	async receiveInline() {
		const chain = f.chains.get(f.ids.verifier);
		const offline = { ...config, offline: true };
		const jwt = await signedRequest({ trust_chain: chain });
		assert.equal(checked(await example(offline, client, jwt)).request.nonce, "session-nonce");
		const terminalHeader = { jwt: await issueTerminal() };
		const terminalRequest = (claims, header) =>
			signedRequest(
				{ client_id: terminalClient, ...claims },
				{ ...terminalHeader, ...header },
				f.protocol.issuer.privateKey,
			);
		const localChain = await terminalRequest({}, { trust_chain: chain });
		assert.equal(
			checked(await example(offline, terminalClient, localChain)).verifierAttestation.claims.sub,
			f.ids.verifier,
		);
		const payloadOnly = await terminalRequest({ trust_chain: chain }, {});
		const ignored = await example(offline, terminalClient, payloadOnly);
		assert.equal(ignored.ok, false);
		assert.match(ignored.error.description, /chain/i);
		assert.equal(f.requests.length, 0);
	},
	async signAtTerminal() {
		const input = {
			verifierId: f.ids.verifier,
			request: f.requestPayload,
			verifierAttestation: await issueTerminal(),
			instanceSigner: holder,
		};
		const jwt = checked(await example({ ...config, ...f.options }, input));
		assert.equal(
			(await verifyRequest(jwt, terminalClient)).verifierAttestation.claims.sub,
			f.ids.verifier,
		);
	},
};
assert.ok(Object.hasOwn(cases, name), `Missing runtime case for ${name}`);
await cases[name]();
