/** Exercise RFC 9964 public APIs with real keys, HTTPS discovery, and independent relying-party policy. */

import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import {
	createClientAssertion,
	type EntityId,
	entityId,
	type FederationArtifact,
	type FederationOptions,
	type JWK,
	prepareProtocolJwkSet,
	preparePublicJwkSet,
	type Result,
	resolveTrustChains,
	signEntityStatement,
	signTrustMark,
	validateTrustChain,
	verifyClientAssertion,
	verifyEntityStatement,
	verifyHistoricalKeysResponse,
} from "@oidfed/core";
import {
	assertPublicJwk,
	assertVerificationKey,
	type BuiltinJwsAlgorithm,
	decodeBase64url,
	encodeBase64url,
	jwkThumbprint,
	ML_DSA_ALGORITHMS,
	type MlDsaAlgorithm,
	samePublicKey,
} from "@oidfed/crypto";
import { createJoseEngine } from "@oidfed/crypto/jose";
import { createWebCryptoEngine, SoftwareSigner } from "@oidfed/crypto/web";
import {
	authenticateWalletRequest,
	CredentialIssuerRole,
	WalletInstance,
	WalletProviderRole,
} from "@oidfed/wallet";
import { describe, expect, it } from "vitest";
import { handler as keygen } from "../../../tools/cli/src/commands/keygen.js";
import { handler as sign } from "../../../tools/cli/src/commands/sign.js";
import { handler as verify } from "../../../tools/cli/src/commands/verify.js";
import { JsonFormatter } from "../../../tools/cli/src/output/json.js";
import { createLogger } from "../../../tools/cli/src/util/logger.js";
import { generateSigningKey, SigningEntryFixture } from "../../tap/fixtures/software-crypto.js";
import {
	type AuthorityEntityInstance,
	getAuthorityEntity,
	getOidcClientEntity,
	launchFederation,
} from "../helpers/launcher.js";
import { hierarchicalTopology } from "../topologies/hierarchical.js";
import { singleAnchorTopology } from "../topologies/single-anchor.js";

function value<T>(result: Result<T>) {
	if (!result.ok) throw new Error(result.error.description);
	return result.value;
}

// The normal Node 22 suite exercises the unsupported path. The dedicated CI run always executes every positive case.
const native =
	// biome-ignore lint/suspicious/noUndeclaredEnvVars: This standalone Vitest run is not cached by Turbo.
	process.env.OIDFED_REQUIRE_ML_DSA === "1" || Number(process.versions.node.split(".")[0]) >= 24;
const vectors = JSON.parse(
	readFileSync(new URL("../../tap/fixtures/rfc9964.json", import.meta.url), "utf8"),
) as { jwk: JWK & { alg: MlDsaAlgorithm; kid: string }; jws: string }[];
const classical = createWebCryptoEngine();
const providerId = "https://provider.ofed.test";
const anchorId = "https://ta.ofed.test";
const rpId = "https://rp2.ofed.test";

it.runIf(!native)(
	"reports unsupported native ML-DSA verification on the baseline runtime",
	async () => {
		for (const { jwk } of vectors) {
			const engine = createWebCryptoEngine(undefined, { algorithms: [jwk.alg] });
			await expect(engine.validatePublicKey(jwk, jwk.alg)).rejects.toMatchObject({
				code: "UNSUPPORTED_ALGORITHM",
			});
		}
	},
);

it.runIf(!native)("reports unsupported CLI key generation and signing on Node 22", async () => {
	const deps = {
		formatter: new JsonFormatter(),
		logger: createLogger({ quiet: true, verbose: false }),
	};
	for (const { jwk } of vectors) {
		// RFC 9964 Appendix A uses a public, all-zero test seed.
		const readFile = async (path: string) =>
			JSON.stringify(
				path === "key" ? { ...jwk, priv: encodeBase64url(new Uint8Array(32)) } : { iss: anchorId },
			);
		for (const result of [
			await keygen({ algorithm: jwk.alg, publicOnly: true }, deps),
			await sign(
				{ algorithm: jwk.alg, keyPath: "key", payloadPath: "payload" },
				{ ...deps, readFile },
			),
		])
			expect(result).toMatchObject({ ok: false, error: { code: "ERR_UNSUPPORTED_ALG" } });
	}
});

/** A nonexistent grant distinguishes authenticated clients from rejected assertions. */
async function tokenError(client: EntityId, issuer: EntityId, assertion: string) {
	const response = await fetch(`${issuer}/token`, {
		method: "POST",
		body: new URLSearchParams({
			client_id: client,
			grant_type: "authorization_code",
			code: "nonexistent-grant",
			redirect_uri: `${client}/callback`,
			client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
			client_assertion: assertion,
		}),
	});
	return response.json();
}

/** Send the actual attestation header through Node's HTTP parser with a known header budget. */
async function postAttestation(attestation: string, maxHeaderSize: number) {
	const server = createServer({ maxHeaderSize }, (req, res) => {
		res.writeHead(req.headers["oauth-client-attestation"] === attestation ? 204 : 400).end();
	});
	server.listen(0, "127.0.0.1");
	try {
		await once(server, "listening");
		const { port } = server.address() as AddressInfo;
		const response = await fetch(`http://127.0.0.1:${port}/token`, {
			method: "POST",
			headers: { "OAuth-Client-Attestation": attestation },
		});
		await response.arrayBuffer();
		return response.status;
	} finally {
		await new Promise<void>((resolve, reject) =>
			server.close((err) => (err ? reject(err) : resolve())),
		);
	}
}

/** Publish the new key before activation, then verify the retired key in signed history. */
async function checkRotation(
	anchor: AuthorityEntityInstance,
	issuer: EntityId,
	algorithm: MlDsaAlgorithm,
	options: FederationOptions,
) {
	const ring = anchor.crypto.keyring;
	const next = new SigningEntryFixture((await generateSigningKey(algorithm)).privateKey);
	await ring.publish("federation", next.signer);
	const overlap = await ring.entry("federation");
	expect(overlap.publishedJwks.keys).toHaveLength(2);
	const oldStatement = await anchor.server.getEntityConfiguration();
	await ring.activate("federation", next.kid);
	await ring.retire("federation", overlap.signer.publicJwk.kid);
	const history = value(
		await verifyHistoricalKeysResponse(
			await anchor.server.getHistoricalKeys(),
			next.publishedJwks,
			{ ...options, expectedIssuer: issuer },
		),
	);
	expect(history.keys[0]?.kid).toBe(overlap.signer.publicJwk.kid);
	value(await verifyEntityStatement(oldStatement, { keys: history.keys }, options));
}

describe.runIf(native)("RFC 9964 interoperability", () => {
	it("requires explicit algorithm permission for the selected federation artifact", async () => {
		const algorithm = "ML-DSA-65";
		const signer = new SigningEntryFixture((await generateSigningKey(algorithm)).privateKey);
		const legacy = new SigningEntryFixture((await generateSigningKey()).privateKey);
		const algorithms = ["ES256", algorithm] as const;
		const policy = {
			engine: createWebCryptoEngine(undefined, { algorithms }),
			allowedFederationAlgorithms: algorithms,
			allowedAlgorithmsForArtifact: (artifact: FederationArtifact) =>
				artifact === "entity-configuration" || artifact === "subordinate-statement"
					? algorithms
					: ["ES256"],
		};
		const payload = {
			iss: anchorId,
			sub: anchorId,
			iat: 1000,
			exp: 9999999999,
			jwks: signer.publishedJwks,
		};
		const jwt = await signEntityStatement(payload, signer, {
			...policy,
			artifact: "entity-configuration",
		});
		value(
			await verifyEntityStatement(jwt, signer.publishedJwks, {
				...policy,
				artifact: "entity-configuration",
			}),
		);
		const mark = {
			...policy,
			issuer: anchorId,
			subject: rpId,
			trustMarkType: `${anchorId}/membership`,
		};
		await expect(signTrustMark({ ...mark, signer })).rejects.toMatchObject({
			code: "UNSUPPORTED_ALGORITHM",
		});
		const signedMark = await signTrustMark({ ...mark, signer: legacy });
		value(
			await verifyEntityStatement(
				signedMark,
				{ keys: [{ kty: "unrecognized" }, ...legacy.publishedJwks.keys] },
				{ ...policy, artifact: "trust-mark", expectedTyp: "trust-mark+jwt" },
			),
		);
		for (const alt of ["ML-DSA-44", "ML-DSA-87"] as const) {
			const other = new SigningEntryFixture((await generateSigningKey(alt)).privateKey);
			await expect(
				signEntityStatement(payload, other, { ...policy, artifact: "entity-configuration" }),
			).rejects.toMatchObject({ code: "UNSUPPORTED_ALGORITHM" });
		}
		const assertion = await createClientAssertion(rpId, anchorId, signer, {
			engine: policy.engine,
			allowedAlgorithms: [algorithm],
		});
		const verifyAssertion = (allowedAlgorithms: string[]) =>
			verifyClientAssertion(assertion, signer.publishedJwks, anchorId, {
				engine: policy.engine,
				allowedAlgorithms,
			});
		expect(value(await verifyAssertion([algorithm])).clientId).toBe(rpId);
		expect((await verifyAssertion(["ES256"])).ok).toBe(false);
	});

	it.each(vectors)(
		"verifies the Appendix A.1 signature and thumbprint for $jwk.alg",
		async ({ jwk, jws }) => {
			const algorithms = [jwk.alg];
			const [header, payload, signature] = jws.split(".");
			for (const engine of [
				createWebCryptoEngine(undefined, { algorithms }),
				createJoseEngine(undefined, { algorithms }),
			]) {
				expect(encodeBase64url(await jwkThumbprint(engine, jwk))).toBe(jwk.kid);
				const input = {
					algorithm: jwk.alg,
					key: jwk,
					signingInput: new TextEncoder().encode(`${header}.${payload}`),
					signature: decodeBase64url(signature ?? ""),
				};
				expect(await engine.verify(input)).toBe(true);
				expect(await engine.verify({ ...input, signature: input.signature.slice(1) })).toBe(false);
			}
			for (const invalid of [
				{ ...jwk, priv: "" },
				{ ...jwk, alg: undefined },
				{ ...jwk, pub: "AA" },
			]) {
				expect(preparePublicJwkSet({ keys: [invalid] }).ok).toBe(false);
				expect(prepareProtocolJwkSet({ keys: [invalid] }).ok).toBe(false);
			}
			expect(() => assertPublicJwk({ ...jwk, priv: "" })).toThrow();
			expect(() => assertPublicJwk({ ...jwk, alg: undefined })).toThrow();
			expect(() => assertPublicJwk({ ...jwk, pub: "AA" })).toThrow();
			const other = jwk.alg === "ML-DSA-44" ? "ML-DSA-65" : "ML-DSA-44";
			expect(() => assertVerificationKey(jwk, other)).toThrow();
			expect(samePublicKey(jwk, { ...jwk, alg: other })).toBe(false);
			expect(
				() => new SoftwareSigner({ ...jwk, priv: encodeBase64url(new Uint8Array(2560)) }),
			).toThrow();
			const mismatched = new SoftwareSigner({
				...jwk,
				priv: encodeBase64url(new Uint8Array(32).fill(1)),
			});
			await expect(mismatched.sign(new Uint8Array([1]))).rejects.toMatchObject({
				code: "MALFORMED_KEY",
			});
		},
	);

	it.each(ML_DSA_ALGORITHMS)(
		"round-trips CLI commands for %s with both key sources",
		async (algorithm) => {
			const deps = {
				formatter: new JsonFormatter(),
				logger: createLogger({ quiet: true, verbose: false }),
			};
			const pair = JSON.parse(value(await keygen({ algorithm, publicOnly: false }, deps)));
			expect(pair.publicKey).not.toHaveProperty("priv");
			expect(
				JSON.parse(value(await keygen({ algorithm, publicOnly: true }, deps))).keys[0],
			).not.toHaveProperty("priv");
			const payload = {
				iss: anchorId,
				sub: anchorId,
				iat: 1000,
				exp: 9999999999,
				jwks: { keys: [pair.publicKey] },
			};
			const jwt = value(
				await sign(
					{ algorithm, keyPath: "key", payloadPath: "payload" },
					{
						...deps,
						readFile: async (path) => JSON.stringify(path === "key" ? pair.privateKey : payload),
					},
				),
			);
			const verifyDeps = {
				...deps,
				httpClient: async () =>
					new Response(jwt, { headers: { "content-type": "application/entity-statement+jwt" } }),
				readFile: async () => JSON.stringify(payload.jwks),
			};
			for (const source of [{ jwksFile: "public" }, { entityId: anchorId }]) {
				expect((await verify({ jwt, algorithm, ...source }, verifyDeps)).ok).toBe(true);
				expect((await verify({ jwt, ...source }, verifyDeps)).ok).toBe(false);
			}
		},
	);

	it("independently restricts target and discovered configuration signatures during rotation", async () => {
		const es = new SigningEntryFixture((await generateSigningKey()).privateKey);
		const pq = new SigningEntryFixture((await generateSigningKey("ML-DSA-44")).privateKey);
		const jwks = { keys: [es.signer.publicJwk, pq.signer.publicJwk] };
		const claims = { iss: anchorId, sub: anchorId, jwks, iat: 1000, exp: 9999999999 };
		const signed = (signer: SigningEntryFixture, sub: string) =>
			signEntityStatement({ ...claims, sub }, signer, {
				allowedFederationAlgorithms: [signer.alg],
			});
		const deps = (configuration: string) => ({
			formatter: new JsonFormatter(),
			logger: createLogger({ quiet: true, verbose: false }),
			httpClient: async () =>
				new Response(configuration, {
					headers: { "content-type": "application/entity-statement+jwt" },
				}),
			readFile: async () => JSON.stringify(jwks),
		});
		const target = await signed(pq, rpId);
		const classicalSource = deps(await signed(es, anchorId));
		expect((await verify({ jwt: target, algorithm: pq.alg }, classicalSource)).ok).toBe(true);
		expect((await verify({ jwt: target, algorithm: es.alg }, classicalSource)).ok).toBe(false);
		expect(
			(
				await verify(
					{ jwt: target, algorithm: pq.alg, configurationAlgorithm: pq.alg },
					classicalSource,
				)
			).ok,
		).toBe(false);
		const pqSource = deps(await signed(pq, anchorId));
		const args = { jwt: await signed(es, rpId), algorithm: es.alg };
		expect((await verify(args, pqSource)).ok).toBe(false);
		expect((await verify({ ...args, configurationAlgorithm: pq.alg }, pqSource)).ok).toBe(true);
		expect(
			(await verify({ ...args, configurationAlgorithm: pq.alg, jwksFile: "file" }, pqSource)).ok,
		).toBe(false);
	});

	it("validates a classical leaf through an ML-DSA intermediate", async () => {
		const intermediate = "https://ia-edu.ofed.test";
		const bed = await launchFederation(hierarchicalTopology, {
			signingAlgorithms: new Map([[intermediate, "ML-DSA-65"]]),
		});
		try {
			const algorithms = ["ES256", "ML-DSA-65"] as const;
			const options = {
				engine: createWebCryptoEngine(undefined, { algorithms }),
				allowedFederationAlgorithms: algorithms,
			};
			const leaf = entityId(`https://op-uni.ofed.test:${bed.server.port}`);
			const resolution = await resolveTrustChains(leaf, bed.trustAnchors, options);
			const chain = resolution.chains[0]?.statements;
			expect(chain).toHaveLength(4);
			if (!chain) throw Error("No intermediate chain");
			expect((await validateTrustChain(chain, bed.trustAnchors, options)).valid).toBe(true);
			expect((await validateTrustChain(chain, bed.trustAnchors, { engine: classical })).valid).toBe(
				false,
			);
		} finally {
			await bed.close();
		}
	});

	it.each([
		...ML_DSA_ALGORITHMS.map((algorithm) => ({ assertion: algorithm, federation: algorithm })),
		{ assertion: "ML-DSA-44", federation: "ES256" } as const,
	])(
		"applies OP token policy to a $assertion RP assertion after $federation registration",
		async ({ assertion, federation }) => {
			const bed = await launchFederation(singleAnchorTopology, {
				...(federation === "ES256" ? {} : { signingAlgorithms: new Map([[rpId, federation]]) }),
				clientAssertionAlgorithms: new Map([[rpId, assertion]]),
			});
			try {
				const client = entityId(`${rpId}:${bed.server.port}`);
				const issuer = entityId(`https://op.ofed.test:${bed.server.port}`);
				const rp = getOidcClientEntity(bed.entities, rpId);
				value(
					await rp.oidcClient.explicitlyRegister(issuer, {
						trustAnchors: bed.trustAnchors,
					}),
				);
				const jwt = await rp.oidcClient.createClientAssertion(issuer);
				const verified = await verifyClientAssertion(
					jwt,
					{ keys: rp.keys.additionalProtocolPublic },
					issuer,
					{
						engine: createWebCryptoEngine(undefined, { algorithms: [assertion] }),
						allowedAlgorithms: [assertion],
					},
				);
				expect(value(verified).clientId).toBe(client);
				expect(await tokenError(client, issuer, jwt)).toMatchObject({
					error: "invalid_client",
				});
				const control = await createClientAssertion(
					client,
					issuer,
					new SigningEntryFixture(rp.keys.protocolSigning),
					{
						engine: classical,
					},
				);
				expect(await tokenError(client, issuer, control)).toMatchObject({
					error: "invalid_grant",
				});
			} finally {
				await bed.close();
			}
		},
	);

	it.each(ML_DSA_ALGORITHMS)(
		"resolves a federation and authenticates a Wallet Attestation with %s",
		async (algorithm) => {
			const protocolKey = new SigningEntryFixture((await generateSigningKey("ES256")).privateKey);
			const pqProtocol = new SigningEntryFixture((await generateSigningKey(algorithm)).privateKey);
			const providerMetadata = {
				vp_formats_supported: { "dc+sd-jwt": {} },
				jwks: { keys: [protocolKey.signer.publicJwk, pqProtocol.signer.publicJwk] },
			};
			const topology = {
				...singleAnchorTopology,
				entities: [
					...singleAnchorTopology.entities,
					{
						id: providerId,
						role: "leaf" as const,
						authorityHints: [anchorId],
						metadata: { openid_wallet_provider: providerMetadata },
					},
				],
			};
			// Exercise both mixed directions. ML-DSA-87 additionally covers the largest all-ML-DSA chain.
			const anchorAlg = algorithm === "ML-DSA-65" ? "ES256" : algorithm;
			const bed = await launchFederation(topology, {
				signingAlgorithms: new Map<string, BuiltinJwsAlgorithm>([
					[anchorId, anchorAlg],
					[providerId, algorithm],
					[rpId, algorithm],
				]),
			});
			try {
				const allowedFederationAlgorithms = ["ES256", algorithm] as const;
				const engine = createWebCryptoEngine(undefined, {
					algorithms: allowedFederationAlgorithms,
				});
				const options = { engine, allowedFederationAlgorithms };
				const id = (host: string) => entityId(`${host}:${bed.server.port}`);
				const provider = id(providerId);
				const resolution = await resolveTrustChains(provider, bed.trustAnchors, options);
				const chain = resolution.chains[0]?.statements;
				expect(chain, resolution.errors?.map((e) => e.description).join(", ")).toBeDefined();
				if (!chain) throw Error("No provider chain");
				expect((await validateTrustChain(chain, bed.trustAnchors, options)).valid).toBe(true);
				expect(
					(await validateTrustChain(chain, bed.trustAnchors, { engine: classical })).valid,
				).toBe(false);
				const rp = getOidcClientEntity(bed.entities, rpId);
				value(
					await rp.oidcClient.explicitlyRegister(id("https://op.ofed.test"), {
						trustAnchors: bed.trustAnchors,
						...options,
					}),
				);
				const walletOptions = {
					...options,
					walletProfile: "draft-06" as const,
					trustAnchors: bed.trustAnchors,
					trustChain: chain,
					allowedAlgorithms: allowedFederationAlgorithms,
				};
				for (const signer of [protocolKey, pqProtocol]) {
					const attestation = value(
						await WalletProviderRole.createWalletAttestation(
							provider,
							{
								subject: "wallet",
								expiresAt: Math.floor(Date.now() / 1000) + 300,
								confirmationKey: protocolKey.signer.publicJwk,
							},
							signer,
							walletOptions,
						),
					);
					value(
						await CredentialIssuerRole.verifyWalletAttestation(attestation, bed.trustAnchors, {
							...walletOptions,
							allowedAttestationAlgorithms: [signer.alg],
						}),
					);
					if (signer === protocolKey) {
						const audience = id("https://op.ofed.test");
						const wallet = new WalletInstance({ ...options, trustAnchors: bed.trustAnchors });
						const headers = value(
							await wallet.createWalletAuthenticationHeaders({
								attestationJwt: attestation,
								instanceSigner: protocolKey,
								audience,
								challenge: "single-use-test-challenge",
							}),
						);
						const result = value(
							await authenticateWalletRequest(headers, bed.trustAnchors, {
								...options,
								audience,
								acceptWallet: (evidence) => evidence.provider.entityId === provider,
								replay: {
									mode: "challenge",
									consume: (challenge) => challenge === "single-use-test-challenge",
								},
							}),
						);
						expect(result.provider.entityId).toBe(provider);
					}
					if (signer === pqProtocol) {
						expect(
							(
								await CredentialIssuerRole.verifyWalletAttestation(attestation, bed.trustAnchors, {
									...walletOptions,
									allowedAttestationAlgorithms: ["ES256"],
								})
							).ok,
						).toBe(false);
					}
					if (algorithm === "ML-DSA-87" && signer === protocolKey) {
						const bytes = Buffer.byteLength(attestation);
						expect(await postAttestation(attestation, bytes + 1024)).toBe(204);
						expect(await postAttestation(attestation, bytes - 1)).toBe(431);
						console.info(
							`ML-DSA-87 provider chain (${chain.length} statements), ES256 Wallet Attestation header value: ${bytes} bytes`,
						);
					}
				}
				await checkRotation(
					getAuthorityEntity(bed.entities, anchorId),
					id(anchorId),
					algorithm,
					options,
				);
			} finally {
				await bed.close();
			}
		},
	);
});
