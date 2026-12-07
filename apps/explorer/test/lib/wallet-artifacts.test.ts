// @vitest-environment node
/** Exercise browser-local artifact verification with signed inputs, independent pins and a closed transport. */
import { createHash } from "node:crypto";
import { createClientAttestationProof, createDpopProof } from "@oidfed/core";
import { CredentialVerifierRole, WalletProviderRole } from "@oidfed/wallet";
import { afterEach, expect, it, vi } from "vitest";
import { inspectWalletArtifact } from "@/features/participant/inspect-wallet-artifact";
import { requireResult } from "@/lib/trust-evidence";
import { SigningEntryFixture } from "../../../../tests/tap/fixtures/software-crypto";
import { walletFederation } from "../../../../tests/tap/fixtures/wallet";

afterEach(() => {
	vi.restoreAllMocks();
	vi.useRealTimers();
});
async function setup() {
	const f = await walletFederation();
	const data = new FormData();
	const chains = Object.fromEntries(f.chains);
	const provider = new SigningEntryFixture(f.protocol.provider.privateKey);
	const issuer = new SigningEntryFixture(f.protocol.issuer.privateKey);
	const options = { ...f.options, offline: true, entityChains: f.chains, trustAnchors: f.anchors };
	const verify = () => inspectWalletArtifact(data, f.anchors, f.options);
	data.set("evidence", JSON.stringify({ chains }));
	const network = vi
		.spyOn(globalThis, "fetch")
		.mockRejectedValue(new Error("Unexpected external request"));
	return { f, data, chains, provider, issuer, options, verify, network };
}

it("verifies a standalone and JWT-header Key Attestation and checks the receiver's nonce separately", async () => {
	const { f, data, provider, verify, network } = await setup();
	const sign = (expiry: boolean) =>
		provider.signJwt(
			new TextEncoder().encode(
				JSON.stringify({
					iat: 1500,
					nonce: "challenge",
					attested_keys: [f.protocol.issuer.publicKey],
					...(expiry && { exp: 1900 }),
				}),
			),
			{ typ: "key-attestation+jwt", alg: "ES256", trust_chain: f.chains.get(f.ids.provider) },
		);
	data.set("kind", "key");
	data.set("proofType", "attestation");
	data.set("jwt", await sign(false));
	data.set("nonce", "challenge");
	expect(await verify()).toMatchObject({ provider: f.ids.provider, nonceCheck: "Matched" });
	data.set("proofType", "jwt");
	await expect(verify()).rejects.toThrow();
	data.set("jwt", await sign(true));
	expect(await verify()).toMatchObject({ keySource: "protocol" });
	data.set("nonce", "other");
	await expect(verify()).rejects.toThrow(/nonce/);
	expect(network).not.toHaveBeenCalled();
});

it.each(["dc+sd-jwt", "jwt_vc_json"])(
	"binds a real %s issuer signature to inline effective keys",
	async (format) => {
		const { f, data, issuer, provider, verify, network } = await setup();
		const sd = format === "dc+sd-jwt";
		const disclosure = Buffer.from(JSON.stringify(["salt", "degree", "BSc"])).toString("base64url");
		const digest = createHash("sha256").update(disclosure).digest("base64url");
		const sign = async (signer: typeof issuer) =>
			(await signer.signJwt(
				new TextEncoder().encode(
					JSON.stringify({
						iss: f.ids.issuer,
						iat: 1500,
						exp: 1800,
						...(sd
							? { vct: "https://issuer.example/type", _sd: [digest], _sd_alg: "sha-256" }
							: {
									vc: {
										type: ["VerifiableCredential"],
										issuer: { id: "did:example:organization" },
										credentialSubject: { degree: "BSc" },
									},
								}),
					}),
				),
				{ alg: "ES256", typ: sd ? format : "JWT", trust_chain: f.chains.get(f.ids.issuer) },
			)) + (sd ? "~" + disclosure + "~" : "");
		data.set("kind", sd ? "sd" : "vc");
		data.set("jwt", await sign(issuer));
		expect(await verify()).toMatchObject({
			issuer: f.ids.issuer,
			anchor: f.ids.anchor,
			expiresAt: 1800,
		});
		if (sd) {
			data.set(
				"jwt",
				String(data.get("jwt")).replace(
					disclosure,
					Buffer.from(JSON.stringify(["salt", "degree", "PhD"])).toString("base64url"),
				),
			);
			await expect(verify()).rejects.toThrow();
		}
		data.set("jwt", await sign(provider));
		await expect(verify()).rejects.toThrow();
		expect(network).not.toHaveBeenCalled();
	},
);

it.each(["dedicated", "independent", "combined"])(
	"checks %s proof context and rejects replay in the same tab",
	async (mode) => {
		const { f, data, provider, issuer, options, verify, network } = await setup();
		vi.useFakeTimers({ toFake: ["Date"] });
		vi.setSystemTime(1500000);
		const jwt = requireResult(
			await WalletProviderRole.createWalletAttestation(
				f.ids.provider,
				{ subject: "client", confirmationKey: f.protocol.issuer.publicKey, expiresAt: 1800 },
				provider,
				{ ...options, walletProfile: "draft-06", trustChain: f.chains.get(f.ids.provider) },
			),
		);
		const target = {
			endpoint: "authorization-server" as const,
			method: "POST",
			url: f.ids.server + "/token",
		};
		const headers: Record<string, string> = { "OAuth-Client-Attestation": jwt };
		if (mode !== "combined")
			headers["OAuth-Client-Attestation-PoP"] = requireResult(
				await createClientAttestationProof(
					{ audience: f.ids.server, challenge: "current" },
					issuer,
					{ ...options, profile: "draft-12" },
				),
			);
		if (mode !== "dedicated")
			headers.DPoP = requireResult(await createDpopProof(target, issuer, options));
		for (const [k, v] of Object.entries({
			kind: "proof",
			jwt: JSON.stringify(headers),
			client: "client",
			audience: f.ids.server,
			nonce: "current",
			proofMode: mode,
			httpMethod: "POST",
			endpoint: target.url,
		}))
			data.set(k, v);
		expect(await verify()).toMatchObject({ mode, provider: f.ids.provider, clientId: "client" });
		await expect(verify()).rejects.toThrow();
		expect(network).not.toHaveBeenCalled();
	},
);

it("checks only the selected DC API signature against an independently supplied origin", async () => {
	const { f, data, options, verify, network } = await setup();
	const origin = "https://reader.example";
	const { response_uri, ...base } = f.requestPayload;
	const jws = requireResult(
		await CredentialVerifierRole.createDcApiSignature(
			f.ids.verifier,
			{ ...base, response_mode: "dc_api", expected_origins: [origin] },
			new SigningEntryFixture(f.protocol.verifier.privateKey),
			options,
		),
	);
	data.set("kind", "multi");
	data.set("index", "1");
	data.set("origin", origin);
	data.set(
		"jwt",
		JSON.stringify({
			...jws,
			signatures: [{ ...jws.signatures[0], signature: "invalid" }, ...jws.signatures],
		}),
	);
	expect(await verify()).toMatchObject({ verifiedSignatureIndex: 1, verifier: f.ids.verifier });
	data.set("origin", "https://other.example");
	await expect(verify()).rejects.toThrow();
	data.set("origin", origin);
	data.set("index", "0");
	await expect(verify()).rejects.toThrow();
	expect(network).not.toHaveBeenCalled();
});

it("applies the referenced status index and original retrieval deadline and rejects list rollback", async () => {
	const { f, data, options, provider, chains, verify, network } = await setup();
	const uri = "https://provider.example/status";
	const list = async (iat: number) =>
		provider.signJwt(
			new TextEncoder().encode(
				JSON.stringify({
					iat,
					sub: uri,
					exp: 1800,
					ttl: 20,
					status_list: { bits: 1, lst: "eNpjAgAAAwAD" },
				}),
			),
			{ alg: "ES256", typ: "statuslist+jwt" },
		);
	const attest = async (idx: number) =>
		requireResult(
			await WalletProviderRole.createWalletAttestation(
				f.ids.provider,
				{
					subject: "client",
					confirmationKey: f.protocol.issuer.publicKey,
					expiresAt: 1900,
					status: { status_list: { uri, idx } },
				},
				provider,
				{ ...options, walletProfile: "draft-06", trustChain: f.chains.get(f.ids.provider) },
			),
		);
	const evidence = async (iat: number, retrievedAt: number) =>
		data.set(
			"evidence",
			JSON.stringify({
				chains,
				status: { uri, attester: f.ids.provider, retrievedAt, jwt: await list(iat) },
			}),
		);
	data.set("kind", "attestation");
	data.set("jwt", await attest(0));
	await evidence(1490, 1495);
	expect(await verify()).toMatchObject({
		status: { kind: "checked", accepted: true, usableUntil: 1515 },
		expiresAt: 1515,
	});
	data.set("evidence", JSON.stringify({ chains }));
	expect(await verify()).toMatchObject({ status: { source: "cache", usableUntil: 1515 } });
	data.set("jwt", await attest(1));
	await expect(verify()).rejects.toThrow(/status/);
	await evidence(1489, 1495);
	await expect(verify()).rejects.toThrow(/rollback/);
	await evidence(1490, 1480);
	await expect(verify()).rejects.toThrow(/stale/);
	expect(network).not.toHaveBeenCalled();
});
