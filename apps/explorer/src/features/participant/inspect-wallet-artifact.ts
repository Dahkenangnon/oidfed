/** Verify supplied Wallet draft 06 artifacts locally against the operator's independent pin. */

import { decodeApplicationJwt, type FederationOptions, type TrustAnchorSet } from "@oidfed/core";
import { CredentialIssuerRole, WalletInstance } from "@oidfed/wallet";
import { z } from "zod";
import { parsePublicKeys } from "@/features/settings/lib/anchor-pins";
import { requireResult } from "@/lib/trust-evidence";
import { offlineTransport } from "@/lib/verification-report";
import { inspectCredential } from "./credential-artifact";
import { capturedStatus, importStatus, statusCache } from "./status-evidence";
import { inspectInstanceProof } from "./wallet-proof";

const evidenceSchema = z.object({
	status: capturedStatus.optional(),
	configurations: z.record(z.string(), z.string()).default({}),
	chains: z.record(z.string(), z.array(z.string())).default({}),
});

export async function inspectWalletArtifact(
	data: FormData,
	pins: TrustAnchorSet,
	crypto: FederationOptions,
) {
	const field = (name: string) => String(data.get(name) ?? "").trim();
	const evidence = evidenceSchema.parse(JSON.parse(field("evidence") || "{}"));
	const jwt = field("jwt"),
		audience = field("audience"),
		nonce = field("nonce");
	const options = {
		...crypto,
		offline: true,
		httpClient: offlineTransport,
		entityConfigurations: new Map(Object.entries(evidence.configurations)),
		entityChains: new Map(Object.entries(evidence.chains)),
	};
	const kind = field("kind");
	const providerKeySource =
		field("providerKeySource") === "federation" ? ("federation" as const) : ("protocol" as const);
	if (kind === "sd" || kind === "vc")
		return inspectCredential(jwt, kind === "sd" ? "dc+sd-jwt" : "jwt_vc_json", pins, options);
	if (kind === "key") {
		const storageKeys = field("storageKeys"),
			providerId = field("provider");
		const checked = requireResult(
			await CredentialIssuerRole.verifyKeyAttestation(jwt, pins, {
				...options,
				providerKeySource,
				proofType: z.enum(["jwt", "attestation"]).parse(field("proofType")),
				...(audience && { expectedAudience: audience }),
				...(providerId && { providerId }),
				...(storageKeys && {
					resolveSignerKeys: () => ({ jwks: parsePublicKeys(JSON.parse(storageKeys)) }),
				}),
			}),
		);
		if (nonce && checked.claims.nonce !== nonce)
			throw new Error("Key Attestation nonce does not match the issuer challenge.");
		return {
			provider: checked.provider?.entityId,
			anchor: checked.provider?.trustChain.trustAnchorId,
			keySource: checked.keySource,
			signer:
				checked.keySource === "host"
					? "Operator-authorized storage signer"
					: checked.provider?.entityId,
			expiresAt: checked.expiresAt,
			attestedKeys: checked.claims.attested_keys,
			nonceCheck: nonce ? "Matched" : "No expected nonce supplied",
			outerProof: "Not supplied or verified",
		};
	}
	const verifier = ["request", "dc", "multi"].includes(kind);
	const status = {
		attestationStatus: evidence.status
			? await importStatus(evidence.status, verifier, pins, options)
			: { cache: statusCache(verifier, pins, options) },
	};
	if (kind === "proof")
		return inspectInstanceProof(data, pins, { ...options, ...status, providerKeySource });
	const multi = kind === "multi";
	const signatureIndex = multi
		? Number(z.string().regex(/^\d+$/, "Choose a signature index.").parse(field("index")))
		: 0;
	const jws = multi
		? z
				.object({
					payload: z.string(),
					signatures: z
						.array(
							z
								.object({
									protected: z.string(),
									signature: z.string(),
									header: z.record(z.string(), z.unknown()).optional(),
								})
								.transform(({ header, ...part }) => ({ ...part, ...(header && { header }) })),
						)
						.min(1),
				})
				.parse(JSON.parse(jwt))
		: undefined;
	const signature = jws?.signatures[signatureIndex];
	if (jws && !signature) throw new Error("Signature index is outside this JWS.");
	const compact =
		jws && signature ? [signature.protected, jws.payload, signature.signature].join(".") : jwt;
	const header = requireResult(decodeApplicationJwt(compact, crypto)).header;
	const signingHeader = { kid: header.kid, alg: header.alg };
	if (kind === "attestation") {
		const checked = requireResult(
			await CredentialIssuerRole.verifyWalletAttestation(jwt, pins, {
				...options,
				walletProfile: "draft-06",
				providerKeySource,
				...status,
				...(audience && { expectedAudience: audience }),
			}),
		);
		return {
			signingHeader,
			role: "openid_wallet_provider",
			signer: checked.provider.entityId,
			anchor: checked.provider.trustChain.trustAnchorId,
			expiresAt: checked.expiresAt,
			attestation: checked.attestation,
			status: checked.status,
		};
	}
	const wallet = new WalletInstance({ ...options, trustAnchors: pins });
	const policy = {
		...status,
		...options,
		...(audience && { walletIssuer: audience }),
		...(nonce && { walletNonce: nonce }),
	};
	const context = nonce ? { walletNonce: nonce } : {};
	const result =
		kind === "dc" || multi
			? requireResult(
					await wallet.verifyDcApiRequest(
						jws
							? { protocol: "openid4vp-v1-multisigned", data: jws, signatureIndex }
							: { protocol: "openid4vp-v1-signed", data: { request: jwt } },
						field("origin"),
						policy,
						context,
					),
				).result
			: requireResult(
					await wallet.completeAuthorizationRequest(
						requireResult(
							await wallet.prepareAuthorizationRequest(
								{ client_id: field("client"), request: jwt },
								policy,
							),
						),
						jwt,
						context,
					),
				);
	return {
		signingHeader,
		role: "openid_credential_verifier",
		...(multi && { verifiedSignatureIndex: signatureIndex, platformOrigin: field("origin") }),
		verifier: result.trustChain.entityId,
		anchor: result.trustChain.trustAnchorId,
		verifierAttestation: result.verifierAttestation,
		request: result.request,
		activeQueries: result.activeQueries,
	};
}
