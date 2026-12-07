/** Check captured instance proofs against the receiving server context and keep replay protection for the tab. */
import {
	authenticateClientAttestationRequest,
	JWKSetSchema,
	MemoryFederationStorage,
	nowSeconds,
	ok,
	type TrustAnchorSet,
} from "@oidfed/core";
import { CredentialIssuerRole, type WalletAttestationVerificationOptions } from "@oidfed/wallet";
import { z } from "zod";
import { requireResult } from "@/lib/trust-evidence";

const storage = new MemoryFederationStorage({
	namespace: "explorer-wallet-proof",
	capabilities: ["replay"],
});
export async function inspectInstanceProof(
	data: FormData,
	pins: TrustAnchorSet,
	options: WalletAttestationVerificationOptions,
) {
	const field = (key: string) => String(data.get(key) ?? "").trim();
	const fields = z.record(z.string(), z.string().min(1)).parse(JSON.parse(field("jwt")));
	const headers = new Headers();
	for (const [name, value] of Object.entries(fields)) {
		if (
			!["oauth-client-attestation", "oauth-client-attestation-pop", "dpop"].includes(
				name.toLowerCase(),
			) ||
			headers.has(name)
		)
			throw new Error("Supply only the distinct attestation and proof headers.");
		headers.set(name, value);
	}
	const audience = field("audience"),
		clientId = field("client");
	if (!audience || !clientId)
		throw new Error("Supply the receiver audience and expected client ID.");
	const mode = z.enum(["dedicated", "independent", "combined"]).parse(field("proofMode"));
	const nonce = field("dpopNonce");
	const dpop = {
		request: {
			endpoint: "authorization-server" as const,
			method: field("httpMethod"),
			url: field("endpoint"),
		},
		...(nonce && { expectedNonce: nonce }),
	};
	const requestOptions = { ...options, clientId, audience, storage };
	if (mode === "dedicated" && headers.has("DPoP"))
		throw new Error("Select the independent DPoP mode to verify both proofs.");
	if (mode !== "combined") {
		const checked = requireResult(
			await CredentialIssuerRole.authenticateWalletRequest(headers, pins, {
				...requestOptions,
				...(mode === "independent" && { dpop }),
				...(field("nonce") && { expectedChallenge: field("nonce") }),
				acceptWallet: () => true,
			}),
		);
		return {
			mode,
			clientId: checked.attestation.sub,
			provider: checked.provider.entityId,
			anchor: checked.provider.trustChain.trustAnchorId,
			expiresAt: checked.expiresAt,
			dpop: checked.dpop,
			status: checked.status,
		};
	}
	const jwt = headers.get("OAuth-Client-Attestation");
	if (!jwt) throw new Error("Missing OAuth-Client-Attestation.");
	const evidence = requireResult(
		await CredentialIssuerRole.verifyWalletAttestation(jwt, pins, {
			...options,
			walletProfile: "draft-06",
			expectedAudience: audience,
		}),
	);
	const expiresAt = evidence.expiresAt ?? evidence.provider.trustChain.expiresAt;
	const jwks = JWKSetSchema.parse(
		options.providerKeySource === "federation"
			? evidence.provider.trustChain.statements[0]?.payload.jwks
			: evidence.provider.metadata.jwks,
	);
	const checked = requireResult(
		await authenticateClientAttestationRequest(headers, {
			...requestOptions,
			profile: "draft-12",
			proofMethod: "dpop_combined",
			dpop,
			getAttester: () =>
				ok({ jwks, expiresAt, allowUnidentifiedKeys: options.providerKeySource !== "federation" }),
			acceptClient: () => expiresAt > nowSeconds(options.clock),
		}),
	);
	return {
		mode,
		clientId: checked.attestation.sub,
		provider: evidence.provider.entityId,
		anchor: evidence.provider.trustChain.trustAnchorId,
		expiresAt: Math.min(expiresAt, checked.expiresAt),
		dpop: checked.dpop,
		status: evidence.status,
	};
}
