/** Bind the issuer signature of a supplied credential to current, pinned federation evidence. */
import {
	decodeApplicationJwt,
	type FederationOptions,
	JwsService,
	nowSeconds,
	type TrustAnchorSet,
} from "@oidfed/core";
import {
	CredentialVerifierRole,
	type FederatedCredentialVerificationOptions,
} from "@oidfed/wallet";
import { z } from "zod";
import { requireResult } from "@/lib/trust-evidence";

const chain = z.array(z.string().min(1)).nonempty();
const vc = z.object({
	type: z.union([
		z.literal("VerifiableCredential"),
		z.array(z.string()).refine((v) => v.includes("VerifiableCredential")),
	]),
	credentialSubject: z.union([
		z.record(z.string(), z.unknown()),
		z.array(z.record(z.string(), z.unknown())).nonempty(),
	]),
});

/** The adapter authenticates the original compact issuer JWT. It never routes by an organizational issuer.id. */
export async function inspectCredential(
	serialized: string,
	format: "dc+sd-jwt" | "jwt_vc_json",
	pins: TrustAnchorSet,
	options: FederationOptions,
) {
	const signed = format === "dc+sd-jwt" ? (serialized.split("~", 1)[0] ?? "") : serialized;
	const { header, payload } = requireResult(decodeApplicationJwt(signed, options));
	const hint = {
		format,
		issuerId: z.string().parse(payload.iss),
		protectedTrustChain: chain.parse(header.trust_chain),
	};
	if (format === "dc+sd-jwt" && !serialized.endsWith("~"))
		throw new Error("Supply an SD-JWT VC without a holder Key Binding JWT for this issuer check.");
	const adapter: FederatedCredentialVerificationOptions["credentialAdapter"] = {
		inspect: () => hint,
		async verify({ keys }, signal) {
			const jws = new JwsService({ ...options, signal });
			const matches = keys.keys.filter((k) => header.kid === undefined || k.kid === header.kid);
			const candidates =
				header.kid === undefined
					? matches
					: [...matches, ...keys.keys.filter((k) => k.kid === undefined)];
			for (const [index, signingKey] of candidates.entries()) {
				signal.throwIfAborted();
				if (index >= (options.maxVerificationCandidates ?? 16))
					throw new Error("Credential verification candidate limit reached.");
				const checked = await jws.verifyJwt(
					signed,
					{ keys: [signingKey] },
					{
						typ:
							format === "dc+sd-jwt"
								? { expected: format, comparison: "media-type" }
								: { expected: "JWT", comparison: "media-type", allowAbsent: true },
						keyId: "allow-unidentified-keys",
					},
				);
				if (!checked.ok) {
					if (checked.error.code === "ERR_EXPIRED" || checked.error.code === "ERR_INVALID_CLOCK")
						throw new Error(checked.error.description);
					continue;
				}
				const { payload, header } = checked.value;
				let credentialType: string | readonly string[];
				if (format === "jwt_vc_json") {
					credentialType = vc.parse(payload.vc).type;
				} else {
					const { SdJwtVcInstance } = await import("@sd-jwt/sd-jwt-vc");
					const verifier = new SdJwtVcInstance({
						hasher: async (data, alg) => {
							if (!["sha-256", "sha-384", "sha-512"].includes(alg))
								throw new Error("Unsupported disclosure digest");
							return new Uint8Array(
								await globalThis.crypto.subtle.digest(
									alg,
									typeof data === "string" ? new TextEncoder().encode(data) : data,
								),
							);
						},
						// JwsService already verified this exact compact serialization with signingKey.
						verifier: (input, signature) => Promise.resolve(input + "." + signature === signed),
						fetch: async () => {
							throw new Error(
								"External credential status or type metadata is unavailable offline.",
							);
						},
					});
					const receipt = await verifier.verify(serialized, {
						currentDate: nowSeconds(options.clock),
						allowedIssuerAlgorithms: [String(header.alg)],
					});
					credentialType = z.string().min(1).parse(receipt.payload.vct);
				}
				return {
					...hint,
					credentialType,
					algorithm: String(header.alg),
					signingKey,
					validUntil: payload.exp === undefined ? null : z.number().parse(payload.exp),
				};
			}
			return "no_matching_key";
		},
	};
	const verification = await CredentialVerifierRole.verifyFederatedCredential(serialized, pins, {
		...options,
		offline: true,
		credentialAdapter: adapter,
	});
	if (!verification.ok && verification.error.reason === "no_matching_key")
		throw new Error(
			"No current issuer key verified the credential. Historical issuer-key authorization is unavailable.",
		);
	const result = requireResult(verification);
	return {
		format,
		issuer: result.issuer.entityId,
		anchor: result.issuer.trustChain.trustAnchorId,
		signingKey: result.signingKey,
		algorithm: header.alg,
		source: result.source,
		expiresAt: result.validUntil,
		checks:
			format === "dc+sd-jwt"
				? "Issuer signature, disclosures and federation key binding"
				: "Issuer signature, VC structure and federation key binding",
		scope:
			"Issuer trust only. Credential status, holder binding, presentation acceptance and issuance entitlement require separate evidence.",
	};
}
