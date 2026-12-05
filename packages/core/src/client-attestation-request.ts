/** Draft-12 HTTP fields and receiver-selected proof mechanisms (§§4.1, 5 and 7). */
import {
	type AuthenticationDeadlines,
	acceptAttestedClient,
	authenticateDedicatedProof,
	authenticationExpiry,
	type ClientAttestationError,
	type ClientInstanceAttestation,
	type ClientInstanceVerificationOptions,
	type DedicatedProofAuthenticationOptions,
	isCompactAttestationJwt,
	type VerifiedClientAttestation,
	verifyClientAttestation,
} from "./client-attestation.js";
import {
	DEFAULT_CLOCK_SKEW_SECONDS,
	DEFAULT_MAX_RESPONSE_BYTES,
	FederationErrorCode,
} from "./constants.js";
import {
	consumeDpopClaim,
	type DpopVerificationPolicy,
	type VerifiedDpopProof,
	verifyDpopProof,
} from "./dpop.js";
import { err, ok, type Result } from "./errors.js";
import type { JtiReplayClaim } from "./storage/replay-store.js";
import type { FederationOptions } from "./types.js";

type DedicatedProof = {
	readonly proofMethod?: "attestation_pop_jwt";
	readonly popJwt: string;
	readonly dpopJwt?: string;
};
type CombinedProof = {
	readonly proofMethod: "dpop_combined";
	readonly dpopJwt: string;
	readonly popJwt?: never;
};
/**
 * Compact JWTs to place in a draft-12 client authentication request, using either dedicated
 * attestation PoP or combined DPoP.
 */
export type ClientAttestationRequestFields = { readonly attestationJwt: string } & (
	| DedicatedProof
	| CombinedProof
);
/**
 * Receiver policy for OAuth draft-12 request authentication. Dedicated attestation PoP can
 * accompany a separate DPoP proof. Combined mode requires the DPoP verification policy.
 */
export type ClientAttestationRequestOptions =
	| (DedicatedProofAuthenticationOptions & {
			readonly proofMethod?: "attestation_pop_jwt";
			readonly dpop?: DpopVerificationPolicy;
	  })
	| (Omit<ClientInstanceVerificationOptions, "expectedAudience"> &
			Pick<DedicatedProofAuthenticationOptions, "clientId" | "audience" | "acceptClient"> & {
				readonly proofMethod: "dpop_combined";
				readonly dpop: DpopVerificationPolicy;
			});
export interface VerifiedClientAttestationRequest
	extends VerifiedClientAttestation<ClientInstanceAttestation> {
	readonly proofMethod: "attestation_pop_jwt" | "dpop_combined";
	readonly dpop?: VerifiedDpopProof;
}
const invalid = (
	description: string,
	attestationError:
		| "invalid_client_attestation"
		| "invalid_dpop_proof" = "invalid_client_attestation",
): Result<never, ClientAttestationError> =>
	err({
		code: FederationErrorCode.InvalidRequest,
		description,
		attestationError,
	});
type FieldLimits = Pick<FederationOptions, "maxResponseBytes" | "maxCompactBytes">;
function validateTokens(
	attestation: string,
	proof: string | undefined,
	dpop: string | undefined,
	options: FieldLimits,
): Result<true> {
	const limit = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
	if (!Number.isSafeInteger(limit) || limit <= 0) return invalid("Invalid header size limit");
	let length = 0;
	for (const [name, value] of [
		["attestation", attestation],
		["proof", proof],
		["dpop", dpop],
	] as const) {
		if (value === undefined) continue;
		if (typeof value !== "string") return invalid("Expected a compact JWT header");
		length += value.length;
		if (length > limit || !/^[A-Za-z]/.test(value) || !isCompactAttestationJwt(value, options))
			return invalid(
				"Expected one compact JWT per header without parameters",
				name === "dpop" ? "invalid_dpop_proof" : "invalid_client_attestation",
			);
	}
	return ok(true);
}
/** Encode a request from already signed JWTs. Fetch combines duplicate fields on receipt. */
export function createClientAttestationRequestHeaders(
	fields: ClientAttestationRequestFields,
	options: FieldLimits = {},
): Result<Headers> {
	if (
		!fields.attestationJwt ||
		(fields.proofMethod === "dpop_combined"
			? !fields.dpopJwt || fields.popJwt !== undefined
			: !fields.popJwt ||
				(fields.proofMethod !== undefined && fields.proofMethod !== "attestation_pop_jwt"))
	)
		return invalid("Missing or unexpected proof for the selected method");
	const checked = validateTokens(fields.attestationJwt, fields.popJwt, fields.dpopJwt, options);
	if (!checked.ok) return checked;
	const headers = new Headers({ "OAuth-Client-Attestation": fields.attestationJwt });
	if (fields.popJwt !== undefined) headers.set("OAuth-Client-Attestation-PoP", fields.popJwt);
	if (fields.dpopJwt !== undefined) headers.set("DPoP", fields.dpopJwt);
	return ok(headers);
}
/** Validate all proofs present on the request before handing a client identity to the host. */
export async function authenticateClientAttestationRequest(
	headers: Headers,
	options: ClientAttestationRequestOptions,
): Promise<Result<VerifiedClientAttestationRequest, ClientAttestationError>> {
	try {
		if (options.profile !== "draft-12") return invalid("Expected the draft-12 HTTP profile");
		if ("expectedAudience" in options && options.expectedAudience !== options.audience)
			return invalid("Use audience to identify the receiving server");
		const resource = options.dpop?.request;
		if (resource?.endpoint === "protected-resource") {
			const credential = /^DPoP +([A-Za-z0-9._~+/-]+=*)$/i.exec(headers.get("Authorization") ?? "");
			if (!credential || credential[1] !== resource.accessToken)
				return invalid(
					"Present the authenticated access token with the DPoP scheme",
					"invalid_dpop_proof",
				);
		}
		const attestationJwt = headers.get("OAuth-Client-Attestation");
		const popJwt = headers.get("OAuth-Client-Attestation-PoP");
		const dpopJwt = headers.get("DPoP");
		if (!attestationJwt) return invalid("Missing Client Attestation");
		const checked = validateTokens(
			attestationJwt,
			popJwt ?? undefined,
			dpopJwt ?? undefined,
			options,
		);
		if (!checked.ok) return checked;
		let verified: Result<
			VerifiedClientAttestation<ClientInstanceAttestation>,
			ClientAttestationError
		>;
		const deadlines: AuthenticationDeadlines = {};
		let dpop: VerifiedDpopProof | undefined;
		let claim: JtiReplayClaim | undefined;
		if (options.proofMethod === "dpop_combined") {
			if (
				dpopJwt === null ||
				popJwt !== null ||
				[
					"freshness",
					"expectedChallenge",
					"replay",
					"maxProofAgeSeconds",
					"allowedProofAlgorithms",
				].some((key) => Object.hasOwn(options, key))
			)
				return invalid("Combined mode requires one DPoP proof and its own verification policy");
			verified = await verifyClientAttestation(attestationJwt, {
				...options,
				expectedAudience: options.audience,
			});
			if (!verified.ok) return verified;
			if (options.clientId !== undefined && options.clientId !== verified.value.attestation.sub)
				return invalid("Client identifier does not match the attestation subject");
			deadlines.attestation =
				verified.value.attestation.exp + (options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS);
			deadlines.attester = verified.value.attester.expiresAt ?? Infinity;
			const proof = await verifyDpopProof(
				dpopJwt,
				options.dpop,
				options,
				deadlines,
				verified.value.attestation.cnf.jwk,
			);
			if (!proof.ok && proof.error.code === FederationErrorCode.ServerError) return proof;
			const proofExpiry = authenticationExpiry(deadlines, options);
			if (proofExpiry) return proofExpiry;
			if (!proof.ok) return proof;
			({ proof: dpop, claim } = proof.value);
			const accepted = await acceptAttestedClient(
				options.acceptClient,
				verified.value,
				options,
				true,
			);
			if (!accepted.ok)
				return accepted.error.code === FederationErrorCode.ServerError
					? accepted
					: (authenticationExpiry(deadlines, options) ?? accepted);
		} else if (
			(options.proofMethod === undefined || options.proofMethod === "attestation_pop_jwt") &&
			popJwt !== null
		) {
			if (dpopJwt !== null) {
				if (!options.dpop) return invalid("Independent DPoP verification requires request context");
				const proof = await verifyDpopProof(dpopJwt, options.dpop, options, deadlines);
				if (!proof.ok) return proof;
				({ proof: dpop, claim } = proof.value);
			} else if (options.dpop) return invalid("Missing the configured independent DPoP proof");
			verified = await authenticateDedicatedProof(attestationJwt, popJwt, options, deadlines);
			if (!verified.ok) return verified;
		} else return invalid("Unsupported Client Attestation proof mechanism");
		const expiresAt = Math.min(verified.value.expiresAt, dpop?.expiresAt ?? Infinity);
		const expiry = authenticationExpiry(deadlines, options);
		if (expiry) return expiry;
		if (claim) {
			const consumed = await consumeDpopClaim(claim, options);
			if (!consumed.ok && consumed.error.code === FederationErrorCode.ServerError) return consumed;
			const replayExpiry = authenticationExpiry(deadlines, options);
			if (replayExpiry) return replayExpiry;
			if (!consumed.ok) return consumed;
		}
		return ok({
			...verified.value,
			expiresAt,
			proofMethod: options.proofMethod ?? "attestation_pop_jwt",
			...(dpop ? { dpop } : {}),
		});
	} catch {
		return invalid("Client Attestation request verification failed");
	}
}
