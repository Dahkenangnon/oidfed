/** Inspect and combine signatures on Digital Credentials API authorization requests. */

import {
	DEFAULT_MAX_RESPONSE_BYTES,
	decodeApplicationJwt,
	type FederationOptions,
	ok,
	type Result,
} from "@oidfed/core";
import { failure } from "./trust.js";

/** OpenID4VP Appendix A.3.2.2 general JWS with a shared payload and per-signer protected headers. */
export interface DcApiJws {
	readonly payload: string;
	readonly signatures: readonly {
		readonly protected: string;
		readonly signature: string;
		readonly header?: Readonly<Record<string, unknown>>;
	}[];
}

/** The host selects one signature according to its trust framework and supplies the platform origin separately. */
export type SignedDcApiRequest =
	| { readonly protocol: "openid4vp-v1-signed"; readonly data: { readonly request: string } }
	| {
			readonly protocol: "openid4vp-v1-multisigned";
			readonly data: DcApiJws;
			readonly signatureIndex: number;
	  };

export function validOrigins(origins: unknown): origins is string[] {
	return (
		Array.isArray(origins) &&
		origins.length > 0 &&
		origins.every((origin) => typeof origin === "string" && origin.length > 0)
	);
}

/** Select a signature from the received JWS and reconstruct its original signing input for verification. The platform supplies the trusted origin separately. */
export function inspectDcApiRequest(
	input: SignedDcApiRequest,
	origin: string,
	options: FederationOptions,
) {
	if (typeof origin !== "string" || !origin)
		return failure("The platform verifier origin is required");
	const multi = input?.protocol === "openid4vp-v1-multisigned";
	let compact: string;
	if (multi) {
		const jws = input.data;
		if (
			!Array.isArray(jws?.signatures) ||
			!Number.isSafeInteger(input.signatureIndex) ||
			input.signatureIndex < 0
		)
			return failure("Select a DC API signature");
		const part = jws.signatures[input.signatureIndex] as DcApiJws["signatures"][number] | undefined;
		if (
			!part ||
			typeof jws.payload !== "string" ||
			typeof part.protected !== "string" ||
			typeof part.signature !== "string" ||
			jws.payload.length + part.protected.length + part.signature.length + 2 >
				(options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES) ||
			[jws.payload, part.protected, part.signature].some((s) => !s || s.includes("."))
		)
			return failure("Invalid DC API signature");
		compact = [part.protected, jws.payload, part.signature].join(".");
	} else if (input?.protocol === "openid4vp-v1-signed") compact = input.data?.request;
	else return failure("Choose a signed DC API protocol");
	const decoded = decodeApplicationJwt(compact, options);
	if (!decoded.ok) return decoded;
	const { header, payload } = decoded.value;
	if (multi) {
		const unprotected = input.data.signatures[input.signatureIndex]?.header;
		const perSignature = ["client_id", "verifier_info", "trust_chain", "jwt"];
		if (
			unprotected !== undefined &&
			(!unprotected ||
				typeof unprotected !== "object" ||
				Array.isArray(unprotected) ||
				Object.keys(unprotected).some(
					(k) =>
						Object.hasOwn(header, k) ||
						perSignature.includes(k) ||
						["alg", "crit", "b64", "kid", "typ"].includes(k),
				))
		)
			return failure("Invalid unprotected DC API signature parameters");
		if (perSignature.some((k) => Object.hasOwn(payload, k)))
			return failure("DC API signer parameters must be protected per signature");
	}
	if (
		!["dc_api", "dc_api.jwt"].includes(String(payload.response_mode)) ||
		!validOrigins(payload.expected_origins) ||
		!payload.expected_origins.includes(origin)
	)
		return failure("DC API request must match the platform origin and response mode");
	const clientId = multi ? header.client_id : payload.client_id;
	if (typeof clientId !== "string") return failure("DC API signature requires a client_id");
	return ok({
		compact,
		clientId,
		multi,
		verifierInfo: multi ? header.verifier_info : undefined,
	});
}

/** Assemble signatures produced for exactly the same encoded payload, preserving the signed bytes. */
export function combineDcApiSignatures(first: DcApiJws, ...others: DcApiJws[]): Result<DcApiJws> {
	const parts = [first, ...others];
	if (parts.some((part) => !part || part.payload !== first.payload || !part.signatures?.length))
		return failure("DC API signatures must cover the same payload");
	return ok({ payload: first.payload, signatures: parts.flatMap((part) => part.signatures) });
}
