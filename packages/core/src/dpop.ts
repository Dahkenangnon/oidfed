/** RFC 9449 request-bound proof creation and verification for OAuth client attestation. */
import {
	assertPublicJwk,
	assertVerificationKey,
	encodeBase64url,
	jwkThumbprint,
	type KeyringEntry,
	samePublicKey,
	utf8Encode,
} from "@oidfed/crypto";
import { runAsyncOperation } from "./async-operation.js";
import {
	type AuthenticationDeadlines,
	attestationAlgorithms,
	authenticationExpiry,
	type ClientAttestationError,
	type VerifiedAttestationChallenge,
	verifyAttestationSignature,
} from "./client-attestation.js";
import { DEFAULT_CLOCK_SKEW_SECONDS, FederationErrorCode } from "./constants.js";
import { randomUuid } from "./crypto-runtime.js";
import { err, ok, type Result } from "./errors.js";
import { decodeApplicationJwt } from "./jose/application-jwt.js";
import { JwsService } from "./jws-service.js";
import { type JWK, JWKSchema } from "./schemas/jwk.js";
import { requireReplayStorage } from "./storage/capabilities.js";
import type { JtiReplayClaim } from "./storage/replay-store.js";
import { type FederationOptions, nowSeconds } from "./types.js";

interface DpopTarget {
	readonly method: string;
	/** Externally visible request URI, supplied by the host's trusted HTTP integration. */
	readonly url: string;
}
/**
 * HTTP method and URL to bind into a DPoP proof. A protected-resource request also binds the
 * access token.
 */
export type DpopRequest = DpopTarget &
	(
		| { readonly endpoint: "authorization-server" }
		| { readonly endpoint: "protected-resource"; readonly accessToken: string }
	);
/**
 * Expected HTTP target supplied by the receiver. At a protected resource, supply the access token
 * and its bound key thumbprint.
 */
export type DpopVerificationRequest = DpopTarget &
	(
		| { readonly endpoint: "authorization-server" }
		| {
				readonly endpoint: "protected-resource";
				readonly accessToken: string;
				readonly tokenKeyThumbprint: string;
		  }
	);
type DpopFreshness =
	| { readonly mode: "iat" }
	| {
			readonly mode: "nonce";
			readonly verify: (
				nonce: string,
				signal: AbortSignal,
			) => Result<VerifiedAttestationChallenge> | Promise<Result<VerifiedAttestationChallenge>>;
	  };
/**
 * Bind a DPoP proof to the receiving HTTP request and apply the receiver's algorithm, freshness
 * and replay policies.
 */
export interface DpopVerificationPolicy {
	readonly freshness?: DpopFreshness;
	readonly request: DpopVerificationRequest;
	readonly expectedNonce?: string;
	readonly allowedAlgorithms?: readonly string[];
	readonly maxAgeSeconds?: number;
	/** Defaults to atomic jti consumption in the configured replay store. */
	readonly replay?: "jti" | "freshness-only";
}
/**
 * Evidence from the DPoP proof verified for this HTTP request. Generate a fresh proof for
 * the next request.
 */
export interface VerifiedDpopProof {
	readonly keyThumbprint: string;
	/** Exclusive Unix time, in seconds, until which this request’s proof evidence is valid. */
	readonly expiresAt: number;
}

const invalid = (
	description: string,
	attestationError: ClientAttestationError["attestationError"] = "invalid_dpop_proof",
) => err({ code: FederationErrorCode.InvalidRequest, description, attestationError });

function targetUri(uri: string): string {
	if (typeof uri !== "string" || !/^https:\/\//i.test(uri) || /[\s\\]/.test(uri))
		throw new TypeError("Expected an absolute HTTPS URI");
	const url = new URL(uri);
	if (url.protocol !== "https:" || url.username || url.password)
		throw new TypeError("Expected an HTTPS request URI");
	url.search = "";
	url.hash = "";
	return url.href.replace(/%[0-9a-f]{2}/gi, (encoded) => {
		const char = String.fromCharCode(Number.parseInt(encoded.slice(1), 16));
		return /^[A-Za-z0-9._~-]$/.test(char) ? char : encoded.toUpperCase();
	});
}
export function validDpopNonce(nonce: unknown): nonce is string {
	// RFC 9449 uses RFC 6749 NQCHAR. A comma-joined duplicate from Fetch contains a space.
	return typeof nonce === "string" && /^[\x21\x23-\x5b\x5d-\x7e]+$/.test(nonce);
}
async function accessTokenHash(token: string, options: FederationOptions) {
	if (typeof token !== "string" || !/^[\x21-\x7e]+$/.test(token))
		throw new TypeError("Expected an ASCII access token");
	const digest = await options.engine.digest("SHA-256", utf8Encode(token));
	if (!(digest instanceof Uint8Array) || digest.length !== 32)
		throw new TypeError("Invalid SHA-256 result");
	return encodeBase64url(digest);
}
function validMethod(method: string) {
	return typeof method === "string" && /^[!#$%&'*+.^_`|~A-Za-z0-9-]+$/.test(method);
}

/** Create a fresh proof with a named signing binding (kid and alg). For a protected resource, include the access-token hash. */
export async function createDpopProof(
	request: DpopRequest,
	signer: KeyringEntry,
	options: FederationOptions & { readonly nonce?: string },
): Promise<Result<string>> {
	try {
		if (
			!validMethod(request.method) ||
			!["authorization-server", "protected-resource"].includes(request.endpoint) ||
			(options.nonce !== undefined && !validDpopNonce(options.nonce))
		)
			return invalid("Invalid DPoP request or nonce");
		const htu = targetUri(request.url);
		return ok(
			await runAsyncOperation(async () => {
				const iat = nowSeconds(options.clock);

				return new JwsService(options).signJwt(
					signer,
					{
						htm: request.method,
						htu,
						iat,
						jti: await randomUuid(options.engine),
						...(options.nonce === undefined ? {} : { nonce: options.nonce }),
						...(request.endpoint === "protected-resource"
							? { ath: await accessTokenHash(request.accessToken, options) }
							: {}),
					},
					{
						typ: "dpop+jwt",
						jwk: assertPublicJwk(signer.signer.publicJwk, options.algorithmRegistry),
					},
				);
			}, options),
		);
	} catch {
		return invalid("DPoP proof creation failed");
	}
}

interface PendingDpopProof {
	readonly proof: VerifiedDpopProof;
	readonly claim?: JtiReplayClaim;
}
const operationalFailure = (description: string) =>
	err({ code: FederationErrorCode.ServerError, description });

/** The resource host supplies the token and its already authenticated cnf.jkt. */
export async function verifyDpopProof(
	jwt: string,
	policy: DpopVerificationPolicy,
	options: FederationOptions,
	deadlines: AuthenticationDeadlines,
	confirmationKey?: JWK,
): Promise<Result<PendingDpopProof, ClientAttestationError>> {
	const { request, expectedNonce, freshness } = policy;
	const maxAge = policy.maxAgeSeconds ?? 300;
	const skew = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
	try {
		if (
			!Number.isFinite(maxAge) ||
			maxAge <= 0 ||
			!Number.isFinite(skew) ||
			skew < 0 ||
			!validMethod(request.method) ||
			!["authorization-server", "protected-resource"].includes(request.endpoint) ||
			(policy.replay !== undefined && !["jti", "freshness-only"].includes(policy.replay)) ||
			(expectedNonce !== undefined && !validDpopNonce(expectedNonce)) ||
			(freshness !== undefined && !["iat", "nonce"].includes(freshness.mode)) ||
			(freshness?.mode === "nonce" &&
				(typeof freshness.verify !== "function" ||
					expectedNonce !== undefined ||
					policy.maxAgeSeconds !== undefined))
		)
			return operationalFailure("Invalid DPoP verification policy");
		const algorithms = attestationAlgorithms(options, policy.allowedAlgorithms);
		if (!algorithms.ok) return operationalFailure(algorithms.error.description);
		const parsed = decodeApplicationJwt(jwt, options);
		if (!parsed.ok) return invalid(parsed.error.description);
		const { header, payload } = parsed.value;
		const jwk = JWKSchema.safeParse(header.jwk);
		if (!jwk.success || typeof header.alg !== "string")
			return invalid("DPoP requires a public signing key");
		let key: JWK;
		try {
			key = assertPublicJwk(jwk.data, options.algorithmRegistry);
			if (confirmationKey) {
				if (!samePublicKey(confirmationKey, key, options.algorithmRegistry))
					return invalid(
						"DPoP key does not match the attested client key",
						"invalid_client_attestation",
					);
				assertVerificationKey(confirmationKey, header.alg, options.algorithmRegistry);
			}
		} catch {
			return invalid("Invalid DPoP verification key");
		}
		let audience: string;
		try {
			audience = targetUri(request.url);
			if (
				typeof payload.htu !== "string" ||
				/[?#]/.test(payload.htu) ||
				targetUri(payload.htu) !== audience
			)
				return invalid("DPoP target URI does not match the request");
		} catch {
			return invalid("Invalid DPoP target URI");
		}
		const signed = await verifyAttestationSignature(
			jwt,
			{ keys: [key] },
			"dpop+jwt",
			{ ...options, allowedAlgorithms: algorithms.value },
			undefined,
			true,
		);
		if (!signed.ok)
			return signed.error.code === FederationErrorCode.InvalidRequest
				? invalid(signed.error.description)
				: operationalFailure("DPoP signature verification failed");
		if (
			typeof payload.jti !== "string" ||
			!payload.jti ||
			typeof payload.iat !== "number" ||
			!Number.isFinite(payload.iat) ||
			payload.htm !== request.method
		)
			return invalid("DPoP proof does not identify this HTTP request");
		if (expectedNonce !== undefined && payload.nonce !== expectedNonce)
			return invalid("Supply a fresh DPoP nonce", "use_dpop_nonce");
		if (payload.nonce !== undefined && !validDpopNonce(payload.nonce))
			return invalid(
				"Invalid DPoP nonce",
				freshness?.mode === "nonce" ? "use_dpop_nonce" : "invalid_dpop_proof",
			);
		const keyThumbprint = encodeBase64url(
			await runAsyncOperation(
				() => jwkThumbprint(options.engine, key, options.algorithmRegistry),
				options,
			),
		);
		if (
			request.endpoint === "protected-resource" &&
			(request.tokenKeyThumbprint !== keyThumbprint ||
				payload.ath !==
					(await runAsyncOperation(() => accessTokenHash(request.accessToken, options), options)))
		)
			return invalid("DPoP proof does not match the protected resource's access token");
		let issuedAt = payload.iat;
		let freshnessEnd = issuedAt + maxAge + skew;
		if (freshness?.mode === "nonce") {
			const nonce = payload.nonce;
			if (!validDpopNonce(nonce)) return invalid("Supply a fresh DPoP nonce", "use_dpop_nonce");
			const result = await runAsyncOperation((signal) => freshness.verify(nonce, signal), options);
			if (!result.ok)
				return result.error.code === FederationErrorCode.ServerError
					? result
					: invalid("Supply a fresh DPoP nonce", "use_dpop_nonce");
			({ issuedAt, expiresAt: freshnessEnd } = result.value);
			if (!Number.isFinite(issuedAt) || !Number.isFinite(freshnessEnd) || freshnessEnd <= issuedAt)
				return operationalFailure("Invalid DPoP nonce verification window");
		}
		const now = nowSeconds(options.clock);
		if (freshness?.mode === "nonce") deadlines.dpopNonce = freshnessEnd;
		deadlines.dpopProof = Math.min(
			freshness?.mode === "nonce" ? Infinity : freshnessEnd,
			typeof payload.exp === "number" ? payload.exp + skew : Infinity,
		);
		const expiresAt = Math.min(freshnessEnd, deadlines.dpopProof);
		if (issuedAt > now + skew)
			return freshness?.mode === "nonce"
				? invalid("Supply a fresh DPoP nonce", "use_dpop_nonce")
				: invalid("DPoP proof is outside its validity interval");
		const expired = authenticationExpiry(deadlines, options);
		if (expired) return expired;
		const proof = { keyThumbprint, expiresAt };
		return ok({
			proof,
			...(policy.replay === "freshness-only"
				? {}
				: { claim: { issuer: keyThumbprint, audience, jti: payload.jti, expiresAt } }),
		});
	} catch {
		return operationalFailure("DPoP verification failed, timed out, or was cancelled");
	}
}

/** Claim the proof only after all authentication and host acceptance checks have passed. */
export async function consumeDpopClaim(
	claim: JtiReplayClaim,
	options: FederationOptions,
): Promise<Result<true, ClientAttestationError>> {
	try {
		const store = requireReplayStorage(options.storage, "DPoP");
		const consumed = await runAsyncOperation(() => store.useJti(claim), options);
		return consumed === true ? ok(true) : invalid("DPoP proof has already been used or expired");
	} catch {
		return operationalFailure("DPoP replay storage failed, timed out, or was cancelled");
	}
}
