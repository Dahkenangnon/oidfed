/** Client Attestation and proof-of-possession creation, verification, and authentication. */

// biome-ignore assist/source/organizeImports: Preserve dependency evaluation order.
import { assertVerificationKey } from "@oidfed/crypto";
import { randomUuid } from "./crypto-runtime.js";
import { cloneData } from "./data-copy.js";

import type { KeyringEntry } from "@oidfed/crypto";
import { CryptoError } from "@oidfed/crypto";
import { z } from "zod";
import { runAsyncOperation as runOperation } from "./async-operation.js";
import { isJsonData } from "./callbacks.js";
import {
	DEFAULT_ALLOWED_ALGORITHMS,
	DEFAULT_CLOCK_SKEW_SECONDS,
	DEFAULT_MAX_RESPONSE_BYTES,
	FederationErrorCode,
} from "./constants.js";
import { err, type FederationError, ok, type Result } from "./errors.js";
import {
	checkApplicationJwtHeader as checkProtocolHeader,
	decodeApplicationJwt as decodeToken,
	signApplicationJwt as signToken,
	verifyApplicationJwt,
} from "./jose/application-jwt.js";
import { isValidAlgorithm } from "./jose/keys.js";
import { decodeEntityConfiguration } from "./jose/verify.js";
import { preparePublicJwkSet } from "./jwks/public-material.js";
import { safeLogger } from "./logging.js";
import { type JWK, JWKSchema, type JWKSet } from "./schemas/jwk.js";
import { requireReplayStorage } from "./storage/capabilities.js";
import { entityId, type FederationOptions, nowSeconds } from "./types.js";

/** Protocol failure for the host's HTTP response policy. */
export interface ClientAttestationError extends FederationError {
	readonly attestationError?:
		| "invalid_dpop_proof"
		| "use_dpop_nonce"
		| "use_attestation_challenge"
		| "use_fresh_attestation"
		| "invalid_client_attestation";
}
const failure = (
	description: string,
	attestationError?: ClientAttestationError["attestationError"],
): Result<never, ClientAttestationError> =>
	err({
		code: FederationErrorCode.InvalidRequest,
		description,
		...(attestationError ? { attestationError } : {}),
	});
const invalidCredential = (error: FederationError): Result<never, ClientAttestationError> =>
	error.code === FederationErrorCode.InvalidRequest
		? err({ ...error, attestationError: "invalid_client_attestation" })
		: err({ code: FederationErrorCode.ServerError, description: error.description });
const nonempty = z.string().min(1);
const AttestationSchema = z.looseObject({
	iss: nonempty,
	sub: nonempty,
	exp: z.number().finite(),
	cnf: z
		.looseObject({ jwk: JWKSchema })
		.refine(
			(cnf) => !Object.hasOwn(cnf, "jwe") && !Object.hasOwn(cnf, "jku"),
			"RFC 7800 permits only one key representation",
		),
	iat: z.number().finite().optional(),
	nbf: z.number().finite().optional(),
	wallet_name: z.string().optional(),
	wallet_link: z.url().optional(),
});
const PopSchema = z.looseObject({
	iss: nonempty,
	aud: z.union([nonempty, z.array(nonempty).min(1)]),
	jti: nonempty,
	iat: z.number().finite(),
	nbf: z.number().finite().optional(),
	exp: z.number().finite().optional(),
	challenge: z.string().optional(),
});
const ClientInstanceAttestationSchema = AttestationSchema.omit({
	wallet_name: true,
	wallet_link: true,
}).extend({
	iss: nonempty.optional(),
	iat: z.number().finite(),
});
const SingleAudienceProofSchema = PopSchema.extend({
	iss: nonempty.optional(),
	aud: z.union([nonempty, z.tuple([nonempty])]),
});
/**
 * OAuth draft-12 attestation claims for a client instance. The token carries an issuance time and
 * confirmation key. Its issuer claim is optional.
 */
export type ClientInstanceAttestation = z.infer<typeof ClientInstanceAttestationSchema>;
/**
 * Draft-07 claims, including the confirmation key. For draft 12, `ClientInstanceAttestation` requires
 * `iat` and accepts an optional `iss`.
 */
export type ClientAttestation = z.infer<typeof AttestationSchema>;
/** Shared federation settings and an optional chain used by client-attestation operations. */
export interface ClientAttestationOptions extends FederationOptions {
	readonly profile?: "draft-07";
	readonly trustChain?: readonly string[];
}
/**
 * Select OAuth Client Attestation draft 12 when issuing a client instance attestation. An
 * optional trust chain travels with the signed token.
 */
export interface ClientInstanceAttestationOptions
	extends Omit<ClientAttestationOptions, "profile"> {
	readonly profile: "draft-12";
}
/** Verification keys accepted for an attester, with an optional trust-evidence deadline. */
export interface TrustedClientAttester {
	/** Try unlabeled attester keys after exact kid matches, within the verification candidate limit. */
	readonly allowUnidentifiedKeys?: boolean;
	readonly jwks: JWKSet;
	/** Expiry of the attester's trust evidence, independently of the attestation lifetime. */
	readonly expiresAt?: number;
}
/** The attestation and proof information returned after successful client authentication. */
export interface VerifiedClientAttestation<T = ClientAttestation> {
	readonly attestation: T;
	readonly attester: TrustedClientAttester;
	/** Current verification deadline, including trust and proof freshness where applicable. */
	readonly expiresAt: number;
}
/** Challenge evidence returned after verification. */
export interface VerifiedAttestationChallenge {
	readonly issuedAt: number;
	readonly expiresAt: number;
}
/** Policy for deciding whether attestation evidence is recent enough. */
export type ClientAttestationFreshness =
	| { readonly mode: "iat"; readonly maxAgeSeconds?: number }
	| {
			readonly mode: "challenge";
			readonly verify: (
				challenge: string,
				signal: AbortSignal,
			) => Result<VerifiedAttestationChallenge> | Promise<Result<VerifiedAttestationChallenge>>;
	  };
/** Replay-protection settings for attestation proofs. */
export type ClientAttestationReplay =
	| { readonly mode: "jti" }
	| {
			readonly mode: "challenge";
			/** Atomically consume the challenge until the proof expires (absolute time in epoch seconds). */
			readonly consume: (
				challenge: string,
				expiresAt: number,
				signal: AbortSignal,
			) => boolean | Promise<boolean>;
	  }
	| { readonly mode: "freshness-only" };
/** Subject, confirmation key, expiry, and additional claims for creating a client attestation. */
export interface CreateClientAttestationParams {
	readonly subject: string;
	readonly confirmationKey: JWK;
	readonly expiresAt: number;
	readonly claims?: Readonly<Record<string, unknown>>;
}
/** Receiver binding for an attestation that supplies aud (RFC 7519 §4.1.3). */
export interface ClientAttestationVerificationOptions extends ClientAttestationOptions {
	readonly expectedAudience?: string;
	/** Attestation allowlist. An explicit general protocol policy further restricts it. */
	readonly allowedAttestationAlgorithms?: readonly string[];
	/** The issuer and header are unverified lookup hints, never trust evidence. */
	readonly getAttester: (
		issuer: string,
		header: Readonly<Record<string, unknown>>,
		signal: AbortSignal,
	) => Result<TrustedClientAttester> | Promise<Result<TrustedClientAttester>>;
}
/** Trust, freshness, audience, and replay settings for client-attestation authentication. */
export interface AuthenticateClientAttestationOptions
	extends Omit<ClientAttestationVerificationOptions, "expectedAudience"> {
	/** Proof allowlist. An explicit general protocol policy further restricts it. */
	readonly allowedProofAlgorithms?: readonly string[];
	readonly audience: string;
	/** At a token endpoint, bind a present form client_id to the signed attestation subject. */
	readonly clientId?: string;
	readonly expectedChallenge?: string;
	readonly maxProofAgeSeconds?: number;
	readonly freshness?: ClientAttestationFreshness;
	readonly replay?: ClientAttestationReplay;
	readonly acceptClient: (
		verified: VerifiedClientAttestation,
		signal?: AbortSignal,
	) => boolean | Promise<boolean>;
}

/**
 * Verify an OAuth draft-12 attestation using keys authorized by getAttester. The issuer hint may
 * be absent and cannot establish trust on its own.
 */
export interface ClientInstanceVerificationOptions
	extends Omit<ClientAttestationVerificationOptions, "profile" | "getAttester"> {
	readonly profile: "draft-12";
	/** Resolve trusted keys independently of the optional, unverified issuer hint. */
	readonly getAttester: (
		issuer: string | undefined,
		header: Readonly<Record<string, unknown>>,
		signal: AbortSignal,
	) => Result<TrustedClientAttester> | Promise<Result<TrustedClientAttester>>;
}
/** A receiver can request a newer attestation even while its signature and expiry are valid. */
export type ClientAcceptanceDecision = boolean | { readonly error: "use_fresh_attestation" };
/**
 * Authenticate a draft-12 client with a dedicated Client Attestation PoP JWT. The receiver
 * supplies audience, replay protection and the final client acceptance policy.
 */
export interface DedicatedProofAuthenticationOptions
	extends Omit<AuthenticateClientAttestationOptions, "profile" | "getAttester" | "acceptClient">,
		Omit<ClientInstanceVerificationOptions, "expectedAudience"> {
	readonly acceptClient: (
		verified: VerifiedClientAttestation<ClientInstanceAttestation>,
		signal?: AbortSignal,
	) => ClientAcceptanceDecision | Promise<ClientAcceptanceDecision>;
}
type Claims = ClientAttestation | ClientInstanceAttestation;
type IssueOptions = ClientAttestationOptions | ClientInstanceAttestationOptions;
type VerifyOptions = ClientAttestationVerificationOptions | ClientInstanceVerificationOptions;

/** Bound application verification hooks and release the caller promptly on cancellation. */
export async function invokeVerificationPolicy<T>(
	policy: (context: T, signal?: AbortSignal) => boolean | Promise<boolean>,
	context: T,
	options: FederationOptions,
	operation = "Application verification",
): Promise<Result<true>> {
	return evaluatePolicy(policy, context, options, operation, false);
}

export function acceptAttestedClient<T>(
	policy: (
		context: T,
		signal?: AbortSignal,
	) => ClientAcceptanceDecision | Promise<ClientAcceptanceDecision>,
	context: T,
	options: FederationOptions,
	allowRefresh: boolean,
) {
	return evaluatePolicy(policy, context, options, "Client acceptance", allowRefresh);
}

async function evaluatePolicy<T>(
	policy: (
		context: T,
		signal?: AbortSignal,
	) => ClientAcceptanceDecision | Promise<ClientAcceptanceDecision>,
	context: T,
	options: FederationOptions,
	operation: string,
	allowRefresh: boolean,
): Promise<Result<true, ClientAttestationError>> {
	const logger = safeLogger(options.logger);
	if (options.signal?.aborted) {
		logger?.debug(`${operation} cancelled`);
		return failure("Required verification policy is missing or cancelled");
	}
	if (typeof policy !== "function") {
		logger?.warn(`${operation} callback is required`);
		return failure("Required verification policy is missing or cancelled");
	}
	try {
		const accepted = await runOperation((signal) => policy(cloneData(context), signal), options);
		if (accepted === true) return ok(true);
		if (
			allowRefresh &&
			accepted &&
			typeof accepted === "object" &&
			Object.hasOwn(accepted, "error") &&
			Reflect.ownKeys(accepted).length === 1 &&
			accepted.error === "use_fresh_attestation"
		)
			return failure("The receiver requires a newer Client Attestation", "use_fresh_attestation");
		logger?.warn(`${operation} rejected the input`);
		return failure(
			"Verification policy rejected the input",
			allowRefresh ? "invalid_client_attestation" : undefined,
		);
	} catch {
		if (options.signal?.aborted) logger?.debug(`${operation} cancelled`);
		else logger?.error(`${operation} failed or timed out`);
		return err({
			code: FederationErrorCode.ServerError,
			description: "Verification policy failed, timed out, or was cancelled",
		});
	}
}

async function createClientAttestationImpl(
	issuer: string | undefined,
	params: CreateClientAttestationParams,
	signer: KeyringEntry,
	options: IssueOptions,
): Promise<Result<string>> {
	safeLogger(options?.logger)?.debug("Creating a Client Attestation");

	if (
		!isJsonData(params.claims ?? {}) ||
		Object.keys(params.claims ?? {}).some((name) => ["iss", "sub", "exp", "cnf"].includes(name))
	)
		return failure("Additional claims cannot replace attestation identity or key claims");
	if (
		options.profile !== undefined &&
		options.profile !== "draft-07" &&
		options.profile !== "draft-12"
	)
		return failure("Unsupported Client Attestation profile");
	const requestProfile = options.profile === "draft-12";
	const parsed = (requestProfile ? ClientInstanceAttestationSchema : AttestationSchema).safeParse({
		...(requestProfile ? { iat: nowSeconds(options.clock) } : {}),
		...params.claims,
		...(issuer === undefined ? {} : { iss: issuer }),
		sub: params.subject,
		exp: params.expiresAt,
		cnf: { jwk: params.confirmationKey },
	});
	const now = nowSeconds(options.clock);
	// ACA §5.1 allows historical issuance and delayed activation; these intervals
	// must still be usable. Callers own the accuracy of an explicit historical iat.
	if (
		!parsed.success ||
		!Number.isFinite(now) ||
		parsed.data.exp <= now ||
		(parsed.data.iat !== undefined && parsed.data.iat > now) ||
		(parsed.data.nbf !== undefined && parsed.data.nbf >= parsed.data.exp)
	)
		return failure("Invalid Client Attestation claims or expiration");
	if (options.trustChain !== undefined) {
		const first: unknown = Array.isArray(options.trustChain) ? options.trustChain[0] : undefined;
		if (typeof first !== "string")
			return failure("trust_chain must begin with the attester's Entity Configuration");
		const configuration = decodeEntityConfiguration(first, options);
		if (
			!configuration.ok ||
			configuration.value.payload.iss !== configuration.value.payload.sub ||
			(issuer !== undefined && configuration.value.payload.sub !== issuer)
		)
			return failure("trust_chain must begin with the attester's Entity Configuration");
	}
	const key = await validateConfirmationKey(parsed.data.cnf.jwk, options);
	if (!key.ok) return key;
	return signToken(
		parsed.data,
		"oauth-client-attestation+jwt",
		signer,
		options,
		options.trustChain,
	);
}

/** Resolve a token-specific policy before reading unverified claims or looking up trust. */
export function attestationAlgorithms(
	options: FederationOptions,
	specific: readonly string[] | undefined,
): Result<readonly string[], ClientAttestationError> {
	const general = options.allowedAlgorithms;
	for (const list of [general, specific]) {
		if (
			list !== undefined &&
			(!Array.isArray(list) ||
				!list.length ||
				!Array.from(list).every((id) => isValidAlgorithm(id, options.algorithmRegistry)))
		)
			return failure("Invalid allowed signing algorithms", "invalid_client_attestation");
	}
	const effective =
		general && specific
			? specific.filter((id) => general.includes(id))
			: [...(specific ?? general ?? DEFAULT_ALLOWED_ALGORITHMS)];
	return effective.length
		? ok(effective)
		: failure("No allowed signing algorithms for this token", "invalid_client_attestation");
}

export async function verifyAttestationSignature(
	jwt: string,
	keys: JWKSet,
	typ: string,
	options: FederationOptions,
	audience?: string,
	keySelection: boolean | "allow-unidentified-keys" = false,
) {
	try {
		return await runOperation(
			(signal) =>
				verifyApplicationJwt(jwt, keys, typ, { ...options, signal }, audience, keySelection),
			options,
		);
	} catch {
		return err({
			code: FederationErrorCode.ServerError,
			description: "Signature verification timed out or was cancelled",
		});
	}
}

async function verifyClientAttestationImpl<T extends Claims>(
	jwt: string,
	options: VerifyOptions,
	schema: z.ZodType<T>,
	resolve: (
		claims: T,
		header: Record<string, unknown>,
		signal: AbortSignal,
	) => ReturnType<VerifyOptions["getAttester"]>,
): Promise<Result<VerifiedClientAttestation<T>, ClientAttestationError>> {
	safeLogger(options?.logger)?.debug("Verifying a Client Attestation");

	const algorithms = attestationAlgorithms(options, options.allowedAttestationAlgorithms);
	if (!algorithms.ok) return algorithms;
	const decoded = decodeToken(jwt, options);
	if (!decoded.ok) return invalidCredential(decoded.error);
	const header = checkProtocolHeader(
		decoded.value.header,
		"oauth-client-attestation+jwt",
		algorithms.value,
		options.algorithmRegistry,
	);
	if (!header.ok) return invalidCredential(header.error);
	const input = schema.safeParse(decoded.value.payload);
	if (!input.success)
		return failure("Invalid Client Attestation claims", "invalid_client_attestation");
	const confirmation = await validateConfirmationKey(input.data.cnf.jwk, options);
	if (!confirmation.ok) return invalidCredential(confirmation.error);
	const now = nowSeconds(options.clock);
	const skew = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
	if (
		!Number.isFinite(skew) ||
		!Number.isFinite(now) ||
		skew < 0 ||
		(options.profile === "draft-12" && (input.data.iat ?? Infinity) > now + skew) ||
		(input.data.nbf !== undefined && input.data.nbf > now + skew)
	)
		return failure("Client Attestation is outside its validity interval");
	if (input.data.exp + skew <= now)
		return failure("Client Attestation has expired", "use_fresh_attestation");
	const audience = decoded.value.payload.aud;
	if (
		audience !== undefined &&
		(!options.expectedAudience ||
			!(typeof audience === "string"
				? audience === options.expectedAudience
				: Array.isArray(audience) &&
					audience.every((item) => typeof item === "string") &&
					audience.includes(options.expectedAudience)))
	) {
		safeLogger(options?.logger)?.warn(
			"Client Attestation aud requires a matching expectedAudience",
		);
		return failure("Client Attestation audience requires a matching expectedAudience");
	}
	const headerChain = decoded.value.header.trust_chain;
	if (
		headerChain !== undefined &&
		(!Array.isArray(headerChain) || !headerChain.every((item) => typeof item === "string"))
	)
		return failure("Invalid trust_chain header", "invalid_client_attestation");
	let trusted: Result<TrustedClientAttester>;
	try {
		trusted = await runOperation(
			(signal) => resolve(input.data, cloneData(decoded.value.header), signal),
			options,
		);
	} catch {
		return err({
			code: FederationErrorCode.ServerError,
			description: "Attester trust establishment failed or was cancelled",
		});
	}
	if (!trusted.ok) return trusted;
	let attester: TrustedClientAttester;
	try {
		attester = cloneData(trusted.value);
	} catch {
		return failure("Invalid attester evidence");
	}
	if (attester.expiresAt !== undefined && !Number.isFinite(attester.expiresAt))
		return failure("Invalid attester trust expiry");
	const deadlines = {
		attestation: input.data.exp + skew,
		attester: attester.expiresAt ?? Infinity,
	};
	const beforeSignature = authenticationExpiry(deadlines, options);
	if (beforeSignature) return beforeSignature;
	const checked = await verifyAttestationSignature(
		jwt,
		attester.jwks,
		"oauth-client-attestation+jwt",
		{ ...options, allowedAlgorithms: algorithms.value },
		audience === undefined ? undefined : options.expectedAudience,
		attester.allowUnidentifiedKeys === true ? "allow-unidentified-keys" : false,
	);
	if (!checked.ok && checked.error.code !== FederationErrorCode.InvalidRequest)
		return invalidCredential(checked.error);
	const afterSignature = authenticationExpiry(deadlines, options);
	if (afterSignature) return afterSignature;
	if (!checked.ok) return invalidCredential(checked.error);
	safeLogger(options?.logger)?.info("Client Attestation verification completed");
	return ok({
		attestation: input.data,
		attester,
		expiresAt: Math.min(input.data.exp + skew, attester.expiresAt ?? Infinity),
	});
}

/** Keep each deadline until replay consumption finishes so the client receives the right recovery action. */
export interface AuthenticationDeadlines {
	attestation?: number;
	attester?: number;
	challenge?: number;
	challengeNotBefore?: number;
	dedicatedProof?: number;
	dedicatedNotBefore?: number;
	dpopNonce?: number;
	dpopProof?: number;
}

export function authenticationExpiry(
	deadlines: AuthenticationDeadlines,
	options: FederationOptions,
) {
	if (options.signal?.aborted)
		return err({
			code: FederationErrorCode.ServerError,
			description: "Client authentication was cancelled",
		});
	const now = nowSeconds(options.clock);
	if (now >= (deadlines.attestation ?? Infinity))
		return failure("Client Attestation has expired", "use_fresh_attestation");
	if (now >= (deadlines.attester ?? Infinity)) return failure("Attester trust has expired");
	if (now < (deadlines.challengeNotBefore ?? -Infinity) || now >= (deadlines.challenge ?? Infinity))
		return failure(
			"Server challenge is outside its validity interval",
			"use_attestation_challenge",
		);
	if (now >= (deadlines.dpopNonce ?? Infinity))
		return failure("Supply a fresh DPoP nonce", "use_dpop_nonce");
	if (
		now < (deadlines.dedicatedNotBefore ?? -Infinity) ||
		now >= (deadlines.dedicatedProof ?? Infinity)
	)
		return failure(
			"Client Attestation PoP is outside its validity interval",
			"invalid_client_attestation",
		);
	if (now >= (deadlines.dpopProof ?? Infinity))
		return failure("DPoP proof has expired", "invalid_dpop_proof");
	return undefined;
}

async function authenticateClientAttestationImpl<T extends Claims>(
	attestationJwt: string,
	popJwt: string,
	options: AuthenticateClientAttestationOptions | DedicatedProofAuthenticationOptions,
	verifyAttestation: () => Promise<Result<VerifiedClientAttestation<T>, ClientAttestationError>>,
	acceptClient: (
		verified: VerifiedClientAttestation<T>,
		signal?: AbortSignal,
	) => ClientAcceptanceDecision | Promise<ClientAcceptanceDecision>,
	deadlines: AuthenticationDeadlines = {},
): Promise<Result<VerifiedClientAttestation<T>, ClientAttestationError>> {
	const requestProfile = options.profile === "draft-12";
	safeLogger(options?.logger)?.debug("Authenticating a Client with Client Attestation PoP");

	const maxAge =
		(options.freshness?.mode === "iat" ? options.freshness.maxAgeSeconds : undefined) ??
		options.maxProofAgeSeconds ??
		300;
	const replay =
		options.replay ??
		(options.storage?.capabilities.includes("replay") ? { mode: "jti" as const } : undefined);
	const skew = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
	try {
		validateAudience(options.audience, requestProfile);
	} catch {
		safeLogger(options?.logger)?.warn(
			"Client Attestation PoP requires a valid authorization server audience",
		);
		return failure("Expected authorization server audience must be a valid issuer identifier");
	}
	if (!replay)
		safeLogger(options.logger)?.warn(
			"Configure replay storage or a Client Attestation PoP replay policy",
		);
	if (typeof options.acceptClient !== "function")
		safeLogger(options.logger)?.warn("Provide acceptClient to decide whether to accept the client");
	if (
		!Number.isFinite(maxAge) ||
		maxAge <= 0 ||
		!Number.isFinite(skew) ||
		skew < 0 ||
		!replay ||
		(options.freshness !== undefined && !["iat", "challenge"].includes(options.freshness.mode)) ||
		(replay !== undefined && !["jti", "challenge", "freshness-only"].includes(replay.mode)) ||
		(replay?.mode === "challenge" && typeof replay.consume !== "function") ||
		(replay?.mode === "jti" && !options.storage?.capabilities.includes("replay")) ||
		(options.freshness !== undefined && options.maxProofAgeSeconds !== undefined) ||
		typeof options.acceptClient !== "function" ||
		!options.audience ||
		(options.expectedChallenge !== undefined &&
			(typeof options.expectedChallenge !== "string" ||
				options.expectedChallenge.trim().length === 0))
	)
		return failure("Invalid client authentication configuration");

	const algorithms = attestationAlgorithms(options, options.allowedProofAlgorithms);
	if (!algorithms.ok) return algorithms;
	const parsed = decodeToken(popJwt, options);
	if (!parsed.ok) return invalidCredential(parsed.error);
	const header = checkProtocolHeader(
		parsed.value.header,
		"oauth-client-attestation-pop+jwt",
		algorithms.value,
		options.algorithmRegistry,
	);
	if (!header.ok) return invalidCredential(header.error);
	const proof = (requestProfile ? SingleAudienceProofSchema : PopSchema).safeParse(
		parsed.value.payload,
	);
	if (!proof.success)
		return failure("Invalid attestation proof claims", "invalid_client_attestation");
	const claims = proof.data;
	// These unverified fields may reject a request early; acceptance still requires both signatures.
	const decodedAttestation = decodeToken(attestationJwt, options);
	if (!decodedAttestation.ok) return invalidCredential(decodedAttestation.error);
	const attestationInput = (
		requestProfile ? ClientInstanceAttestationSchema : AttestationSchema
	).safeParse(decodedAttestation.value.payload);
	if (!attestationInput.success)
		return failure("Invalid Client Attestation claims", "invalid_client_attestation");
	const attestation = attestationInput.data;
	if (
		(!requestProfile && claims.iss !== attestation.sub) ||
		(options.clientId !== undefined && options.clientId !== attestation.sub)
	)
		return failure("Client identifiers do not match", "invalid_client_attestation");
	if (options.expectedChallenge !== undefined && claims.challenge !== options.expectedChallenge)
		return failure("Client challenge does not match", "use_attestation_challenge");
	let freshnessStart = claims.iat;
	let freshnessEnd = claims.iat + maxAge;
	if (options.freshness?.mode === "challenge") {
		if (claims.challenge === undefined)
			return failure("A server challenge is required", "use_attestation_challenge");
		try {
			const verifier = options.freshness.verify;
			const challengeValue = claims.challenge;
			const challenge = await runOperation((signal) => verifier(challengeValue, signal), options);
			if (!challenge.ok)
				return challenge.error.code === FederationErrorCode.ServerError
					? challenge
					: failure("Invalid server challenge", "use_attestation_challenge");
			if (
				!Number.isFinite(challenge.value.issuedAt) ||
				!Number.isFinite(challenge.value.expiresAt) ||
				challenge.value.expiresAt <= challenge.value.issuedAt
			)
				return failure("Invalid server challenge", "use_attestation_challenge");
			freshnessStart = challenge.value.issuedAt;
			freshnessEnd = challenge.value.expiresAt;
		} catch {
			return err({
				code: FederationErrorCode.ServerError,
				description: "Challenge verification failed or timed out",
			});
		}
	}
	deadlines.attestation = attestation.exp + skew;
	if (options.freshness?.mode === "challenge") {
		deadlines.challenge = freshnessEnd + skew;
		deadlines.challengeNotBefore = freshnessStart - skew;
	}
	deadlines.dedicatedNotBefore = Math.max(freshnessStart, claims.nbf ?? -Infinity) - skew;
	deadlines.dedicatedProof =
		Math.min(
			claims.exp ?? Infinity,
			options.freshness?.mode === "challenge" ? Infinity : freshnessEnd,
		) + skew;
	// A renewed attestation may bind the same key while this proof is still valid.
	const replayExpiresAt = Math.min(deadlines.dedicatedProof, deadlines.challenge ?? Infinity);
	const expired = () => authenticationExpiry(deadlines, options);
	const initialExpiry = expired();
	if (initialExpiry) return initialExpiry;
	const audiences = typeof claims.aud === "string" ? [claims.aud] : claims.aud;
	if (!audiences.includes(options.audience))
		return failure(
			"Attestation proof audience or freshness check failed",
			"invalid_client_attestation",
		);
	const verified = await verifyAttestation();
	if (!verified.ok) return verified;
	deadlines.attester = verified.value.attester.expiresAt ?? Infinity;
	const trustExpiry = expired();
	if (trustExpiry) return trustExpiry;
	const checked = await verifyAttestationSignature(
		popJwt,
		{ keys: [attestation.cnf.jwk] },
		"oauth-client-attestation-pop+jwt",
		{ ...options, allowedAlgorithms: algorithms.value },
		options.audience,
		true,
	);
	if (!checked.ok && checked.error.code !== FederationErrorCode.InvalidRequest)
		return invalidCredential(checked.error);
	const signatureExpiry = expired();
	if (signatureExpiry) return signatureExpiry;
	if (!checked.ok) return invalidCredential(checked.error);
	const accepted = await acceptAttestedClient(
		acceptClient,
		verified.value,
		options,
		requestProfile,
	);
	if (!accepted.ok && accepted.error.code === FederationErrorCode.ServerError) return accepted;
	const acceptanceExpiry = expired();
	if (acceptanceExpiry) return acceptanceExpiry;
	if (!accepted.ok) return accepted;
	if (replay.mode !== "freshness-only") {
		const consumed = await invokeVerificationPolicy(
			(_, signal) =>
				replay.mode === "jti"
					? requireReplayStorage(options.storage, "Client Attestation PoP").useJti({
							issuer: attestation.sub,
							audience: options.audience,
							jti: claims.jti,
							expiresAt: replayExpiresAt,
						})
					: claims.challenge === undefined || signal === undefined
						? false
						: replay.consume(claims.challenge, replayExpiresAt, signal),
			undefined,
			options,
			"Client Attestation PoP replay protection",
		);
		if (!consumed.ok && consumed.error.code === FederationErrorCode.ServerError) return consumed;
		const replayExpiry = expired();
		if (replayExpiry) return replayExpiry;
		if (!consumed.ok)
			return failure(
				"Attestation proof was already used or replay protection could not be completed",
				requestProfile && replay.mode === "challenge" ? "use_attestation_challenge" : undefined,
			);
	}

	return ok({ ...verified.value, expiresAt: Math.min(verified.value.expiresAt, replayExpiresAt) });
}

/** Validate the designated PoP key, without tightening received federation JWK Sets. */
async function validateConfirmationKey(
	key: JWK,
	options: FederationOptions,
): Promise<Result<true>> {
	// The set helper checks public material. This local identifier does not alter cnf.jwk.
	const { engine, algorithmRegistry } = options;
	const material = preparePublicJwkSet(
		{ keys: [{ ...key, kid: key.kid ?? "confirmation" }] },
		algorithmRegistry,
	);
	if (!material.ok) return failure("Invalid Client Attestation confirmation key material");
	if (
		(key.use !== undefined && key.use !== "sig") ||
		(key.key_ops !== undefined && !key.key_ops.includes("verify"))
	)
		return failure("Client Attestation confirmation key must permit signature verification");
	for (const alg of engine.algorithms) {
		if (key.alg !== undefined && key.alg !== alg) continue;

		try {
			assertVerificationKey(key, alg, algorithmRegistry);
			await runOperation(() => engine.validatePublicKey(key, alg), options);
			return ok(true);
		} catch (cause) {
			if (
				!(cause instanceof CryptoError) ||
				!["MALFORMED_KEY", "UNSUPPORTED_ALGORITHM"].includes(cause.code)
			)
				return err({
					code: "ERR_CRYPTO_OPERATION_FAILED",
					description: "Confirmation key validation failed",
					cause,
				});
		}
	}
	return failure("Client Attestation confirmation key has no usable signing algorithm");
}

/** RFC 7515 Appendix C rules apply to all three compact segments, including the signature. */
export function isCompactAttestationJwt(
	jwt: string,
	options: Pick<FederationOptions, "maxResponseBytes" | "maxCompactBytes">,
): boolean {
	return (
		/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(jwt) &&
		jwt.split(".").every((segment) => segment.length % 4 !== 1) &&
		decodeToken(jwt, options).ok
	);
}

/** ACA §7.2 syntax parsing; authenticate the returned pair before accepting its claims. */
export function parseConcatenatedClientAttestation(
	value: string,
	options: Pick<ClientAttestationOptions, "maxResponseBytes"> = {},
): Result<{ attestationJwt: string; popJwt: string }> {
	const limit = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
	if (
		!Number.isSafeInteger(limit) ||
		limit <= 0 ||
		typeof value !== "string" ||
		value.length > limit
	)
		return failure("Invalid or oversized concatenated attestation");
	const parts = value.split("~");
	if (parts.length !== 2) return failure("Concatenated attestation requires exactly two JWTs");
	const [attestationJwt, popJwt] = parts;
	if (!attestationJwt || !popJwt)
		return failure("Concatenated attestation requires two nonempty JWTs");
	for (const jwt of parts) {
		if (!isCompactAttestationJwt(jwt, options))
			return failure("Concatenated attestation contains a malformed JWT");
	}
	return ok({ attestationJwt, popJwt });
}

/** Create a client attestation using the caller's trusted attester signing key. */
export function createClientAttestation(
	issuer: string,
	params: CreateClientAttestationParams,
	signer: KeyringEntry,
	options: ClientAttestationOptions,
): Promise<Result<string>>;
export function createClientAttestation(
	issuer: string | undefined,
	params: CreateClientAttestationParams,
	signer: KeyringEntry,
	options: ClientInstanceAttestationOptions,
): Promise<Result<string>>;
export async function createClientAttestation(
	issuer: string | undefined,
	params: CreateClientAttestationParams,
	signer: KeyringEntry,
	options: IssueOptions,
): Promise<Result<string>> {
	try {
		return await createClientAttestationImpl(issuer, params, signer, options);
	} catch {
		return failure("Client Attestation creation failed");
	}
}
/**
 * Verify an attestation against caller-established attester trust and return a Result.
 * This checks the attestation; authenticating its holder also requires the proof-of-possession
 * flow.
 */
export function verifyClientAttestation(
	jwt: string,
	options: ClientAttestationVerificationOptions,
): Promise<Result<VerifiedClientAttestation, ClientAttestationError>>;
export function verifyClientAttestation(
	jwt: string,
	options: ClientInstanceVerificationOptions,
): Promise<Result<VerifiedClientAttestation<ClientInstanceAttestation>, ClientAttestationError>>;
export async function verifyClientAttestation(
	jwt: string,
	options: VerifyOptions,
): Promise<Result<VerifiedClientAttestation<Claims>, ClientAttestationError>> {
	try {
		if (options.profile === "draft-12")
			return await verifyClientAttestationImpl(
				jwt,
				options,
				ClientInstanceAttestationSchema,
				(claims, header, signal) => options.getAttester(claims.iss, header, signal),
			);
		if (options.profile !== undefined && options.profile !== "draft-07")
			return failure("Unsupported Client Attestation profile");
		return await verifyClientAttestationImpl(
			jwt,
			options,
			AttestationSchema,
			(claims, header, signal) => options.getAttester(claims.iss, header, signal),
		);
	} catch {
		return failure("Client Attestation verification failed");
	}
}
/**
 * Verify the attestation and proof, enforce configured replay protection, and invoke acceptClient.
 * The host establishes attester trust and decides whether the authenticated client is acceptable.
 */
export async function authenticateClientAttestation(
	attestationJwt: string,
	popJwt: string,
	options: AuthenticateClientAttestationOptions,
): Promise<Result<VerifiedClientAttestation, ClientAttestationError>> {
	try {
		if (
			(options.profile !== undefined && options.profile !== "draft-07") ||
			Object.hasOwn(options, "proofMethod") ||
			Object.hasOwn(options, "dpop")
		)
			return failure("Use the request headers for draft-12 authentication");
		return await authenticateClientAttestationImpl(
			attestationJwt,
			popJwt,
			options,
			() =>
				verifyClientAttestation(attestationJwt, { ...options, expectedAudience: options.audience }),
			options.acceptClient,
		);
	} catch {
		return failure("Client authentication failed");
	}
}
/** Used after the HTTP receiver has selected the dedicated proof mechanism. */
export function authenticateDedicatedProof(
	attestationJwt: string,
	popJwt: string,
	options: DedicatedProofAuthenticationOptions,
	deadlines: AuthenticationDeadlines,
) {
	return authenticateClientAttestationImpl(
		attestationJwt,
		popJwt,
		options,
		() =>
			verifyClientAttestation(attestationJwt, { ...options, expectedAudience: options.audience }),
		options.acceptClient,
		deadlines,
	);
}
function validateAudience(value: string, requestProfile: boolean) {
	if (!requestProfile) {
		entityId(value);
		return;
	}
	const url = new URL(value);
	if (url.protocol !== "https:" || url.username || url.password || value.includes("#"))
		throw new TypeError("Expected an HTTPS receiver identifier");
}
/** Client identity, audience, and signing inputs for an attestation proof of possession. */
export interface CreateClientAttestationProofParams {
	readonly clientId: string;
	readonly audience: string;
	readonly challenge?: string;
	readonly claims?: Readonly<Record<string, unknown>>;
}
/** Each invocation creates a new jti. Reuse the attestation, never its proof. */
export function createClientAttestationProof(
	params: CreateClientAttestationProofParams,
	signer: KeyringEntry,
	options: ClientAttestationOptions,
): Promise<Result<string>>;
export function createClientAttestationProof(
	params: Omit<CreateClientAttestationProofParams, "clientId">,
	signer: KeyringEntry,
	options: ClientInstanceAttestationOptions,
): Promise<Result<string>>;
export async function createClientAttestationProof(
	params: Omit<CreateClientAttestationProofParams, "clientId"> & { readonly clientId?: string },
	signer: KeyringEntry,
	options: IssueOptions,
): Promise<Result<string>> {
	try {
		if (
			options.profile !== undefined &&
			options.profile !== "draft-07" &&
			options.profile !== "draft-12"
		)
			return failure("Unsupported Client Attestation profile");
		const requestProfile = options.profile === "draft-12";
		validateAudience(params.audience, requestProfile);
		if (
			!isJsonData(params.claims ?? {}) ||
			Object.keys(params.claims ?? {}).some(
				(key) =>
					(!requestProfile && key === "iss") || ["aud", "iat", "jti", "challenge"].includes(key),
			)
		)
			return failure("Additional claims cannot replace proof claims");
		const now = nowSeconds(options.clock);
		const proof = (requestProfile ? SingleAudienceProofSchema : PopSchema).safeParse({
			...params.claims,
			...(requestProfile ? {} : { iss: params.clientId }),
			aud: params.audience,
			iat: now,
			jti: await randomUuid(options.engine),
			...(params.challenge !== undefined ? { challenge: params.challenge } : {}),
		});
		if (
			!proof.success ||
			(proof.data.exp !== undefined && proof.data.exp <= now) ||
			(proof.data.nbf !== undefined &&
				proof.data.exp !== undefined &&
				proof.data.nbf >= proof.data.exp)
		)
			return failure("Invalid Client Attestation PoP claims");
		return signToken(proof.data, "oauth-client-attestation-pop+jwt", signer, options);
	} catch {
		return failure("Client Attestation PoP creation failed");
	}
}
/** Syntactic serialization only; receivers must authenticate the pair. */
export function serializeClientAttestation(attestationJwt: string, popJwt: string): Result<string> {
	const checked = parseConcatenatedClientAttestation(`${attestationJwt}~${popJwt}`);
	return checked.ok ? ok(`${attestationJwt}~${popJwt}`) : checked;
}
/** Construct attestation authentication headers after validating the two serialized JWT values. */
export function clientAttestationHeaders(attestationJwt: string, popJwt: string): Result<Headers> {
	const checked = serializeClientAttestation(attestationJwt, popJwt);
	return checked.ok
		? ok(
				new Headers({
					"OAuth-Client-Attestation": attestationJwt,
					"OAuth-Client-Attestation-PoP": popJwt,
				}),
			)
		: checked;
}
/** Fetch Headers combines duplicates; combined values fail the single-JWT grammar. */
export function parseClientAttestationHeaders(
	headers: Headers,
	options: Pick<FederationOptions, "maxResponseBytes"> = {},
): Result<{ attestationJwt: string; popJwt: string }, ClientAttestationError> {
	const attestation = headers.get("OAuth-Client-Attestation"),
		proof = headers.get("OAuth-Client-Attestation-PoP");
	if (!attestation || !proof)
		return failure(
			"Exactly one Client Attestation and PoP header are required",
			"invalid_client_attestation",
		);
	const parsed = parseConcatenatedClientAttestation(`${attestation}~${proof}`, options);
	return parsed.ok ? parsed : invalidCredential(parsed.error);
}
