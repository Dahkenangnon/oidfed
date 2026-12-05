/** Bind a host-verified credential signature to a trusted issuer’s effective signing keys. */

import {
	cloneData,
	DEFAULT_MAX_CHAIN_LENGTH,
	err,
	type FederationError,
	FederationErrorCode,
	InternalErrorCode,
	isValidEntityId,
	type JWKSet,
	nowSeconds,
	ok,
	type Result,
	runAsyncOperation,
	type TrustAnchorSet,
	waitForOperation,
} from "@oidfed/core";
import {
	assertPublicJwk,
	assertVerificationKey,
	type Jwk,
	type PublicJwk,
	samePublicKey,
} from "@oidfed/crypto";
import { z } from "zod";
import {
	failure,
	operationExhausted,
	operationOptions,
	type TrustedWalletEntity,
	trustedEntities,
	type WalletTrustOptions,
} from "./trust.js";

/**
 * The adapter's inspection returns the technical HTTPS `issuerId`, credential `format`, and, for
 * offline verification, `protectedTrustChain` from the issuer signature's protected header. Oidfed uses
 * these values to locate evidence.
 */
export interface CredentialIssuerHint {
	readonly issuerId: string;
	readonly format: string;
	/** The chain from the issuer signature's protected header, for offline verification. */
	readonly protectedTrustChain?: readonly string[];
}

/**
 * The adapter returns the authenticated hint fields, the exact public `signingKey` used, and the
 * authenticated `algorithm`. Use the protected JOSE algorithm name for JWS or `{ formatSpecific: name
 * }` for another proof scheme. Supply `validUntil` as the earliest exclusive Unix expiry of the
 * credential and the evidence used to verify it, or `null` when all of it has unlimited validity. For a
 * format-specific proof, the adapter verifies that its algorithm supports the signing key. Oidfed
 * checks the reported algorithm against any configured `allowedAlgorithms` list and the published key’s
 * `alg` when present.
 */
export interface VerifiedCredentialSignature extends CredentialIssuerHint {
	/** The exact public key that the adapter used to verify the issuer signature. */
	readonly signingKey: Jwk;
	/** Authenticated JOSE alg, or an algorithm identifier from another proof format. */
	readonly algorithm: string | { readonly formatSpecific: string };
	/** Earliest exclusive expiry of the credential and the evidence used by the adapter. */
	readonly validUntil: number | null;
	/** The credential type authenticated by the adapter, when the format supplies one. */
	readonly credentialType?: string | readonly string[];
}

/**
 * Federation discovery and validation errors retain their Core error codes. When present, `reason`
 * identifies the stage that failed.
 */
export interface FederatedCredentialError extends FederationError {
	readonly reason?:
		| "cancelled"
		| "timeout"
		| "adapter_failure"
		| "unsupported_identifier"
		| "unsupported_format"
		| "offline_evidence_required"
		| "receipt_mismatch"
		| "no_matching_key"
		| "signature_invalid"
		| "key_mismatch"
		| "algorithm_disallowed"
		| "evidence_expired"
		| "entitlement_denied";
}

type SignatureDecision = VerifiedCredentialSignature | "no_matching_key" | undefined;
type EntitlementDecision = false | { readonly validUntil: number | null };

/**
 * Issuer path and current effective signing key matched to the signature verified by the host's
 * credential adapter. The exclusive validUntil deadline includes the chain, credential and any
 * issuance entitlement.
 */
export interface VerifiedFederatedCredential {
	/** Issuer path whose effective metadata authorized the signing key. */
	readonly issuer: TrustedWalletEntity;
	/** Public key matched by material to the key reported by the credential adapter. */
	readonly signingKey: PublicJwk;
	/** Whether discovery or the credential’s embedded chain established the issuer path. */
	readonly source: "discovery" | "embedded";
	/** Exclusive Unix expiry of the chain, credential verification, and entitlement combined. */
	readonly validUntil: number;
}

/**
 * Options for the Wallet Draft 06 §8.7 verifier. The host supplies `credentialAdapter.inspect` and
 * `credentialAdapter.verify`. Both receive the original serialized credential and a cancellation
 * signal. Inspection returns a format and technical HTTPS issuer ID as lookup hints. Verification must
 * authenticate the issuer signature using the supplied keys and return the authenticated issuer,
 * format, and exact public key used. When available, return the authenticated credential type for the
 * Trust Framework.
 */
export interface FederatedCredentialVerificationOptions
	extends Omit<WalletTrustOptions, "trustChain" | "entityChains"> {
	readonly credentialAdapter: {
		/** Inspect the original serialization. The result is a lookup hint. */
		readonly inspect: (
			credential: string,
			signal: AbortSignal,
		) => CredentialIssuerHint | undefined | Promise<CredentialIssuerHint | undefined>;
		/**
		 * Verify the issuer signature on the same input using the supplied keys. Enforce the
		 * format's algorithm, proof, expiry, disclosure, and status requirements. Offline
		 * adapters must obtain any additional evidence locally. A reported listed key is trusted
		 * as the actual signer. Return "no_matching_key" only for a candidate key mismatch.
		 */
		readonly verify: (
			context: {
				credential: string;
				issuer: TrustedWalletEntity;
				keys: JWKSet;
				offline: boolean;
			},
			signal: AbortSignal,
		) => SignatureDecision | Promise<SignatureDecision>;
	};
	/** Apply the Trust Framework's issuance entitlement requirements when configured. */
	readonly authorizeIssuance?: (
		context: Omit<VerifiedFederatedCredential, "validUntil"> & {
			credential: string;
			format: string;
			credentialType?: string | readonly string[];
			offline: boolean;
		},
		signal?: AbortSignal,
	) => EntitlementDecision | Promise<EntitlementDecision>;
}

const identitySchema = z.object({ issuerId: z.string(), format: z.string().min(1) });
const validity = z.number().finite().nullable();
const entitlementSchema = z.object({ validUntil: validity });
const receiptSchema = identitySchema.extend({
	algorithm: z.union([z.string().min(1), z.object({ formatSpecific: z.string().min(1) })]),
	validUntil: validity,
	signingKey: z.custom<Jwk>((value) => value !== null && typeof value === "object"),
	credentialType: z.union([z.string().min(1), z.array(z.string().min(1)).min(1)]).optional(),
});

function captureChain(value: unknown, options: WalletTrustOptions): readonly string[] | undefined {
	const maxLength = options.maxChainLength ?? DEFAULT_MAX_CHAIN_LENGTH;
	if (
		!Number.isSafeInteger(maxLength) ||
		!Array.isArray(value) ||
		!value.length ||
		value.length > maxLength
	)
		return undefined;
	const chain: string[] = [];
	for (const statement of value as readonly unknown[]) {
		if (typeof statement !== "string" || statement.length === 0) return undefined;
		chain.push(statement);
	}
	return chain;
}

function issuerSigningKeys(
	issuer: TrustedWalletEntity,
	options: WalletTrustOptions,
): readonly PublicJwk[] {
	// Effective metadata has already passed role validation. Only its inline keys establish
	// the binding in Wallet §8.7.
	const jwks = issuer.metadata.jwks as JWKSet | undefined;
	const keys: PublicJwk[] = [];
	for (const key of jwks?.keys ?? []) {
		try {
			const publicKey = assertPublicJwk(key, options.algorithmRegistry);
			if (publicKey.use !== undefined && publicKey.use !== "sig") continue;
			if (publicKey.key_ops !== undefined && !publicKey.key_ops.includes("verify")) continue;
			keys.push(publicKey);
		} catch {
			// Keys unavailable to this application's signing algorithms are not candidates.
		}
	}
	return keys;
}

function rejected(
	reason: NonNullable<FederatedCredentialError["reason"]>,
	description: string,
): Result<never, FederatedCredentialError> {
	return err({
		code:
			reason === "adapter_failure"
				? FederationErrorCode.ServerError
				: FederationErrorCode.InvalidRequest,
		reason,
		description,
	});
}

function permitsAlgorithm(
	key: PublicJwk,
	algorithm: VerifiedCredentialSignature["algorithm"],
	format: string,
	options: WalletTrustOptions,
) {
	if (
		typeof algorithm !== "string" &&
		["dc+sd-jwt", "jwt_vc_json", "jwt_vc_json-ld"].includes(format)
	)
		return false;
	const name = typeof algorithm === "string" ? algorithm : algorithm.formatSpecific;
	if (options.allowedAlgorithms && !options.allowedAlgorithms.includes(name)) return false;
	// The adapter checks proof compatibility for its own format. Respect the issuer’s algorithm binding.
	if (typeof algorithm !== "string") return key.alg === undefined || key.alg === name;
	try {
		assertVerificationKey(key, name, options.algorithmRegistry);
		return true;
	} catch {
		return false;
	}
}

async function callback<T>(
	invoke: (signal: AbortSignal) => T | Promise<T>,
	options: WalletTrustOptions,
): Promise<Result<T, FederatedCredentialError>> {
	try {
		return ok(await runAsyncOperation(invoke, options));
	} catch (error) {
		if (options.signal?.aborted)
			return rejected("cancelled", "Credential verification was cancelled");
		if (error instanceof DOMException && error.name === "TimeoutError")
			return rejected("timeout", "Credential verification callback timed out");
		return rejected("adapter_failure", "Credential verification callback failed");
	}
}

export async function verifyFederatedCredential(
	credential: string,
	anchors: TrustAnchorSet,
	options: FederatedCredentialVerificationOptions,
): Promise<Result<VerifiedFederatedCredential, FederatedCredentialError>> {
	try {
		const pending = verifyIssuer(credential, anchors, options);
		return options.signal ? await waitForOperation(pending, [options.signal]) : await pending;
	} catch {
		if (options.signal?.aborted)
			return rejected("cancelled", "Credential verification was cancelled");
		return failure("Federated credential verification could not process the supplied evidence");
	}
}

async function verifyIssuer(
	credential: string,
	anchors: TrustAnchorSet,
	options: FederatedCredentialVerificationOptions,
): Promise<Result<VerifiedFederatedCredential, FederatedCredentialError>> {
	if (typeof credential !== "string" || !credential.trim())
		return failure("An original serialized credential is required");
	if (
		typeof options.credentialAdapter?.inspect !== "function" ||
		typeof options.credentialAdapter.verify !== "function"
	)
		return failure("A credential inspection and verification adapter is required");

	const { credentialAdapter, authorizeIssuance, ...rest } = options;
	const { trustChain: _chain, entityChains: _chains, ...trustOptions } = rest as WalletTrustOptions;
	const offline = options.offline === true;
	const scope = operationOptions({
		...trustOptions,
		offline,
		clock: options.clock ?? { now: () => Date.now() / 1000 },
	});
	if (!scope.ok) return scope;
	const scoped = scope.value;
	const inspected = await callback(
		(signal) => credentialAdapter.inspect(credential, signal),
		scoped,
	);
	if (!inspected.ok) return inspected;
	const input = inspected.value;
	const hint = identitySchema.safeParse(input);
	if (!hint.success) return failure("Credential inspection must identify the issuer and format");
	if (!isValidEntityId(hint.data.issuerId))
		return rejected(
			"unsupported_identifier",
			"Wallet Federation credential verification requires a technical HTTPS issuer",
		);
	const { issuerId, format } = hint.data;
	if (format === "mso_mdoc")
		return rejected(
			"unsupported_format",
			"mdoc X.509 credential verification is outside Wallet Federation §8.7",
		);
	const chain = offline ? captureChain(input?.protectedTrustChain, scoped) : undefined;
	if (offline && !chain)
		return rejected(
			"offline_evidence_required",
			"Offline credential verification requires a protected trust_chain",
		);

	const keySets = new WeakMap<TrustedWalletEntity, readonly PublicJwk[]>();
	const candidates = trustedEntities("openid_credential_issuer", issuerId, anchors, scoped, {
		...(chain ? { chain, policy: "required-when-present" as const } : {}),
		accept(candidate) {
			if (
				!candidate.trustChain.statements.some(
					({ payload }) => payload.sub === issuerId && payload.iss !== payload.sub,
				)
			)
				return failure("Credential Issuer must be a subordinate in the selected Trust Chain");
			const keys = issuerSigningKeys(candidate, scoped);
			if (!keys.length)
				return failure("Credential Issuer has no usable inline openid_credential_issuer.jwks");
			keySets.set(candidate, keys);
			return ok(true);
		},
	});
	for await (const candidate of candidates) {
		if (scoped.signal?.aborted)
			return rejected("cancelled", "Credential verification was cancelled");
		if (!candidate.ok) {
			if (candidate.error.code === InternalErrorCode.Timeout)
				return err({ ...candidate.error, reason: "timeout" as const });
			return candidate;
		}
		const issuer = candidate.value;
		const keys = keySets.get(issuer);
		if (!keys) return failure("Missing credential issuer key evidence");
		const verification = await callback(
			(signal) =>
				credentialAdapter.verify(
					cloneData({ credential, issuer, keys: { keys }, offline }),
					signal,
				),
			scoped,
		);
		if (!verification.ok) return verification;
		const verified = verification.value;
		if (verified === "no_matching_key") continue;
		if (verified === undefined)
			return rejected("signature_invalid", "Credential signature verification failed");
		return completeCredential(
			credential,
			verified,
			format,
			chain,
			issuer,
			keys,
			scoped,
			authorizeIssuance,
		);
	}
	// An empty candidate set yields a trust error. Only explicit key misses reach this point.
	return rejected("no_matching_key", "None of the evaluated issuer keys verified this credential.");
}

/** Bind the authenticated signature and entitlement to the same selected issuer path. */
async function completeCredential(
	credential: string,
	verified: VerifiedCredentialSignature,
	format: string,
	chain: readonly string[] | undefined,
	issuer: TrustedWalletEntity,
	keys: readonly PublicJwk[],
	scoped: WalletTrustOptions,
	authorizeIssuance: FederatedCredentialVerificationOptions["authorizeIssuance"],
): Promise<Result<VerifiedFederatedCredential, FederatedCredentialError>> {
	const offline = scoped.offline === true;
	const receipt = receiptSchema.safeParse(verified);
	if (!receipt.success)
		return rejected("adapter_failure", "Invalid credential verification receipt");
	if (receipt.data.issuerId !== issuer.entityId || receipt.data.format !== format)
		return rejected(
			"receipt_mismatch",
			"Verified credential issuer or format does not match the inspected credential",
		);
	if (chain) {
		const authenticated = captureChain(verified.protectedTrustChain, scoped);
		if (
			!authenticated ||
			authenticated.length !== chain.length ||
			authenticated.some((statement, index) => statement !== chain[index])
		)
			return rejected(
				"receipt_mismatch",
				"Verified credential protected trust_chain does not match the validated evidence",
			);
	}
	let publicKey: PublicJwk;
	try {
		publicKey = assertPublicJwk(receipt.data.signingKey, scoped.algorithmRegistry);
	} catch {
		return rejected(
			"adapter_failure",
			"Credential verification must return a valid public signing key",
		);
	}
	const matching = keys.filter((key) => samePublicKey(key, publicKey, scoped.algorithmRegistry));
	if (!matching.length)
		return rejected(
			"key_mismatch",
			"Verified signing key is missing from the issuer's current openid_credential_issuer.jwks",
		);
	const signingKey = matching.find((key) =>
		permitsAlgorithm(key, receipt.data.algorithm, format, scoped),
	);
	if (!signingKey)
		return rejected(
			"algorithm_disallowed",
			"Credential signing algorithm is incompatible with the published key or local policy",
		);
	const result: Omit<VerifiedFederatedCredential, "validUntil"> = {
		issuer,
		signingKey,
		source: offline ? "embedded" : "discovery",
	};
	let deadline = Math.min(issuer.trustChain.expiresAt, receipt.data.validUntil ?? Infinity);
	if (deadline <= nowSeconds(scoped.clock))
		return rejected("evidence_expired", "Credential or issuer evidence expired");
	if (authorizeIssuance !== undefined) {
		const { credentialType } = receipt.data;
		const decision = await callback(
			(signal) =>
				authorizeIssuance(
					cloneData({
						...result,
						credential,
						format,
						offline,
						...(credentialType === undefined ? {} : { credentialType }),
					}),
					signal,
				),
			scoped,
		);
		if (!decision.ok) return decision;
		if (decision.value === false)
			return rejected("entitlement_denied", "Issuer is not entitled to issue this credential");
		const entitlement = entitlementSchema.safeParse(decision.value);
		if (!entitlement.success)
			return rejected(
				"adapter_failure",
				"Return false to deny issuance or { validUntil } to approve it. Use null for validUntil when the approval has no expiry.",
			);
		deadline = Math.min(deadline, entitlement.data.validUntil ?? Infinity);
	}
	if (scoped.signal?.aborted) return rejected("cancelled", "Credential verification was cancelled");
	if (operationExhausted(scoped))
		return failure("Credential verification exhausted its fetch budget");
	if (deadline <= nowSeconds(scoped.clock))
		return rejected("evidence_expired", "Credential or issuance evidence expired");
	return ok({ ...result, validUntil: deadline });
}
