/** Wallet Federation §8.1 binds a verifier instance to a separately authorized provider. */
import {
	checkApplicationJwtHeader,
	DEFAULT_CLOCK_SKEW_SECONDS,
	decodeApplicationJwt,
	InternalErrorCode,
	isValidEntityId,
	type JWK,
	JWKSchema,
	type JWKSet,
	JwsService,
	nowSeconds,
	ok,
	type Result,
	signApplicationJwt,
	type TrustAnchorSet,
	type ValidatedTrustChain,
} from "@oidfed/core";
import {
	assertPublicJwk,
	assertVerificationKey,
	type KeyringEntry,
	samePublicKey,
} from "@oidfed/crypto";
import { z } from "zod";
import {
	AttestationStatusClaimSchema,
	type AttestationStatusResult,
	type AttestationStatusValidatorOptions,
	statusValidatorForSigner,
} from "./attestation-status.js";
import {
	CredentialVerifierMetadataSchema,
	type CredentialVerifierProviderMetadata,
	type DcqlQuery,
	DcqlQuerySchema,
	ReceivedDcqlQuerySchema,
} from "./metadata.js";
import {
	failure,
	hasExplicitTransport,
	operationExhausted,
	type PathResult,
	roleMetadata,
	type TrustedWalletEntity,
	trustedEntity,
	trustedPath,
	type WalletTrustOptions,
} from "./trust.js";

const type = "openid_credential_verifier_provider";
const typ = "verifier-attestation+jwt";
export const instancePrefix = "verifier_attestation:";
const claimsSchema = z.object({
	iss: z.string().refine((id): boolean => isValidEntityId(id)),
	sub: z.string().refine((id): boolean => isValidEntityId(id)),
	aud: z.union([z.string().min(1), z.array(z.string().min(1)).min(1)]).optional(),
	exp: z.number(),
	iat: z.number().optional(),
	nbf: z.number().optional(),
	cnf: z.object({ jwk: JWKSchema }),
	status: AttestationStatusClaimSchema.optional(),
	redirect_uris: CredentialVerifierMetadataSchema.shape.redirect_uris,
	dcql_queries: z.array(ReceivedDcqlQuerySchema).min(1).optional(),
});
type Claims = z.infer<typeof claimsSchema>;
export interface VerifierAttestationParams
	extends Omit<Claims, "iss" | "aud" | "cnf" | "dcql_queries" | "redirect_uris"> {
	readonly aud?: string | readonly string[];
	readonly cnf: { readonly jwk: JWK };
	readonly redirect_uris?: readonly string[];
	readonly dcql_queries?: readonly DcqlQuery[];
}
export interface VerifiedVerifierAttestation {
	readonly provider: TrustedWalletEntity;
	readonly claims: Readonly<Claims>;
	readonly status?: AttestationStatusResult;
}

export type VerifierAttestationStatusPolicy = Pick<
	AttestationStatusValidatorOptions,
	| "expectedAudience"
	| "maxListAgeSeconds"
	| "acceptApplicationStatus"
	| "maxDecompressedBytes"
	| "cache"
> & {
	readonly resolveSignerKeys?: AttestationStatusValidatorOptions["resolveSignerKeys"];
	/** Applies only when retrieval or cached evidence is unavailable. */
	readonly allowUnavailable?: boolean;
};

function permitsProvider(id: string, subject: string, verifier: ValidatedTrustChain): boolean {
	const metadata = verifier.resolvedMetadata.openid_credential_verifier;
	return (
		(id === subject && roleMetadata(type, subject, verifier).ok) ||
		(Array.isArray(metadata?.credential_verifier_providers) &&
			metadata.credential_verifier_providers.includes(id))
	);
}

function usableInstanceKey(claims: Claims, options: WalletTrustOptions): boolean {
	try {
		const jwk = claims.cnf.jwk;
		if (jwk.alg !== undefined) {
			if (options.allowedAlgorithms && !options.allowedAlgorithms.includes(jwk.alg)) return false;
			assertVerificationKey(jwk, jwk.alg, options.algorithmRegistry);
			return true;
		}
		const key = assertPublicJwk(jwk, options.algorithmRegistry);
		return (
			(key.use === undefined || key.use === "sig") &&
			(!key.key_ops || key.key_ops.includes("verify"))
		);
	} catch {
		return false;
	}
}

function signerMatches(entry: KeyringEntry, keys: JWKSet, options: WalletTrustOptions): boolean {
	const identity = entry.signer.publicJwk;
	return keys.keys.some((key) => {
		if (!samePublicKey(identity, key, options.algorithmRegistry)) return false;
		try {
			assertVerificationKey(key, identity.alg, options.algorithmRegistry);
			return key.kid === undefined || key.kid === identity.kid;
		} catch {
			return false;
		}
	});
}

/** Read routing and confirmation-key hints. Only verifyInstanceAttestation authenticates them. */
export function inspectInstanceAttestation(
	jwt: unknown,
	subject: string,
	options: WalletTrustOptions,
) {
	if (typeof jwt !== "string") return failure("The Request Object needs a protected jwt header");
	const decoded = decodeApplicationJwt(jwt, options);
	if (!decoded.ok) return decoded;
	const header = checkApplicationJwtHeader(
		decoded.value.header,
		typ,
		options.allowedAlgorithms,
		options.algorithmRegistry,
	);
	if (!header.ok) return header;
	const parsed = claimsSchema.safeParse(decoded.value.payload);
	if (!parsed.success || parsed.data.sub !== subject || !usableInstanceKey(parsed.data, options))
		return failure("Invalid Verifier Attestation claims or subject");
	const evidence = z
		.array(z.string())
		.min(1)
		.optional()
		.safeParse(decoded.value.header.trust_chain);
	if (!evidence.success) return failure("Invalid provider trust_chain");
	return ok({ jwt, claims: parsed.data, chain: evidence.data });
}

export function instanceSignerMatches(
	claims: Claims,
	signer: KeyringEntry,
	options: WalletTrustOptions,
) {
	return signerMatches(signer, { keys: [claims.cnf.jwk] }, options);
}

export async function issueInstanceAttestation(
	id: string,
	params: VerifierAttestationParams,
	signer: KeyringEntry,
	anchors: TrustAnchorSet,
	options: WalletTrustOptions,
): Promise<Result<string>> {
	const parsed = claimsSchema
		.extend({ dcql_queries: z.array(DcqlQuerySchema).min(1).optional() })
		.safeParse({ ...params, iss: id });
	if (
		!parsed.success ||
		!usableInstanceKey(parsed.data, options) ||
		(parsed.data.nbf ?? -Infinity) >= parsed.data.exp
	)
		return failure("Invalid Verifier Attestation claims or confirmation key");
	const claims = parsed.data;
	const { trustChain: _providerChain, ...independent } = options;
	const unauthorized = () => failure("The verifier has not authorized this attestation provider");
	const provider = await trustedPath(type, id, anchors, options, {
		accept(entity) {
			const keys = (entity.metadata as CredentialVerifierProviderMetadata).jwks;
			if (!signerMatches(signer, keys, options))
				return failure("Verifier Attestation signer must be in the provider's effective jwks");
			if (
				id === claims.sub &&
				!roleMetadata("openid_credential_verifier", id, entity.trustChain, options).ok
			)
				return unauthorized();
			return ok(true);
		},
	});
	if (!provider.ok) return provider;
	let deadline = Math.min(claims.exp, provider.value.entity.trustChain.expiresAt);
	if (id !== claims.sub) {
		const verifier = await trustedEntity(
			"openid_credential_verifier",
			claims.sub,
			anchors,
			independent,
			{
				accept: (entity) =>
					permitsProvider(id, claims.sub, entity.trustChain) ? ok(true) : unauthorized(),
			},
		);
		if (!verifier.ok) return verifier;
		deadline = Math.min(deadline, verifier.value.trustChain.expiresAt);
	}
	if (deadline <= nowSeconds(options.clock))
		return failure("Verifier Attestation signing evidence expired");
	const signed = await signApplicationJwt(claims, typ, signer, options, provider.value.statements);
	return deadline > nowSeconds(options.clock) && !operationExhausted(options)
		? signed
		: failure("Verifier Attestation signing evidence expired or was cancelled");
}

function timeFailure(claims: Claims, options: WalletTrustOptions) {
	const skew = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
	const now = nowSeconds(options.clock);
	if (claims.exp <= now - skew)
		return { ...failure("Verifier Attestation has expired"), terminal: true } as const;
	if (claims.nbf !== undefined && claims.nbf > now + skew)
		return { ...failure("Verifier Attestation is not yet valid"), terminal: true } as const;
	return undefined;
}

export async function verifyInstanceAttestation(
	attestation: { jwt: string; claims: Claims; chain: readonly string[] | undefined },
	verifier: ValidatedTrustChain,
	anchors: TrustAnchorSet,
	options: WalletTrustOptions & {
		readonly walletIssuer?: string;
		readonly attestationStatus?: VerifierAttestationStatusPolicy;
	},
): Promise<PathResult<VerifiedVerifierAttestation>> {
	const { jwt, claims, chain } = attestation;
	const statusPolicy = options.attestationStatus;
	// These unverified dates can reject a request early. The signature check validates them again.
	const invalidTime = timeFailure(claims, options);
	if (invalidTime) return invalidTime;
	if (claims.aud !== undefined && !options.walletIssuer)
		return failure(
			"An audience-restricted Verifier Attestation requires a configured walletIssuer",
		);
	if (!permitsProvider(claims.iss, claims.sub, verifier))
		return failure("The verifier has not authorized this attestation provider");
	// options.trustChain belongs to the verifier; the inner JOSE header identifies the provider's chain.
	const { trustChain: _verifierChain, ...independent } = options;
	const service = new JwsService(options);
	const selected = await trustedPath(type, claims.iss, anchors, independent, {
		chain,
		...(chain && options.offline ? { policy: "required-when-present" as const } : {}),
		async accept(entity) {
			const keys = (entity.metadata as CredentialVerifierProviderMetadata).jwks;
			const verified = await service.verifyJwt(jwt, keys, {
				typ: { expected: typ, comparison: "media-type" },
				keyId: "allow-unidentified-keys",
				...(claims.aud !== undefined && options.walletIssuer
					? { audience: { expected: options.walletIssuer, mode: "contains" as const } }
					: {}),
			});
			if (verified.ok) return ok(true as const);
			if (
				verified.error.code === InternalErrorCode.Expired ||
				verified.error.code === InternalErrorCode.InvalidClock ||
				verified.error.code === InternalErrorCode.CryptoOperationFailed
			)
				return { ...verified, terminal: true };
			return timeFailure(claims, options) ?? verified;
		},
	});
	if (!selected.ok) return selected;
	const provider = selected.value.entity;
	const keys = (provider.metadata as CredentialVerifierProviderMetadata).jwks;
	let status: AttestationStatusResult | undefined;
	if (claims.status) {
		const { httpClient, ...settings } = options;
		if (!options.offline && !hasExplicitTransport(options))
			return failure("An online status check needs an explicit httpClient");
		const validator = statusValidatorForSigner(
			{
				...settings,
				...statusPolicy,
				...(httpClient && !options.offline
					? { mode: "online" as const, httpClient }
					: { mode: "cache-only" as const }),
				resolveSignerKeys:
					statusPolicy?.resolveSignerKeys ??
					(({ statusIssuer, attesterId }) =>
						statusIssuer === undefined || statusIssuer === attesterId ? keys : undefined),
			},
			statusPolicy?.resolveSignerKeys ? "allow-missing" : "allow-unidentified-keys",
		);
		status = await validator.check({
			attesterId: claims.iss,
			status: claims.status,
			...(options.offline !== undefined ? { offline: options.offline } : {}),
			...(options.signal ? { signal: options.signal } : {}),
		});
		if (status.kind === "checked") {
			if (!status.accepted)
				return { ...failure(`Verifier Attestation status: ${status.value}`), terminal: true };
		} else if (!(status.kind === "unavailable" && statusPolicy?.allowUnavailable === true)) {
			const rejected = failure(
				`Verifier Attestation status: ${"reason" in status ? status.reason : status.kind}`,
			);
			// A declined signer must not become acceptable through an unavailable-list fallback.
			return status.kind === "invalid" && status.reason === "signer"
				? { ...rejected, terminal: true }
				: rejected;
		}
	}
	const expired = timeFailure(claims, options);
	if (expired) return expired;
	if (provider.trustChain.expiresAt <= nowSeconds(options.clock) || operationExhausted(options))
		return failure("Verifier Attestation signing evidence expired or was cancelled");
	return ok({ provider, claims, ...(status ? { status } : {}) });
}
