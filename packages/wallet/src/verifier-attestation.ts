/** Wallet Federation §8.1 binds a verifier instance to a separately authorized provider. */
import {
	checkApplicationJwtHeader,
	cloneData,
	DEFAULT_CLOCK_SKEW_SECONDS,
	decodeApplicationJwt,
	InternalErrorCode,
	isJsonData,
	isValidEntityId,
	type JsonObject,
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
	type StatusListRetrieval,
} from "./attestation-status.js";
import {
	CredentialVerifierMetadataSchema,
	type CredentialVerifierProviderMetadata,
	type DcqlQuery,
	DcqlQuerySchema,
	ReceivedDcqlQuerySchema,
} from "./metadata.js";
import { type AttestationStatusPolicy, checkProviderStatus } from "./provider-status.js";
import {
	failure,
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
const issuanceSchema = claimsSchema
	.omit({ iss: true })
	.extend({
		dcql_queries: z.array(DcqlQuerySchema).min(1).optional(),
		additionalClaims: z
			.custom<JsonObject>(
				(value) =>
					value !== null && typeof value === "object" && !Array.isArray(value) && isJsonData(value),
			)
			.optional(),
	})
	.strict();

type Claims = z.infer<typeof claimsSchema>;
/**
 * Claims a provider signs for a verifier instance. The subject identifies the verifier and
 * cnf.jwk binds the instance key. Optional audience, redirect URIs and queries restrict its use.
 */
export interface VerifierAttestationParams
	extends Omit<Claims, "iss" | "aud" | "cnf" | "dcql_queries" | "redirect_uris"> {
	/** Profile-defined JSON claims to include in the signed payload. Standard claims use their named fields. */
	readonly additionalClaims?: JsonObject;
	readonly aud?: string | readonly string[];
	readonly cnf: { readonly jwk: JWK };
	readonly redirect_uris?: readonly string[];
	readonly dcql_queries?: readonly DcqlQuery[];
}
/**
 * Verified provider and signed claims binding a verifier instance's confirmation key. When status
 * is present, inspect its outcome alongside the provider evidence.
 */
export interface VerifiedVerifierAttestation {
	/** Provider path used to authenticate the Verifier Attestation. */
	readonly provider: TrustedWalletEntity;
	/** Authenticated claims, including extensions understood by the receiving framework. */
	readonly claims: Readonly<Claims & Record<string, unknown>>;
	/** Status List outcome when the attestation carried a status reference. */
	readonly status?: AttestationStatusResult;
}

/**
 * Status List signer, freshness, cache and availability policy applied when a wallet checks a
 * provider-issued Verifier Attestation.
 */
export type VerifierAttestationStatusPolicy = AttestationStatusPolicy;

function permitsProvider(
	id: string,
	subject: string,
	verifier: ValidatedTrustChain,
	options: WalletTrustOptions,
): boolean {
	const metadata = verifier.resolvedMetadata.openid_credential_verifier;
	return (
		(id === subject && roleMetadata(type, subject, verifier, options).ok) ||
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
	return ok({ jwt, claims: { ...decoded.value.payload, ...parsed.data }, chain: evidence.data });
}

export function instanceSignerMatches(
	claims: Claims,
	signer: KeyringEntry,
	options: WalletTrustOptions,
) {
	return signerMatches(signer, { keys: [claims.cnf.jwk] }, options);
}

/**
 * Issue a Verifier Attestation using the provider’s validated federation path. Include the path
 * by default so an offline wallet can validate the provider.
 */
export interface VerifierAttestationCreationOptions extends WalletTrustOptions {
	/** Embed the validated provider path for offline recipients. Defaults to true. */
	readonly includeTrustChain?: boolean;
}

/** Bind the instance key to its verifier identity in a provider-signed attestation, including requested status and profile claims. */
export async function issueInstanceAttestation(
	id: string,
	params: VerifierAttestationParams,
	signer: KeyringEntry,
	anchors: TrustAnchorSet,
	options: VerifierAttestationCreationOptions,
): Promise<Result<string>> {
	const parsed = issuanceSchema.safeParse(params);
	if (!parsed.success) {
		if (parsed.error.issues.some((issue) => issue.code === "unrecognized_keys"))
			return failure("Use additionalClaims for profile-defined Verifier Attestation claims");
		return failure("Invalid Verifier Attestation claims");
	}
	const { additionalClaims, ...standard } = parsed.data;
	if (
		additionalClaims &&
		Object.keys(additionalClaims).some((key) => Object.hasOwn(claimsSchema.shape, key))
	)
		return failure("Additional claims cannot replace standard Verifier Attestation claims");
	const claims = { ...cloneData(additionalClaims ?? {}), ...standard, iss: id };
	if (!usableInstanceKey(claims, options) || (claims.nbf ?? -Infinity) >= claims.exp)
		return failure("Invalid Verifier Attestation claims or confirmation key");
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
					permitsProvider(id, claims.sub, entity.trustChain, independent)
						? ok(true)
						: unauthorized(),
			},
		);
		if (!verifier.ok) return verifier;
		deadline = Math.min(deadline, verifier.value.trustChain.expiresAt);
	}
	if (deadline <= nowSeconds(options.clock))
		return failure("Verifier Attestation signing evidence expired");
	const signed = await signApplicationJwt(
		claims,
		typ,
		signer,
		options,
		options.includeTrustChain === false ? undefined : provider.value.statements,
	);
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

/** Authenticate the provider independently of the verifier, then evaluate the signed instance binding and its status. */
export async function verifyInstanceAttestation(
	attestation: { jwt: string; claims: Claims; chain: readonly string[] | undefined },
	verifier: ValidatedTrustChain,
	anchors: TrustAnchorSet,
	options: WalletTrustOptions & {
		readonly walletIssuer?: string;
		readonly attestationStatus?: VerifierAttestationStatusPolicy;
	},
	retrieval: StatusListRetrieval,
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
	if (!permitsProvider(claims.iss, claims.sub, verifier, options))
		return failure("The verifier has not authorized this attestation provider");
	// options.trustChain belongs to the verifier; the inner JOSE header identifies the provider's chain.
	const { trustChain: _verifierChain, ...independent } = options;
	const service = new JwsService(options);
	const statuses = new Map<TrustedWalletEntity, AttestationStatusResult>();
	let signatureFailure = false;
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
			if (!verified.ok) {
				if (
					verified.error.code === InternalErrorCode.Expired ||
					verified.error.code === InternalErrorCode.InvalidClock ||
					verified.error.code === InternalErrorCode.CryptoOperationFailed
				)
					return { ...verified, terminal: true };
				return timeFailure(claims, options) ?? verified;
			}
			if (!claims.status) return ok(true as const);
			const checked = await checkProviderStatus(
				claims.iss,
				() => keys,
				claims.status,
				options,
				statusPolicy,
				retrieval,
			);
			if (!checked.ok) return { ...checked, terminal: true };
			const status = checked.value;
			if (status.kind === "checked") {
				if (!status.accepted)
					return { ...failure(`Verifier Attestation status: ${status.value}`), terminal: true };
			} else if (
				status.kind === "invalid" &&
				status.reason === "signature" &&
				!statusPolicy?.resolveSignerKeys
			) {
				// Another candidate may authenticate the same list with its own provider keys.
				signatureFailure = true;
				return failure("Verifier Attestation status: signature");
			} else if (
				status.kind !== "unavailable" ||
				signatureFailure ||
				statusPolicy?.allowUnavailable !== true
			) {
				return {
					...failure(
						`Verifier Attestation status: ${"reason" in status ? status.reason : status.kind}`,
					),
					terminal: true,
				};
			}
			statuses.set(entity, status);
			return ok(true as const);
		},
	});
	if (!selected.ok) return signatureFailure ? { ...selected, terminal: true } : selected;
	const provider = selected.value.entity;
	const status = statuses.get(provider);
	if (signatureFailure && status?.kind === "unavailable")
		return { ...failure("Verifier Attestation status: signature"), terminal: true };
	const expired = timeFailure(claims, options);
	if (expired) return expired;
	if (provider.trustChain.expiresAt <= nowSeconds(options.clock) || operationExhausted(options))
		return failure("Verifier Attestation signing evidence expired or was cancelled");
	return ok({ provider, claims, ...(status ? { status } : {}) });
}
