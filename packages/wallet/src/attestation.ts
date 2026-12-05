/** Wallet profile binding of client attestation authentication to trusted Wallet Providers. */
import {
	type AuthenticateClientAttestationOptions,
	authenticateClientAttestation,
	authenticateClientAttestationRequest,
	type ClientAcceptanceDecision,
	type ClientAttestation,
	type ClientAttestationError,
	type ClientAttestationVerificationOptions,
	type ClientInstanceAttestation,
	type CreateClientAttestationParams,
	cloneData,
	createClientAttestation,
	type DedicatedProofAuthenticationOptions,
	type DpopVerificationPolicy,
	decodeEntityConfiguration,
	err,
	FederationErrorCode,
	isValidEntityId,
	type JWKSet,
	nowSeconds,
	ok,
	type Result,
	safeLogger,
	type TrustAnchorSet,
	type VerifiedClientAttestation,
	type VerifiedDpopProof,
	verifyApplicationJwt,
	verifyClientAttestation,
} from "@oidfed/core";
import type { KeyringEntry } from "@oidfed/crypto";
import { z } from "zod";
import {
	type AttestationStatusClaim,
	AttestationStatusClaimSchema,
	type AttestationStatusResult,
} from "./attestation-status.js";
import { type AttestationStatusPolicy, checkProviderStatus } from "./provider-status.js";
import {
	failure,
	operationExhausted,
	operationOptions,
	type ProviderKeySource,
	protocolKeys,
	providerSigningKeys,
	type TrustedWalletEntity,
	trustedEntity,
	type WalletTrustOptions,
} from "./trust.js";

const walletClaims = z.object({
	wallet_name: z.string().optional(),
	wallet_link: z.url().optional(),
	status: AttestationStatusClaimSchema.optional(),
});
export interface CreateWalletAttestationParams extends CreateClientAttestationParams {
	readonly status?: AttestationStatusClaim;
}
/**
 * Select walletProfile draft-06 to issue a Wallet Attestation for Wallet Architectures draft 06.
 * Omission uses the legacy Client Attestation profile. The provider normally signs with a
 * published protocol key.
 */
export interface WalletAttestationCreationOptions extends WalletTrustOptions {
	/** Choose draft-06 for the Wallet Architectures profile. */
	readonly walletProfile?: "draft-06";
	/** Choose protocol keys (default) or explicitly select the provider’s Federation Entity Keys. */
	readonly providerKeySource?: ProviderKeySource;
}
/**
 * Wallet Attestation claims and the trusted provider evidence supporting them. verifyWalletAttestation
 * verifies the attestation alone; authenticateWallet additionally verifies the instance PoP and invokes
 * the host acceptance callback. Draft-06 verification returns the earliest applicable attestation,
 * provider-trust and status deadline. The legacy profile exposes the individual attestation and chain
 * lifetimes. Draft-06 request authentication also accounts for proof freshness and always returns
 * `expiresAt`.
 */
export interface VerifiedWalletAttestation<T = ClientAttestation> {
	readonly status?: AttestationStatusResult;
	readonly expiresAt?: number;
	readonly attestation: T;
	readonly provider: TrustedWalletEntity;
}
/**
 * Federation, protocol-key, and algorithm settings for verifying a Wallet Attestation without a PoP.
 * expectedAudience is needed if the attestation carries aud; the recipient-specific PoP check is
 * performed by authenticateWallet.
 */
export interface WalletAttestationVerificationOptions extends WalletAttestationCreationOptions {
	readonly attestationStatus?: AttestationStatusPolicy;
	readonly expectedAudience?: string;
	readonly allowedAttestationAlgorithms?: readonly string[];
}
/**
 * Authenticate a wallet using OAuth Client Attestation draft 07. The receiver verifies the
 * provider attestation and instance proof before passing the result to acceptWallet.
 */
export interface AuthenticateWalletOptions
	extends WalletTrustOptions,
		Omit<
			AuthenticateClientAttestationOptions,
			"getAttester" | "acceptClient" | keyof WalletTrustOptions
		> {
	/** Decide whether to accept the wallet identified by the verified draft-07 attestation. */
	readonly acceptWallet: (
		verified: VerifiedWalletAttestation,
		signal?: AbortSignal,
	) => boolean | Promise<boolean>;
}
/**
 * Create a JWT Wallet Attestation using the shared client-attestation signer. Issuance approval is
 * host policy.
 */
export async function createAttestation(
	issuer: string,
	params: CreateWalletAttestationParams,
	signer: KeyringEntry,
	options: WalletAttestationCreationOptions,
): Promise<Result<string>> {
	if (options.walletProfile === "draft-06") {
		if (params.status !== undefined && params.claims?.status !== undefined)
			return failure("Supply status only once");
		const claims = {
			...params.claims,
			...(params.status !== undefined && { status: params.status }),
		};
		if (!walletClaims.safeParse(claims).success)
			return failure("Invalid Wallet Attestation claims");
		return createClientAttestation(issuer, { ...params, claims }, signer, {
			...options,
			profile: "draft-12",
		});
	}
	if (
		params.status !== undefined ||
		options.walletProfile !== undefined ||
		options.providerKeySource !== undefined
	)
		return failure("Select the draft-06 Wallet Attestation profile");
	return createClientAttestation(issuer, params, signer, options);
}
function providerTrust(anchors: TrustAnchorSet, options: WalletAttestationVerificationOptions) {
	let provider: TrustedWalletEntity | undefined;
	const getAttester: ClientAttestationVerificationOptions["getAttester"] = async (
		issuer,
		header,
		signal,
	) => {
		const resolved = await trustedEntity(
			"openid_wallet_provider",
			issuer,
			anchors,
			{ ...options, ...(signal && { signal }) },
			{ chain: header.trust_chain as readonly string[] | undefined },
		);
		if (!resolved.ok) return resolved;
		provider = resolved.value;
		const keys = await protocolKeys(provider, "openid_wallet_provider", {
			...options,
			...(signal && { signal }),
		});
		return keys.ok ? ok({ jwks: keys.value, expiresAt: provider.trustChain.expiresAt }) : keys;
	};
	return { getAttester, provider: () => provider };
}
/**
 * Establish Wallet Provider trust and verify its JWT attestation. This does not verify holder proof
 * of possession.
 */
export async function verifyAttestation(
	jwt: string,
	anchors: TrustAnchorSet,
	options: WalletAttestationVerificationOptions,
): Promise<
	Result<
		VerifiedWalletAttestation<ClientInstanceAttestation | ClientAttestation>,
		ClientAttestationError
	>
> {
	if (options.walletProfile === "draft-06") {
		const trust = draftProviderTrust(jwt, anchors, options);
		const verified = await verifyClientAttestation(jwt, {
			...options,
			profile: "draft-12",
			getAttester: trust.resolve,
		});
		return verified.ok ? trust.evaluate(verified.value, options.signal) : verified;
	}
	if (
		options.walletProfile !== undefined ||
		options.attestationStatus ||
		options.providerKeySource !== undefined
	)
		return failure("Select the draft-06 Wallet Attestation profile");
	const trust = providerTrust(anchors, options);
	const verified = await verifyClientAttestation(jwt, {
		...options,
		getAttester: trust.getAttester,
	});
	if (!verified.ok) return verified;
	const provider = trust.provider();
	return provider
		? ok({ attestation: verified.value.attestation, provider })
		: failure("Wallet Provider trust is required");
}
/**
 * Verify provider trust, the attestation, holder proof, replay policy, and the host's acceptWallet
 * decision.
 */
export async function authenticateWallet(
	attestation: string,
	proof: string,
	anchors: TrustAnchorSet,
	options: AuthenticateWalletOptions,
): Promise<Result<VerifiedWalletAttestation, ClientAttestationError>> {
	const draftOptions: WalletAttestationVerificationOptions = options;
	if (
		draftOptions.walletProfile !== undefined ||
		draftOptions.attestationStatus !== undefined ||
		draftOptions.providerKeySource !== undefined
	)
		return failure("Use authenticateWalletRequest for Wallet draft 06");

	if (
		typeof options.acceptWallet !== "function" ||
		(!options.storage?.capabilities.includes("replay") && !options.replay)
	) {
		const logger = safeLogger(options.logger);
		if (typeof options.acceptWallet !== "function")
			logger?.warn("Provide acceptWallet to decide whether to accept the Wallet");
		if (!options.storage?.capabilities.includes("replay") && !options.replay)
			logger?.warn("Configure replay storage or a Client Attestation PoP replay policy");
		return failure("Invalid wallet authentication configuration");
	}
	const trust = providerTrust(anchors, { ...options, expectedAudience: options.audience });
	const verified = await authenticateClientAttestation(attestation, proof, {
		...options,
		getAttester: trust.getAttester,
		acceptClient: (value, signal) => {
			const provider = trust.provider();
			return provider
				? options.acceptWallet(
						{ attestation: value.attestation, provider: cloneData(provider) },
						signal,
					)
				: false;
		},
	});
	if (!verified.ok) return verified;
	const provider = trust.provider();
	return provider
		? ok({ attestation: verified.value.attestation, provider })
		: failure("Wallet Provider trust is required");
}

/**
 * Authenticate an incoming Wallet draft-06 request with OAuth Client Attestation draft-12
 * dedicated proof. Supply the receiving audience, replay policy and wallet acceptance callback.
 * Configure dpop when the request also carries an independent DPoP proof.
 */
export interface AuthenticateWalletRequestOptions
	extends WalletAttestationCreationOptions,
		Omit<
			DedicatedProofAuthenticationOptions,
			keyof WalletTrustOptions | "profile" | "acceptClient" | "getAttester"
		> {
	readonly attestationStatus?: AttestationStatusPolicy;
	readonly dpop?: DpopVerificationPolicy;
	/**
	 * Apply the receiver’s wallet policy to the verified draft-12 attestation and its provider
	 * evidence.
	 */
	readonly acceptWallet: (
		verified: VerifiedWalletAttestation<ClientInstanceAttestation>,
		signal?: AbortSignal,
	) => ClientAcceptanceDecision | Promise<ClientAcceptanceDecision>;
}
export interface AuthenticatedWalletRequest
	extends VerifiedWalletAttestation<ClientInstanceAttestation> {
	readonly expiresAt: number;
	readonly dpop?: VerifiedDpopProof;
}

/** Keep the selected provider, its keys and its expiry together for this request. */
function draftProviderTrust(
	jwt: string,
	anchors: TrustAnchorSet,
	options: WalletAttestationVerificationOptions,
) {
	let provider: TrustedWalletEntity | undefined;
	const protocolSigner = options.providerKeySource !== "federation";
	const keysByPath = new WeakMap<TrustedWalletEntity, JWKSet>();
	/** Resolve the attester on a path whose published keys verify this JWT. */
	async function resolve(
		issuer: string | undefined,
		header: Readonly<Record<string, unknown>>,
		signal: AbortSignal,
	) {
		// The protected leaf supplies a routing hint. Only the validated chain and signature establish identity.
		if (
			issuer === undefined &&
			Array.isArray(header.trust_chain) &&
			typeof header.trust_chain[0] === "string"
		) {
			const leaf = decodeEntityConfiguration(header.trust_chain[0], options);
			if (!leaf.ok) return leaf;
			issuer = leaf.value.payload.sub;
		}
		if (!issuer || !isValidEntityId(issuer))
			return failure(
				"Wallet Attestation requires a provider identity in iss or its protected trust_chain",
			);
		const scoped = { ...options, ...(signal && { signal }) };
		const selected = await trustedEntity("openid_wallet_provider", issuer, anchors, scoped, {
			chain: header.trust_chain as readonly string[] | undefined,
			policy: "required-when-present",
			async accept(entity) {
				const keys = await providerSigningKeys(
					entity.trustChain,
					scoped,
					options.providerKeySource,
				);
				if (!keys.ok) return keys;
				// Select among paths which actually authorize the signer of this attestation.
				const checked = await verifyApplicationJwt(
					jwt,
					keys.value,
					"oauth-client-attestation+jwt",
					{
						...scoped,
						...(options.allowedAttestationAlgorithms && {
							allowedAlgorithms: options.allowedAttestationAlgorithms,
						}),
					},
					undefined,
					protocolSigner ? "allow-unidentified-keys" : false,
				);
				if (!checked.ok) return checked;
				keysByPath.set(entity, keys.value);
				return ok(true as const);
			},
		});
		if (!selected.ok) return selected;
		provider = selected.value;
		const jwks = keysByPath.get(provider);
		return jwks
			? ok({
					jwks,
					expiresAt: provider.trustChain.expiresAt,
					allowUnidentifiedKeys: protocolSigner,
				})
			: failure("Missing Wallet Provider signing keys");
	}
	/** Apply status and host policy to the authenticated claims and cap the receipt at the earliest evidence expiry. */
	async function evaluate(
		value: VerifiedClientAttestation<ClientInstanceAttestation>,
		signal?: AbortSignal,
	): Promise<Result<AuthenticatedWalletRequest>> {
		if (
			!provider ||
			(value.attestation.iss !== undefined && value.attestation.iss !== provider.entityId)
		)
			return failure("Wallet Provider identity mismatch");
		const claims = walletClaims.safeParse(value.attestation);
		if (!claims.success) return failure("Invalid Wallet Attestation claims");
		let status: AttestationStatusResult | undefined;
		if (claims.data.status) {
			// Opting into Federation Entity Keys for Wallet Attestation signatures does
			// not also authorize those keys to sign the provider's Status List.
			const { trustChain, entityId } = provider;
			const checked = await checkProviderStatus(
				entityId,
				async ({ offline, signal }) => {
					if (protocolSigner) return value.attester.jwks;
					const keys = await protocolKeys({ trustChain }, "openid_wallet_provider", {
						...options,
						offline,
						signal,
					});
					return keys.ok ? keys.value : undefined;
				},
				claims.data.status,
				{ ...options, ...(signal && { signal }) },
				options.attestationStatus,
			);
			if (operationExhausted(options))
				return err({
					code: FederationErrorCode.ServerError,
					description: "Wallet status check cancelled or fetch budget exhausted",
				});
			if (!checked.ok) return checked;
			status = checked.value;
			if (status.kind === "checked") {
				if (!status.accepted) return failure(`Wallet Attestation status: ${status.value}`);
			} else if (
				status.kind !== "unavailable" ||
				options.attestationStatus?.allowUnavailable !== true
			) {
				return failure(
					`Wallet Attestation status: ${"reason" in status ? status.reason : status.kind}`,
				);
			}
		}
		const expiresAt = Math.min(
			value.expiresAt,
			status?.kind === "checked" ? (status.usableUntil ?? status.expiresAt ?? Infinity) : Infinity,
		);
		if (!current(expiresAt, { ...options, ...(signal && { signal }) }))
			return failure("Wallet Attestation evidence expired or was cancelled");
		return ok({
			attestation: value.attestation,
			provider,
			expiresAt,
			...(status && { status }),
		});
	}
	return { resolve, evaluate };
}

function current(expiresAt: number, options: WalletTrustOptions) {
	return !operationExhausted(options) && expiresAt > nowSeconds(options.clock);
}

/** Authenticate a Wallet Draft 06 request at the receiving Authorization Server's PAR or Token
 * endpoint (§8.5.1). Supply the AS audience, trusted anchors, acceptance and replay policies.
 * The receipt binds the wallet proof to the trusted provider attestation until expiresAt.
 * The endpoint makes its own authorization decision.
 */
export async function authenticateWalletRequest(
	headers: Headers,
	anchors: TrustAnchorSet,
	options: AuthenticateWalletRequestOptions,
): Promise<Result<AuthenticatedWalletRequest, ClientAttestationError>> {
	const scope = operationOptions(options);
	if (!scope.ok) return scope;
	options = scope.value;
	if (options.walletProfile !== undefined && options.walletProfile !== "draft-06")
		return failure("Select the draft-06 Wallet Attestation profile");
	if (typeof options.acceptWallet !== "function")
		return failure("Configure a Wallet acceptance policy");
	let jwt: string | null;
	try {
		jwt = headers.get("OAuth-Client-Attestation");
	} catch {
		return failure("Cannot read Wallet Attestation request headers");
	}
	const trust = draftProviderTrust(jwt ?? "", anchors, {
		...options,
		expectedAudience: options.audience,
	});
	let decision: Result<AuthenticatedWalletRequest> | undefined;
	const result = await authenticateClientAttestationRequest(headers, {
		...options,
		profile: "draft-12",
		proofMethod: "attestation_pop_jwt",
		getAttester: trust.resolve,
		async acceptClient(value, signal) {
			decision = await trust.evaluate(value, signal);
			if (!decision.ok) return false;
			const accepted = await options.acceptWallet(cloneData(decision.value), signal);
			if (!current(decision.value.expiresAt, { ...options, ...(signal && { signal }) })) {
				decision = failure("Wallet Attestation evidence expired during acceptance");
				return false;
			}
			return accepted;
		},
	});
	if (!result.ok) {
		if (!decision || decision.ok || result.error.attestationError !== "invalid_client_attestation")
			return result;
		if (decision.error.code !== FederationErrorCode.InvalidRequest) return decision;
		return err({ ...result.error, description: decision.error.description });
	}
	if (!decision?.ok) return failure("Missing Wallet Attestation acceptance");
	const expiresAt = Math.min(result.value.expiresAt, decision.value.expiresAt);
	return current(expiresAt, options)
		? ok({ ...decision.value, expiresAt, ...(result.value.dpop && { dpop: result.value.dpop }) })
		: failure("Wallet authentication evidence expired");
}
