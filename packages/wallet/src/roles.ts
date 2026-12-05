/** Compose wallet federation roles on entity hosts and expose their protocol operations. */

import type { BoundFederationOptions } from "@oidfed/core";
import {
	assessEntity,
	bindFederationOptions,
	type ClientAttestation,
	type ClientAttestationError,
	type ClientInstanceAttestation,
	cloneData,
	type EntityAssessmentOptions,
	type EntityContext,
	type EntityRole,
	entityId,
	err,
	type FederationError,
	FederationErrorCode,
	invokeVerificationPolicy,
	isProtocolSignerPublished,
	type JWKSet,
	type MetadataValidationOptions,
	nowSeconds,
	ok,
	parseOAuthAuthorizationServerMetadata,
	type Result,
	selectSigningEntry,
	selectTrustChain,
	shortestChain,
	signingPublication,
	type TrustAnchorSet,
	validateSigningPurposes,
	validateTrustChain,
	withMetadataJwkUse,
} from "@oidfed/core";
import type { KeyPurpose, KeyringEntry } from "@oidfed/crypto";
import {
	type AuthenticatedWalletRequest,
	type AuthenticateWalletOptions,
	type AuthenticateWalletRequestOptions,
	authenticateWallet,
	authenticateWalletRequest,
	type CreateWalletAttestationParams,
	createAttestation,
	type VerifiedWalletAttestation,
	verifyAttestation,
	type WalletAttestationCreationOptions,
	type WalletAttestationVerificationOptions,
} from "./attestation.js";
import {
	type AuthorizationRequestContext,
	type AuthorizationRequestCreationOptions,
	type AuthorizationRequestOptions,
	completeRequest,
	createDcApiSignature,
	createRequest,
	type PreparedAuthorizationRequest,
	prepareRequest,
	type ValidatedWalletRequest,
	validateResponseRedirect,
	type WalletAuthorizationRequest,
} from "./authorization-request.js";
import {
	type FederatedCredentialError,
	type FederatedCredentialVerificationOptions,
	type VerifiedFederatedCredential,
	verifyFederatedCredential,
} from "./credential-verification.js";
import { type KeyAttestationVerificationOptions, verifyKeyAttestation } from "./key-attestation.js";
import {
	credentialIssuerMetadataFor,
	effectiveRoleSchemas,
	issuerPublicationSchema,
	publicationRoleSchemas,
	type WalletRoleType,
} from "./metadata.js";
import {
	candidates,
	failure,
	operationExhausted,
	operationOptions,
	protocolKeys,
	providerSigningKeys,
	requirePublishedProtocolSigner,
	roleMetadata,
	type TrustedWalletEntity,
	trustedEntity,
	type WalletTrustOptions,
} from "./trust.js";
import {
	issueInstanceAttestation,
	type VerifierAttestationCreationOptions,
	type VerifierAttestationParams,
} from "./verifier-attestation.js";

/** Metadata is copied at construction. Instance operations combine host, role, then per-call options; attach the role before operations needing its signing identity. */
export interface WalletRoleConfig {
	/** Map role signing purposes to the host keyring. */
	readonly signing?: Readonly<
		Partial<
			Record<"walletAttestation" | "verifierAttestation" | "authorizationRequest", KeyPurpose>
		>
	>;
	readonly options?: BoundFederationOptions<WalletTrustOptions>;
	readonly metadata?: Readonly<Record<string, unknown>>;
	readonly trustAnchors?: TrustAnchorSet;
}

type SigningRoleConfig<K extends keyof NonNullable<WalletRoleConfig["signing"]>> = Omit<
	WalletRoleConfig,
	"signing"
> & { readonly signing?: Readonly<Partial<Record<K, KeyPurpose>>> };

/** The host key used to sign Wallet Attestations (§8.5.1). */
export type WalletProviderRoleConfig = SigningRoleConfig<"walletAttestation">;
/** The host key used to attest verifier instances (§8.1.1). */
export type CredentialVerifierProviderRoleConfig = SigningRoleConfig<"verifierAttestation">;
/** The verifier's protocol key for signing its own presentation requests (§8.6). */
export type CredentialVerifierRoleConfig = SigningRoleConfig<"authorizationRequest">;
/** Issuer metadata and trust settings. The host's issuance engine manages credential signing keys. */
export type CredentialIssuerRoleConfig = Omit<WalletRoleConfig, "signing">;

abstract class WalletRole<Config extends WalletRoleConfig> implements EntityRole {
	/**
	 * Assess a participant with role-appropriate metadata and independently configured accreditation
	 * trust.
	 */
	static async assessEntity(
		target: string,
		type: WalletRoleType,
		anchors: TrustAnchorSet,
		options: EntityAssessmentOptions & WalletTrustOptions,
	) {
		const supplied = options.trustChain ?? options.entityChains?.get(target);
		if (supplied) options = { ...options, trustChain: supplied };
		const assessed = await assessEntity(
			entityId(target),
			anchors,
			options.mode === "resolver"
				? options
				: {
						...options,
						chainSelection: (chains) => {
							// Issuer accreditation is independent of the subject's wallet role (§17.5).
							const eligible = chains.filter(
								(chain) =>
									chain.entityId !== target || roleMetadata(type, target, chain, options).ok,
							);
							if (!eligible.length) throw new Error("No chain supplies valid wallet metadata");
							return (options.chainSelection ?? shortestChain)(eligible);
						},
					},
		);
		if (!assessed.ok) return assessed;
		const metadata = roleMetadata(type, target, assessed.value, options);
		return metadata.ok ? assessed : metadata;
	}
	/**
	 * Assess a participant with role-appropriate metadata and independently configured accreditation
	 * trust.
	 */
	assessEntity(
		target: string,
		type: WalletRoleType,
		options: BoundFederationOptions<EntityAssessmentOptions & WalletTrustOptions> = {},
	) {
		return WalletRole.assessEntity(
			target,
			type,
			this.anchors(options),
			bindFederationOptions(this.identity(), this.context?.options, this.config.options, options),
		);
	}
	abstract readonly type: WalletRoleType;
	/**
	 * Mutable role metadata record deep-copied from config.metadata at construction. The readonly property
	 * prevents reassignment, not edits to the record. Leaf and Authority snapshot this block during host
	 * composition and invoke validateMetadata. Later edits to the role or its original input do not update
	 * the host's published metadata.
	 */
	readonly metadata: Record<string, unknown>;
	protected context?: EntityContext;
	/** Detach supplied role metadata while retaining host-provided options and dependencies. */
	constructor(readonly config: Config) {
		this.metadata = cloneData(config.metadata ?? {});
	}
	/** Attach the role to one federation host; reuse with a different host context throws. */
	async initialize(context: EntityContext): Promise<void> {
		if (this.context && this.context !== context)
			throw new Error("Create a separate wallet role instance for each host");
		validateSigningPurposes(
			this.config.signing,
			this.type === "openid_wallet_provider"
				? ["walletAttestation"]
				: this.type === "openid_credential_verifier_provider"
					? ["verifierAttestation"]
					: this.type === "openid_credential_verifier"
						? ["authorizationRequest"]
						: [],
		);
		await signingPublication(context, this.config.signing);
		this.context = context;
	}
	/** Rebuild managed protocol keys for an Entity Configuration publication. */
	publicationMetadata(
		context: EntityContext,
		entries?: ReadonlyMap<string, KeyringEntry>,
	): Promise<Record<string, unknown>> {
		return signingPublication(context, this.config.signing, entries);
	}

	/**
	 * Check composed publication fields and bind a supplied credential_issuer to the host identity.
	 */
	validateMetadata(metadata: Readonly<Record<string, unknown>>, context: EntityContext): void {
		const parsed = withMetadataJwkUse(
			this.type === "openid_credential_issuer"
				? issuerPublicationSchema(context.crypto.algorithmRegistry)
				: publicationRoleSchemas[this.type],
			context.crypto,
		).safeParse(metadata);
		if (!parsed.success)
			throw new TypeError(`Invalid ${this.type} metadata: ${parsed.error.message}`);
		if (
			this.type === "openid_credential_issuer" &&
			parsed.data.credential_issuer !== undefined &&
			parsed.data.credential_issuer !== context.entityId
		)
			throw new TypeError("credential_issuer must equal the host entity identifier");
	}
	protected identity(): EntityContext {
		if (!this.context)
			throw new Error("Attach the role to a federation host before using instance operations");
		return this.context;
	}
	protected anchors(options?: BoundFederationOptions<WalletTrustOptions>): TrustAnchorSet {
		const anchors =
			options?.trustAnchors ??
			this.config.trustAnchors ??
			this.config.options?.trustAnchors ??
			this.context?.trustAnchors;
		if (!anchors?.size) throw new Error("Pinned trust anchors are required");
		return anchors;
	}
	protected options<T extends BoundFederationOptions<WalletTrustOptions>>(
		options: T,
	): T & WalletTrustOptions {
		return {
			...options,
			...bindFederationOptions(
				this.identity(),
				this.identity().options,
				this.config.options,
				options,
			),
		};
	}
}

async function signingEvidence(
	id: string,
	signer: KeyringEntry,
	options: WalletAttestationCreationOptions,
): Promise<Result<true>> {
	try {
		entityId(id);
	} catch {
		return failure("Invalid signing entity identifier");
	}
	if (!options.trustChain) return ok(true);
	if (!options.trustAnchors?.size)
		return failure("Attaching a trust chain requires pinned anchors");
	const paths = await candidates(id, options.trustAnchors, options);
	if (!paths.ok) return paths;
	const candidate = paths.value.chains[0];
	if (!candidate) return failure("No attached signing chain");
	const checked = await validateTrustChain(candidate.statements, options.trustAnchors, {
		...options,
		entityConfigurations: candidate.entityConfigurations,
		verboseErrors: true,
	});
	if (!checked.valid)
		return failure(
			`Attached signing chain is invalid: ${checked.errors.map((error) => error.message).join("; ")}`,
		);
	if (options.walletProfile === "draft-06" && options.providerKeySource === "federation") {
		const role = roleMetadata("openid_wallet_provider", id, checked.chain, options);
		if (!role.ok) return role;
		const keys = await providerSigningKeys(checked.chain, options, options.providerKeySource);
		if (!keys.ok) return keys;
		if (options.signal?.aborted || checked.chain.expiresAt <= nowSeconds(options.clock))
			return failure("Signing evidence expired or was cancelled");
		return isProtocolSignerPublished(signer, keys.value.keys, options.algorithmRegistry)
			? ok(true)
			: failure("Signer is absent from the provider's authenticated Federation Entity Keys");
	}
	return checked.chain.entityId === id
		? requirePublishedProtocolSigner(checked.chain, "openid_wallet_provider", signer, options)
		: failure("Attached signing chain is invalid or belongs to another entity");
}

abstract class AttestationConsumer<Config extends WalletRoleConfig> extends WalletRole<Config> {
	/**
	 * Establish provider trust and invoke the required host verifier for an alternative attestation
	 * format.
	 */
	static async verifyProviderAttestation(
		attestation: unknown,
		providerId: string,
		anchors: TrustAnchorSet,
		options: AttestationVerificationOptions,
	): Promise<Result<TrustedWalletEntity>> {
		const scope = operationOptions(options);
		if (!scope.ok) return scope;
		const scoped = scope.value;
		const provider = await trustedEntity("openid_wallet_provider", providerId, anchors, scoped);
		if (!provider.ok) return provider;
		// Wallet §8.5 requires attestation verification with federation-provided material.
		const keys = await protocolKeys(provider.value, "openid_wallet_provider", scoped);
		if (!keys.ok) return keys;
		const accepted = await invokeVerificationPolicy(
			options.verifyAttestation,
			{ attestation, provider: provider.value, keys: keys.value },
			scoped,
			"Wallet Attestation verification",
		);
		if (!accepted.ok) return accepted;
		return provider.value.trustChain.expiresAt > nowSeconds(options.clock) &&
			!options.signal?.aborted
			? provider
			: failure("Provider evidence expired or was cancelled");
	}
	/**
	 * Verify a JWT Wallet Attestation. Select walletProfile "draft-06" for the provider chain
	 * and status checks. Holder authentication requires a separate proof.
	 */
	static verifyWalletAttestation(
		jwt: string,
		anchors: TrustAnchorSet,
		options: WalletAttestationVerificationOptions & { walletProfile?: undefined },
	): Promise<Result<VerifiedWalletAttestation, ClientAttestationError>>;
	static verifyWalletAttestation(
		jwt: string,
		anchors: TrustAnchorSet,
		options: WalletAttestationVerificationOptions,
	): Promise<
		Result<
			VerifiedWalletAttestation<ClientAttestation | ClientInstanceAttestation>,
			ClientAttestationError
		>
	>;
	static async verifyWalletAttestation(
		jwt: string,
		anchors: TrustAnchorSet,
		options: WalletAttestationVerificationOptions,
	): Promise<
		Result<
			VerifiedWalletAttestation<ClientAttestation | ClientInstanceAttestation>,
			ClientAttestationError
		>
	> {
		const scope = operationOptions(options);
		return scope.ok ? verifyAttestation(jwt, anchors, scope.value) : scope;
	}
	/**
	 * Authenticate the attestation and holder proof under OAuth Client Attestation draft 07.
	 * For Wallet Draft 06 issuance, use authenticateWalletRequest.
	 */
	static async authenticateWallet(
		attestation: string,
		proof: string,
		anchors: TrustAnchorSet,
		options: AuthenticateWalletOptions,
	): Promise<Result<VerifiedWalletAttestation, ClientAttestationError>> {
		const scope = operationOptions(options);
		return scope.ok ? authenticateWallet(attestation, proof, anchors, scope.value) : scope;
	}
	/**
	 * Verify a JWT Wallet Attestation. Select walletProfile "draft-06" for the provider chain
	 * and status checks. Holder authentication requires a separate proof.
	 */
	verifyWalletAttestation(
		jwt: string,
		options?: BoundFederationOptions<WalletAttestationVerificationOptions> & {
			walletProfile?: undefined;
		},
	): Promise<Result<VerifiedWalletAttestation, ClientAttestationError>>;
	verifyWalletAttestation(
		jwt: string,
		options: BoundFederationOptions<WalletAttestationVerificationOptions>,
	): Promise<
		Result<
			VerifiedWalletAttestation<ClientInstanceAttestation | ClientAttestation>,
			ClientAttestationError
		>
	>;
	verifyWalletAttestation(
		jwt: string,
		options: BoundFederationOptions<WalletAttestationVerificationOptions> = {},
	) {
		return AttestationConsumer.verifyWalletAttestation(
			jwt,
			this.anchors(options),
			this.options(options),
		);
	}
	/**
	 * Authenticate the attestation and holder proof under OAuth Client Attestation draft 07.
	 * For Wallet Draft 06 issuance, use authenticateWalletRequest.
	 */
	authenticateWallet(
		attestation: string,
		proof: string,
		options: BoundFederationOptions<AuthenticateWalletOptions>,
	) {
		return AttestationConsumer.authenticateWallet(
			attestation,
			proof,
			this.anchors(options),
			this.options(options),
		);
	}
	/**
	 * Establish provider trust and invoke the required host verifier for an alternative attestation
	 * format.
	 */
	verifyProviderAttestation(
		attestation: unknown,
		providerId: string,
		options: BoundFederationOptions<AttestationVerificationOptions>,
	) {
		return AttestationConsumer.verifyProviderAttestation(
			attestation,
			providerId,
			this.anchors(options),
			this.options(options),
		);
	}
}

/**
 * Trust options and the host verifier for an alternative Wallet Provider attestation format. The
 * callback receives trusted evidence and protocol keys; the library does not infer how to verify an
 * opaque format.
 */
export interface AttestationVerificationOptions extends WalletTrustOptions {
	/** Verify the attestation with the supplied keys and apply format-specific checks before accepting it. */
	readonly verifyAttestation: (
		context: { attestation: unknown; provider: TrustedWalletEntity; keys: JWKSet },
		signal?: AbortSignal,
	) => boolean | Promise<boolean>;
}

async function adapterKeys(
	entity: TrustedWalletEntity,
	type: WalletRoleType,
	options: WalletTrustOptions,
): Promise<Result<JWKSet | undefined>> {
	return ["jwks", "jwks_uri", "signed_jwks_uri"].some(
		(field) => entity.metadata[field] !== undefined,
	)
		? protocolKeys(entity, type, options)
		: ok(undefined);
}

/** A federation entity authorized to attest verifier instances (Wallet §6.2). */
export class CredentialVerifierProviderRole extends WalletRole<CredentialVerifierProviderRoleConfig> {
	readonly type = "openid_credential_verifier_provider";

	constructor(config: CredentialVerifierProviderRoleConfig = {}) {
		super(config);
	}

	/** Check a provider’s effective metadata, including its inline Verifier Attestation signing keys. */
	static parseMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return withMetadataJwkUse(
			effectiveRoleSchemas.openid_credential_verifier_provider,
			options,
		).safeParse(metadata);
	}
	/** Check a partial provider publication before a superior supplies or constrains its fields. */
	static parsePublicationMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return withMetadataJwkUse(
			publicationRoleSchemas.openid_credential_verifier_provider,
			options,
		).safeParse(metadata);
	}
	/** Resolve a verifier provider against the supplied anchors and return its effective metadata and trust evidence. */
	static async discover(id: string, anchors: TrustAnchorSet, options: WalletTrustOptions) {
		const scope = operationOptions(options);
		return scope.ok
			? trustedEntity("openid_credential_verifier_provider", id, anchors, scope.value)
			: scope;
	}
	/** Resolve a verifier provider using the host’s configured trust anchors. */
	discover(id: string, options: BoundFederationOptions<WalletTrustOptions> = {}) {
		return CredentialVerifierProviderRole.discover(
			id,
			this.anchors(options),
			this.options(options),
		);
	}
	/** Sign an instance attestation after validating the provider key and the verifier’s authorization. The provider supplies the instance confirmation key and expiry. */
	static async createVerifierAttestation(
		id: string,
		params: VerifierAttestationParams,
		signer: KeyringEntry,
		anchors: TrustAnchorSet,
		options: VerifierAttestationCreationOptions,
	) {
		const scope = operationOptions(options);
		return scope.ok ? issueInstanceAttestation(id, params, signer, anchors, scope.value) : scope;
	}
	/** Issue a Verifier Attestation using this host’s verifierAttestation signing purpose. The wallet verifies the attestation and the terminal’s signed request on receipt. */
	async createVerifierAttestation(
		params: VerifierAttestationParams,
		options: BoundFederationOptions<VerifierAttestationCreationOptions> = {},
	) {
		const purpose = this.config.signing?.verifierAttestation;
		if (!purpose) return failure("Configure the verifierAttestation signing purpose");
		const host = this.identity();
		const signer = await selectSigningEntry(host.crypto, purpose, {
			issuer: host.entityId,
			subject: params.sub,
		});
		return CredentialVerifierProviderRole.createVerifierAttestation(
			host.entityId,
			params,
			signer,
			this.anchors(options),
			this.options(options),
		);
	}
}

/** A federation organization that attests wallet instances (§6.1). */
export class WalletProviderRole extends WalletRole<WalletProviderRoleConfig> {
	/**
	 * The literal Entity Type Identifier for WalletProviderRole, used by host composition and metadata
	 * validation.
	 */
	readonly type = "openid_wallet_provider";

	constructor(config: WalletProviderRoleConfig = {}) {
		super(config);
	}

	/**
	 * Return a parse result for effective protocol metadata. Establish federation trust separately.
	 */
	static parseMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return withMetadataJwkUse(effectiveRoleSchemas.openid_wallet_provider, options).safeParse(
			metadata,
		);
	}
	/**
	 * Return a parse result for supplied publication fields. A Superior may complete omitted
	 * requirements; establish federation trust separately.
	 */
	static parsePublicationMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return withMetadataJwkUse(publicationRoleSchemas.openid_wallet_provider, options).safeParse(
			metadata,
		);
	}
	/** Establish Wallet Provider trust and validate its effective federation metadata. */
	static async discover(id: string, anchors: TrustAnchorSet, options: WalletTrustOptions) {
		const scope = operationOptions(options);
		return scope.ok ? trustedEntity("openid_wallet_provider", id, anchors, scope.value) : scope;
	}
	/**
	 * Sign a Wallet Attestation with the supplied signer. Pass `{ walletProfile: "draft-06" }`
	 * for Wallet Architectures draft 06 (OAuth Client Attestation draft 12). The default is
	 * OAuth Client Attestation draft 07. Any supplied Trust Chain is validated before attachment.
	 */
	static async createWalletAttestation(
		id: string,
		params: CreateWalletAttestationParams,
		signer: KeyringEntry,
		options: WalletAttestationCreationOptions,
	): Promise<Result<string>> {
		const scope = operationOptions(options);
		if (!scope.ok) return scope;
		const evidence = await signingEvidence(id, signer, scope.value);
		return evidence.ok ? createAttestation(id, params, signer, scope.value) : evidence;
	}
	/** Establish Wallet Provider trust and validate its effective federation metadata. */
	discover(id: string, options: BoundFederationOptions<WalletTrustOptions> = {}) {
		return WalletProviderRole.discover(id, this.anchors(options), this.options(options));
	}
	/**
	 * Sign a Wallet Attestation with the host’s configured `walletAttestation` key. Pass
	 * `{ walletProfile: "draft-06" }` for Wallet Architectures draft 06 (OAuth Client Attestation
	 * draft 12). The default is OAuth Client Attestation draft 07. Any supplied Trust Chain is
	 * validated before attachment.
	 */
	async createWalletAttestation(
		params: CreateWalletAttestationParams,
		options: BoundFederationOptions<WalletAttestationCreationOptions> = {},
	) {
		const effective = this.options(options);
		if (!this.config.signing?.walletAttestation)
			return failure("Configure the walletAttestation signing purpose");
		const signer = await selectSigningEntry(
			this.identity().crypto,
			this.config.signing?.walletAttestation,
			{ issuer: this.identity().entityId, subject: params.subject },
		);
		return WalletProviderRole.createWalletAttestation(this.identity().entityId, params, signer, {
			...effective,
			...(effective.trustChain ? { trustAnchors: this.anchors(options) } : {}),
		});
	}
}

/** Trust and authorization-server discovery settings for a Credential Issuer. */
export interface CredentialIssuerDiscoveryOptions extends WalletTrustOptions {
	/** VCI §12.2.4 permits server selection; all preserves strict discovery. */
	readonly authorizationServerPolicy?: "all" | "available";
}

/**
 * Trusted issuer metadata with usable AS evidence and, under the available policy, individual AS
 * failures. Each chain has its own expiration; this value is not an OAuth session, credential response,
 * or token-verification result.
 */
export interface DiscoveredCredentialIssuer extends TrustedWalletEntity {
	readonly authorizationServerErrors: readonly { entityId: string; error: FederationError }[];
	readonly authorizationServers: readonly TrustedWalletEntity[];
}

/** A federation credential issuer that evaluates wallet and key assurance before issuance (§§6.3, 8.4–8.5). */
export class CredentialIssuerRole extends AttestationConsumer<CredentialIssuerRoleConfig> {
	/**
	 * The literal Entity Type Identifier for CredentialIssuerRole, used by host composition and metadata
	 * validation.
	 */
	readonly type = "openid_credential_issuer";

	constructor(config: CredentialIssuerRoleConfig = {}) {
		super(config);
	}

	/** Validate the Wallet Provider's role metadata and chain against the issuer's anchors (§8.4). */
	static discoverWalletProvider(
		providerId: string,
		anchors: TrustAnchorSet,
		options: WalletTrustOptions,
	) {
		return WalletProviderRole.discover(providerId, anchors, options);
	}
	/** Obtain current Wallet Provider evidence using this issuer host's trust settings (§8.4). */
	discoverWalletProvider(
		providerId: string,
		options: BoundFederationOptions<WalletTrustOptions> = {},
	) {
		return CredentialIssuerRole.discoverWalletProvider(
			providerId,
			this.anchors(options),
			this.options(options),
		);
	}
	/** At PAR or Token, authenticate the Wallet Draft 06 request with OAuth draft-12 dedicated PoP, provider trust, replay policy and host acceptance. The receipt expires at expiresAt. */
	static async authenticateWalletRequest(
		headers: Headers,
		anchors: TrustAnchorSet,
		options: AuthenticateWalletRequestOptions,
	): Promise<Result<AuthenticatedWalletRequest, ClientAttestationError>> {
		return authenticateWalletRequest(headers, anchors, options);
	}
	/** Authenticate a Wallet Draft 06 request at the Authorization Server with the configured anchors. Supply the AS audience and enforce the receipt’s expiresAt. */
	authenticateWalletRequest(
		headers: Headers,
		options: BoundFederationOptions<AuthenticateWalletRequestOptions>,
	) {
		return CredentialIssuerRole.authenticateWalletRequest(
			headers,
			this.anchors(options),
			this.options(options),
		);
	}
	/** Verify the Key Attestation signer and claims. The Credential Issuer checks nonce, outer proof and framework requirements before issuance. */
	static async verifyKeyAttestation(
		jwt: string,
		anchors: TrustAnchorSet,
		options: KeyAttestationVerificationOptions,
	) {
		const scope = operationOptions(options);
		if (!scope.ok) return scope;
		try {
			return await verifyKeyAttestation(jwt, anchors, scope.value);
		} catch {
			return failure("Key Attestation verification failed, timed out or was cancelled");
		}
	}
	/** Verify Key Attestation evidence with this issuer’s settings. Enforce the nonce and outer proof binding in the Credential Request and observe expiresAt when present. */
	verifyKeyAttestation(
		jwt: string,
		options: BoundFederationOptions<KeyAttestationVerificationOptions>,
	) {
		const scoped = this.options(options);
		return CredentialIssuerRole.verifyKeyAttestation(
			jwt,
			options.trustAnchors ??
				this.config.trustAnchors ??
				scoped.trustAnchors ??
				this.identity().trustAnchors ??
				new Map(),
			scoped,
		);
	}

	/**
	 * Return a parse result for effective protocol metadata. Establish federation trust separately.
	 */
	static parseMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return withMetadataJwkUse(
			credentialIssuerMetadataFor(options?.algorithmRegistry),
			options,
		).safeParse(metadata);
	}
	/**
	 * Return a parse result for supplied publication fields. A Superior may complete omitted
	 * requirements; establish federation trust separately.
	 */
	static parsePublicationMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return withMetadataJwkUse(
			issuerPublicationSchema(options?.algorithmRegistry),
			options,
		).safeParse(metadata);
	}
	/**
	 * Establish issuer trust and discover usable authorization servers under the configured
	 * availability policy.
	 */
	static async discover(
		id: string,
		anchors: TrustAnchorSet,
		options: CredentialIssuerDiscoveryOptions,
	): Promise<Result<DiscoveredCredentialIssuer>> {
		if (
			options.authorizationServerPolicy !== undefined &&
			!["all", "available"].includes(options.authorizationServerPolicy)
		)
			return failure("Invalid authorizationServerPolicy");
		const scope = operationOptions(options);
		if (!scope.ok) return scope;
		const scoped = scope.value;
		const issuer = await trustedEntity("openid_credential_issuer", id, anchors, scoped);
		if (!issuer.ok) return issuer;
		const servers = (issuer.value.metadata.authorization_servers ?? [id]) as string[];
		const authorizationServers: TrustedWalletEntity[] = [];
		const authorizationServerErrors: { entityId: string; error: FederationError }[] = [];
		for (const server of new Set(servers)) {
			const { trustChain: _, ...nestedOptions } = scoped;
			const paths =
				server === id ? ok({ chains: [] }) : await candidates(server, anchors, nestedOptions);
			if (!paths.ok) {
				if (
					options.authorizationServerPolicy !== "available" ||
					scoped.signal?.aborted ||
					operationExhausted(scoped)
				)
					return paths;
				authorizationServerErrors.push({ entityId: server, error: paths.error });
				continue;
			}
			let found: TrustedWalletEntity | undefined;
			if (server === id) {
				const metadata = issuer.value.trustChain.resolvedMetadata.oauth_authorization_server;
				const parsed = parseOAuthAuthorizationServerMetadata(metadata, {
					profile: "openid4vci",
					algorithmRegistry: scoped.algorithmRegistry,
				});
				if (parsed.success && parsed.data.issuer === server)
					found = { entityId: server, metadata: parsed.data, trustChain: issuer.value.trustChain };
			} else {
				const eligible: TrustedWalletEntity[] = [];
				for (const path of paths.value.chains) {
					const checked = await validateTrustChain(path.statements, anchors, {
						...scoped,
						entityConfigurations: path.entityConfigurations,
					});
					const metadata = checked.valid
						? checked.chain.resolvedMetadata.oauth_authorization_server
						: undefined;
					const parsed = parseOAuthAuthorizationServerMetadata(metadata, {
						profile: "openid4vci",
						algorithmRegistry: scoped.algorithmRegistry,
					});
					if (
						checked.valid &&
						checked.chain.entityId === server &&
						parsed.success &&
						parsed.data.issuer === server
					) {
						found = { entityId: server, metadata: parsed.data, trustChain: checked.chain };
						eligible.push(found);
						if (!scoped.chainSelection) break;
					}
				}
				if (scoped.chainSelection && eligible.length) {
					const selected = selectTrustChain(
						eligible.map((entity) => entity.trustChain),
						scoped,
					);
					if (!selected.ok) return selected;
					found = eligible.find((entity) => entity.trustChain === selected.value);
				}
			}
			if (scoped.signal?.aborted || operationExhausted(scoped))
				return failure(
					"Authorization server discovery was cancelled or exhausted its fetch budget",
				);
			if (!found) {
				const rejected = {
					code: FederationErrorCode.InvalidMetadata,
					description: `Authorization server ${server} lacks valid federation metadata`,
				};
				if (options.authorizationServerPolicy !== "available") return err(rejected);
				authorizationServerErrors.push({ entityId: server, error: rejected });
				continue;
			}
			authorizationServers.push(found);
		}
		if (!authorizationServers.length) return failure("No usable authorization server remains");
		// OpenID4VCI §12.2.4 applies this condition to each configuration without scope.
		const configurations = issuer.value.metadata.credential_configurations_supported as Record<
			string,
			{ scope?: string }
		>;
		if (
			Object.values(configurations).some((configuration) => configuration.scope === undefined) &&
			!authorizationServers.some((server) => {
				const supported = server.metadata.authorization_details_types_supported;
				return (
					Array.isArray(supported) &&
					supported.every((value) => typeof value === "string") &&
					supported.includes("openid_credential")
				);
			})
		)
			return err({
				code: FederationErrorCode.InvalidMetadata,
				description:
					"Scopeless credential configurations require an authorization server supporting openid_credential authorization details",
			});
		if (
			scoped.signal?.aborted ||
			operationExhausted(scoped) ||
			issuer.value.trustChain.expiresAt <= nowSeconds(scoped.clock) ||
			authorizationServers.some((server) => server.trustChain.expiresAt <= nowSeconds(scoped.clock))
		)
			return failure("Issuer discovery evidence expired or operation stopped");
		return ok({ ...issuer.value, authorizationServers, authorizationServerErrors });
	}
	/**
	 * Establish issuer trust and discover usable authorization servers under the configured
	 * availability policy.
	 */
	discover(id: string, options: BoundFederationOptions<CredentialIssuerDiscoveryOptions> = {}) {
		return CredentialIssuerRole.discover(id, this.anchors(options), this.options(options));
	}
}

/** Trust inputs and host callbacks used to verify a credential. */
export interface CredentialVerificationOptions extends WalletTrustOptions {
	readonly verifyCredential: (
		context: { credential: unknown; issuer: TrustedWalletEntity; keys: JWKSet | undefined },
		signal?: AbortSignal,
	) => boolean | Promise<boolean>;
}

/** A federation verifier that sends presentation requests and verifies credential issuers (§§6.4, 8.6–8.7). */
export class CredentialVerifierRole extends AttestationConsumer<CredentialVerifierRoleConfig> {
	/**
	 * The literal Entity Type Identifier for CredentialVerifierRole, used by host composition and metadata
	 * validation.
	 */
	readonly type = "openid_credential_verifier";

	constructor(config: CredentialVerifierRoleConfig = {}) {
		super(config);
	}

	/**
	 * Return a parse result for effective protocol metadata. Establish federation trust separately.
	 */
	static parseMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return withMetadataJwkUse(effectiveRoleSchemas.openid_credential_verifier, options).safeParse(
			metadata,
		);
	}
	/**
	 * Return a parse result for supplied publication fields. A Superior may complete omitted
	 * requirements; establish federation trust separately.
	 */
	static parsePublicationMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return withMetadataJwkUse(publicationRoleSchemas.openid_credential_verifier, options).safeParse(
			metadata,
		);
	}
	/** Establish Credential Verifier trust and validate its effective federation metadata. */
	static async discover(id: string, anchors: TrustAnchorSet, options: WalletTrustOptions) {
		const scope = operationOptions(options);
		return scope.ok ? trustedEntity("openid_credential_verifier", id, anchors, scope.value) : scope;
	}
	/** Establish candidate federation evidence. Returns a process-local handle; completion still validates the signed request and contextual policies. */
	static async prepareAuthorizationRequest(
		outer: WalletAuthorizationRequest,
		anchors: TrustAnchorSet,
		options: AuthorizationRequestOptions,
	): Promise<Result<PreparedAuthorizationRequest>> {
		const scope = operationOptions(options);
		return scope.ok ? prepareRequest(outer, anchors, scope.value) : scope;
	}
	/** Complete the original, unexpired preparation handle with its signed JWT. Returns a Result; copied or deserialized handles are rejected. */
	static completeAuthorizationRequest(
		prepared: PreparedAuthorizationRequest,
		jwt: string,
		context?: AuthorizationRequestContext,
	): Promise<Result<ValidatedWalletRequest>> {
		return completeRequest(prepared, jwt, context);
	}
	/**
	 * Create a signed federation presentation request; the host supplies its signer and protocol
	 * parameters.
	 */
	static async createAuthorizationRequest(
		id: string,
		request: Readonly<Record<string, unknown>>,
		signer: KeyringEntry,
		options: AuthorizationRequestCreationOptions,
	) {
		try {
			entityId(id);
		} catch {
			return failure("Invalid signing entity identifier");
		}
		const scope = operationOptions(options);
		return scope.ok ? createRequest(id, request, signer, scope.value) : scope;
	}
	/** Sign a terminal's Request Object with its own confirmation key and the provider's JWT. */
	static async createAttestedAuthorizationRequest(
		id: string,
		request: Readonly<Record<string, unknown>>,
		attestation: string,
		instanceSigner: KeyringEntry,
		options: AuthorizationRequestCreationOptions,
	) {
		if (typeof attestation !== "string")
			return failure("A signed Verifier Attestation is required");
		const scope = operationOptions(options);
		return scope.ok ? createRequest(id, request, instanceSigner, scope.value, attestation) : scope;
	}
	/** Sign this organization's protected identity and shared DC API request payload. */
	static createDcApiSignature(
		id: string,
		request: Readonly<Record<string, unknown>>,
		signer: KeyringEntry,
		options: AuthorizationRequestCreationOptions,
	) {
		return createDcApiSignature(id, request, signer, options);
	}
	/** Use the composed host's authorization-request signing key for a DC API signature. */
	async createDcApiSignature(
		request: Readonly<Record<string, unknown>>,
		options: BoundFederationOptions<AuthorizationRequestCreationOptions> = {},
	) {
		const host = this.identity();
		const purpose = this.config.signing?.authorizationRequest;
		if (!purpose) return failure("Configure the authorizationRequest signing purpose");
		const signer = await selectSigningEntry(host.crypto, purpose, { issuer: host.entityId });
		return createDcApiSignature(host.entityId, request, signer, {
			...this.options(options),
			trustAnchors: this.anchors(options),
		});
	}
	/** Check a redirect using current metadata retained for an original validated request result. */
	static validateResponseRedirect(result: ValidatedWalletRequest, uri: string): Result<true> {
		return validateResponseRedirect(result, uri);
	}
	/** Verify issuer and signing-key binding for a presented credential under Wallet §8.7. */
	static verifyFederatedCredential(
		credential: string,
		anchors: TrustAnchorSet,
		options: FederatedCredentialVerificationOptions,
	): Promise<Result<VerifiedFederatedCredential, FederatedCredentialError>> {
		return verifyFederatedCredential(credential, anchors, options);
	}
	/**
	 * Generic host credential verification with optional protocol keys. Use
	 * verifyFederatedCredential for Wallet §8.7 issuer and signing-key binding.
	 */
	static async verifyCredential(
		credential: unknown,
		issuerId: string,
		anchors: TrustAnchorSet,
		options: CredentialVerificationOptions,
	): Promise<Result<TrustedWalletEntity>> {
		const scope = operationOptions(options);
		if (!scope.ok) return scope;
		const scoped = scope.value;
		const issuer = await trustedEntity("openid_credential_issuer", issuerId, anchors, scoped);
		if (!issuer.ok) return issuer;
		const keys = await adapterKeys(issuer.value, "openid_credential_issuer", scoped);
		if (!keys.ok) return keys;
		const accepted = await invokeVerificationPolicy(
			options.verifyCredential,
			{ credential, issuer: issuer.value, keys: keys.value },
			scoped,
			"Digital Credential verification",
		);
		if (!accepted.ok) return accepted;
		if (issuer.value.trustChain.expiresAt <= nowSeconds(options.clock) || options.signal?.aborted)
			return failure("Credential issuer evidence expired or was cancelled");
		return issuer;
	}
	/** Establish Credential Verifier trust and validate its effective federation metadata. */
	discover(id: string, options: BoundFederationOptions<WalletTrustOptions> = {}) {
		return CredentialVerifierRole.discover(id, this.anchors(options), this.options(options));
	}
	/** Prepare using configured anchors and merged options. Keep the returned handle for completeAuthorizationRequest; preparation is not acceptance. */
	prepareAuthorizationRequest(
		outer: WalletAuthorizationRequest,
		options: BoundFederationOptions<AuthorizationRequestOptions> = {},
	) {
		return CredentialVerifierRole.prepareAuthorizationRequest(
			outer,
			this.anchors(options),
			this.options(options),
		);
	}
	/** Complete an original preparation handle before expiry. The returned Result covers federation checks, not presentation processing. */
	completeAuthorizationRequest(
		prepared: PreparedAuthorizationRequest,
		jwt: string,
		context?: AuthorizationRequestContext,
	) {
		return CredentialVerifierRole.completeAuthorizationRequest(prepared, jwt, context);
	}
	/**
	 * Create a signed federation presentation request; the host supplies its signer and protocol
	 * parameters.
	 */
	async createAuthorizationRequest(
		request: Readonly<Record<string, unknown>>,
		options: BoundFederationOptions<AuthorizationRequestCreationOptions> = {},
	) {
		const effective = this.options(options);
		if (!this.config.signing?.authorizationRequest)
			return failure("Configure the authorizationRequest signing purpose");
		const signer = await selectSigningEntry(
			this.identity().crypto,
			this.config.signing?.authorizationRequest,
			{ issuer: this.identity().entityId },
		);
		return CredentialVerifierRole.createAuthorizationRequest(
			this.identity().entityId,
			request,
			signer,
			{
				...effective,
				...(effective.trustChain ? { trustAnchors: this.anchors(options) } : {}),
			},
		);
	}
	/** Verify a presented credential under Wallet §8.7 with this role's configured trust. */
	verifyFederatedCredential(
		credential: string,
		options: BoundFederationOptions<FederatedCredentialVerificationOptions>,
	): Promise<Result<VerifiedFederatedCredential, FederatedCredentialError>> {
		return CredentialVerifierRole.verifyFederatedCredential(
			credential,
			this.anchors(options),
			this.options(options),
		);
	}
	/** Generic host verification. Use verifyFederatedCredential for Wallet §8.7. */
	verifyCredential(
		credential: unknown,
		issuerId: string,
		options: BoundFederationOptions<CredentialVerificationOptions>,
	) {
		return CredentialVerifierRole.verifyCredential(
			credential,
			issuerId,
			this.anchors(options),
			this.options(options),
		);
	}
}
