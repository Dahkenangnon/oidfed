/** Composable OIDC and OAuth roles with protocol metadata and registration operations. */

import {
	assertStorageCapabilities,
	assessEntity,
	type BoundFederationOptions,
	bindFederationOptions,
	type ClientAssertionOptions,
	type ClientAttestationError,
	cloneData,
	createClientAssertion,
	type DiscoveryResult,
	discoverEntity,
	type EntityAssessmentOptions,
	type EntityContext,
	type EntityId,
	type EntityRole,
	entityId,
	err,
	FederationErrorCode,
	type FederationOptions,
	federationError,
	type JWKSet,
	type MetadataValidationOptions,
	type Result,
	requireReplayStorage,
	runAsyncOperation,
	safeLogger,
	selectSigningEntry,
	shortestChain,
	signingPublication,
	type TrustAnchorSet,
	validateSigningPurposes,
	withMetadataJwkUse,
} from "@oidfed/core";
import type { KeyPurpose, KeyringEntry } from "@oidfed/crypto";
import {
	assertPublicationMetadata,
	effectiveMetadata,
	type ProtocolEntityType,
} from "./metadata-validation.js";
import type { RegistrationAccreditationPolicy } from "./registration/accreditation.js";
import type { RegistrationProtocolAdapter } from "./registration/adapter-types.js";
import {
	type AutomaticRegistrationResult,
	automaticRegistration,
	type RequestDelivery,
} from "./registration/automatic-client.js";
import {
	type AutomaticRegistrationProcessingInput,
	checkRegistrationAuthentication,
	type ProcessedAutomaticRegistration,
	processAutomaticRegistration,
} from "./registration/automatic-server.js";
import {
	type ExplicitRegistrationResult,
	explicitRegistration,
} from "./registration/explicit-client.js";
import {
	createExplicitRegistrationHandler,
	type ExplicitRegistrationHandlerConfig,
} from "./registration/explicit-endpoint.js";
import { registrationProfile } from "./registration/profile.js";
import {
	createPushedAuthorizationRequest,
	type PreparedPushedAuthorizationRequest,
	type ProcessedPushedAuthorizationRequest,
	type PushedAuthorizationProcessingInput,
	type PushedAuthorizationProof,
	processPushedAuthorizationRequest,
} from "./registration/pushed.js";
import { assertNonEmptyTrustAnchors } from "./registration/trust-chains.js";
import {
	effectiveRoleSchemas,
	OAuthResourceDocumentMetadataSchema,
	publicationRoleSchemas,
} from "./schemas/metadata.js";

/**
 * Metadata is copied at construction. Registration and instance assertion signing require
 * host initialization; assessments may use explicit or role-configured trust anchors.
 * Per-call options override role options, which override host options.
 */
export interface OidcRelyingPartyRoleConfig {
	readonly options?: BoundFederationOptions;
	/** Map requestObject and clientAssertion to host keyring purposes; no implicit sharing. */
	readonly signing?: Readonly<Partial<Record<"requestObject" | "clientAssertion", KeyPurpose>>>;
	readonly metadata?: Record<string, unknown>;
	/** Lifetime of a newly signed Request Object in seconds. */
	readonly requestObjectTtlSeconds?: number;
	/**
	 * Include a provider chain ending at the anchor selected for the client chain. Both chains
	 * must reach that anchor.
	 */
	readonly includePeerTrustChain?: boolean;
	/** Deliver the Request Object using form_post (default), query, request_uri or PAR. */
	readonly requestDelivery?: RequestDelivery;
	/** Caller-hosted URL for the signed Request Object when using request_uri delivery. */
	readonly requestUri?: string;
	/** Local anchors used to validate federation evidence for the request. */
	readonly trustAnchors?: TrustAnchorSet;
	readonly authorityHints?: readonly EntityId[];
}

/**
 * Per-call settings for client authorization-request creation. These override role and host options
 * where used. requestDelivery defaults to form_post; request_uri requires a caller-hosted Request
 * Object URL, while par mode performs the request. The trustAnchors field overrides the explicit anchor
 * argument of createAuthorizationRequest.
 */
export interface CreateAuthorizationRequestOptions extends FederationOptions {
	/** Deliver the Request Object using form_post (default), query, request_uri or PAR. */
	readonly requestDelivery?: RequestDelivery;
	/** Caller-hosted URL for the signed Request Object when using request_uri delivery. */
	readonly requestUri?: string;
	/**
	 * Include a provider chain ending at the anchor selected for the client chain. Both chains
	 * must reach that anchor.
	 */
	readonly includePeerTrustChain?: boolean;
	/** Lifetime of a newly signed Request Object in seconds. */
	readonly requestObjectTtlSeconds?: number;
	/** Local anchors used to validate federation evidence for the request. */
	readonly trustAnchors?: TrustAnchorSet;
}

/** Shared OIDC and OAuth client operations; subclasses select the protocol profile explicitly. */
abstract class ClientRole implements EntityRole {
	/** Prepare PAR using validated discovery. Returns a Result; throws if this role is not attached or has no configured anchors. */
	async createPushedAuthorizationRequest(
		discovery: DiscoveryResult,
		parameters: Readonly<Record<string, unknown>>,
		proof: PushedAuthorizationProof,
		options: BoundFederationOptions<FederationOptions & { trustAnchors?: TrustAnchorSet }> = {},
	): Promise<Result<PreparedPushedAuthorizationRequest>> {
		if (!this.context) throw new Error("Role has not been initialized.");
		const anchors = assertNonEmptyTrustAnchors(
			options.trustAnchors ?? this.config.trustAnchors ?? this.context.trustAnchors,
		);
		return createPushedAuthorizationRequest(
			discovery,
			{
				entityId: this.context.entityId as EntityId,
				crypto: this.context.crypto,
				signing: this.config.signing ?? {},
				authorityHints: (this.context.authorityHints ??
					this.config.authorityHints ??
					[]) as readonly [EntityId, ...EntityId[]],
				metadata: { [this.type]: this.composedMetadata ?? this.metadata },
				...(this.config.requestObjectTtlSeconds !== undefined
					? { requestObjectTtlSeconds: this.config.requestObjectTtlSeconds }
					: {}),
				...(this.config.includePeerTrustChain !== undefined
					? { includePeerTrustChain: this.config.includePeerTrustChain }
					: {}),
			},
			parameters,
			anchors,
			proof,
			bindFederationOptions(this.context, this.context.options, this.config.options, options),
			this.profile,
		);
	}

	/** Assess effective protocol metadata with explicitly supplied anchors and options. */
	static assessEntity = assessProtocolEntity;
	/** Assess protocol metadata using configured anchors, host options, and per-call overrides. */
	assessEntity(
		target: string,
		type: ProtocolEntityType,
		options: BoundFederationOptions<
			EntityAssessmentOptions & { trustAnchors?: TrustAnchorSet }
		> = {},
	) {
		return assessRoleEntity(target, type, this.config, this.context, options);
	}

	abstract readonly type: "openid_relying_party" | "oauth_client";
	private get profile() {
		return registrationProfile(
			this.type === "oauth_client" ? "oauth_authorization_server" : "openid_provider",
		);
	}
	/**
	 * Mutable metadata block copied from constructor input. Hosts compose a detached publication snapshot;
	 * changing this role object after attachment does not automatically update a Leaf or Authority EC.
	 * Validate proposed values with the static publication parser before constructing a new host.
	 */
	public readonly metadata: Record<string, unknown>;
	private context?: EntityContext;
	private composedMetadata?: Record<string, unknown>;

	/** Detach supplied metadata and retain signing-purpose and host configuration dependencies. */
	constructor(public readonly config: OidcRelyingPartyRoleConfig) {
		this.metadata = cloneData(config.metadata ?? {});
	}

	/** Validate composed publication metadata and capture a detached copy for client operations. */
	validateMetadata(metadata: Readonly<Record<string, unknown>>, context?: EntityContext): void {
		assertPublicationMetadata(this.type, metadata, context?.crypto);
		this.composedMetadata = cloneData(metadata);
	}

	/** Attach this role to one host identity; reusing it across distinct hosts throws. */
	async initialize(context: EntityContext): Promise<void> {
		assertRoleOwner(this.context, context);
		validateSigningPurposes(this.config.signing, ["requestObject", "clientAssertion"]);
		await signingPublication(context, this.config.signing);
		this.context = context;
	}
	/** Publish keys selected for the configured protocol operations. */
	publicationMetadata(
		context: EntityContext,
		entries?: ReadonlyMap<string, KeyringEntry>,
	): Promise<Record<string, unknown>> {
		return signingPublication(context, this.config.signing, entries);
	}

	/**
	 * Sign private_key_jwt authentication with a protocol signer; an initialized host identity is
	 * required. Pass the registered clientId when the OP assigns one.
	 */
	async createClientAssertion(
		audience: string,
		options?: BoundFederationOptions<ClientAssertionOptions> & { readonly clientId?: string },
	): Promise<string> {
		if (!this.context) {
			throw new Error("Role has not been initialized.");
		}
		const signer = await selectSigningEntry(
			this.context.crypto,
			this.config.signing?.clientAssertion,
			{ issuer: this.context.entityId, subject: audience },
		);

		return createClientAssertion(
			options?.clientId ?? this.context.entityId,
			audience,
			signer,
			bindFederationOptions(this.context, this.context.options, this.config.options, options),
		);
	}

	/** Construct registration inputs after each call has applied its delivery overrides. */
	private automaticRegistrationConfig(context: EntityContext, config: OidcRelyingPartyRoleConfig) {
		return {
			entityId: context.entityId as EntityId,
			crypto: context.crypto,
			signing: config.signing ?? {},
			authorityHints: (context.authorityHints ?? this.config.authorityHints ?? []) as readonly [
				EntityId,
				...EntityId[],
			],
			metadata: { [this.type]: this.composedMetadata ?? this.metadata },
			...(config.requestObjectTtlSeconds !== undefined
				? { requestObjectTtlSeconds: config.requestObjectTtlSeconds }
				: {}),
			...(config.includePeerTrustChain !== undefined
				? { includePeerTrustChain: config.includePeerTrustChain }
				: {}),
			...(config.requestDelivery !== undefined ? { requestDelivery: config.requestDelivery } : {}),
			...(config.requestUri !== undefined ? { requestUri: config.requestUri } : {}),
		};
	}

	protected async registerAutomatically(
		params: {
			readonly serverEntityId: string;
			readonly redirect_uri: string;
			readonly scope?: string;
			readonly state?: string;
			readonly nonce?: string;
			readonly requestDelivery?: RequestDelivery;
			readonly requestUri?: string;
		},
		options?: BoundFederationOptions<CreateAuthorizationRequestOptions>,
	): Promise<Result<AutomaticRegistrationResult>> {
		if (!this.context) {
			throw new Error(
				"Role has not been initialized. Ensure it is passed to an Entity constructor.",
			);
		}
		const trustAnchors =
			options?.trustAnchors ?? this.config.trustAnchors ?? this.context.trustAnchors;
		if (!trustAnchors) {
			throw new Error("No trustAnchors configured. Set them in config, options, or context.");
		}
		const opEntityId = params.serverEntityId as EntityId;
		const discoveryResult = await discoverEntity(
			opEntityId,
			trustAnchors,
			protocolDiscoveryOptions(
				this.profile.providerType,
				opEntityId,
				bindFederationOptions(this.context, this.context.options, this.config.options, options),
			),
		);
		if (!discoveryResult.ok) {
			return err(discoveryResult.error);
		}

		const authzRequestParams: Record<string, string> = {
			client_id: this.context.entityId,
			response_type: "code",
			redirect_uri: params.redirect_uri,
			...(params.scope ? { scope: params.scope } : {}),
			...(params.state ? { state: params.state } : {}),
			...(params.nonce ? { nonce: params.nonce } : {}),
		};

		const overrideConfig = {
			...this.config,
			...(params.requestDelivery ? { requestDelivery: params.requestDelivery } : {}),
			...(options?.requestDelivery ? { requestDelivery: options.requestDelivery } : {}),
			...(params.requestUri ? { requestUri: params.requestUri } : {}),
			...(options?.requestUri ? { requestUri: options.requestUri } : {}),
			...(options?.includePeerTrustChain !== undefined
				? { includePeerTrustChain: options.includePeerTrustChain }
				: {}),
			...(options?.requestObjectTtlSeconds !== undefined
				? { requestObjectTtlSeconds: options.requestObjectTtlSeconds }
				: {}),
		};

		const rpConfig = this.automaticRegistrationConfig(this.context, overrideConfig);

		return automaticRegistration(
			discoveryResult.value,
			rpConfig,
			authzRequestParams,
			trustAnchors,
			bindFederationOptions(this.context, this.context.options, this.config.options, options),
			"resolved",
			this.profile,
		);
	}

	/** Discover a conformant provider and validate its signed explicit-registration response. */
	async explicitlyRegister(
		opEntityId: string,
		options?: BoundFederationOptions<
			FederationOptions & { readonly trustAnchors?: TrustAnchorSet }
		>,
	): Promise<Result<ExplicitRegistrationResult>> {
		if (!this.context) {
			throw new Error(
				"Role has not been initialized. Ensure it is passed to an Entity constructor.",
			);
		}
		const trustAnchors =
			options?.trustAnchors ?? this.config.trustAnchors ?? this.context.trustAnchors;
		if (!trustAnchors) {
			throw new Error("No trustAnchors configured. Set them in config, options, or context.");
		}
		const discoveryResult = await discoverEntity(
			opEntityId as EntityId,
			trustAnchors,
			protocolDiscoveryOptions(
				this.profile.providerType,
				opEntityId,
				bindFederationOptions(this.context, this.context.options, this.config.options, options),
			),
		);
		if (!discoveryResult.ok) {
			return err(discoveryResult.error);
		}

		const rpConfig = {
			entityId: this.context.entityId as EntityId,
			crypto: this.context.crypto,
			authorityHints: (this.context.authorityHints ??
				this.config.authorityHints ??
				[]) as readonly [EntityId, ...EntityId[]],
			metadata: {
				[this.type]: this.composedMetadata ?? this.metadata,
			},
			...(this.config.includePeerTrustChain !== undefined
				? { includePeerTrustChain: this.config.includePeerTrustChain }
				: {}),
		};

		return explicitRegistration(
			discoveryResult.value,
			rpConfig,
			trustAnchors,
			bindFederationOptions(this.context, this.context.options, this.config.options, options),
			"resolved",
			this.profile,
		);
	}

	/**
	 * Create an authorization request using supplied provider discovery evidence and explicit
	 * local anchors.
	 */
	async createAuthorizationRequest(
		discovery: DiscoveryResult,
		authzRequestParams: Readonly<Record<string, unknown>>,
		trustAnchors: TrustAnchorSet,
		options?: BoundFederationOptions<CreateAuthorizationRequestOptions>,
	): Promise<Result<AutomaticRegistrationResult>> {
		if (!this.context) {
			throw new Error(
				"Role has not been initialized. Ensure it is passed to an Entity constructor.",
			);
		}
		const overrideConfig = {
			...this.config,
			...(options?.requestDelivery ? { requestDelivery: options.requestDelivery } : {}),
			...(options?.requestUri !== undefined ? { requestUri: options.requestUri } : {}),
			...(options?.includePeerTrustChain !== undefined
				? { includePeerTrustChain: options.includePeerTrustChain }
				: {}),
			...(options?.requestObjectTtlSeconds !== undefined
				? { requestObjectTtlSeconds: options.requestObjectTtlSeconds }
				: {}),
		};
		const rpConfig = this.automaticRegistrationConfig(this.context, overrideConfig);
		return automaticRegistration(
			discovery,
			rpConfig,
			authzRequestParams,
			options?.trustAnchors ?? trustAnchors,
			bindFederationOptions(this.context, this.context.options, this.config.options, options),
			"supplied",
			this.profile,
		);
	}
}

/**
 * Client role for `openid_relying_party` metadata. It discovers a server, prepares signed authorization
 * requests, performs Explicit Client Registration, and prepares PAR requests through the selected OIDC
 * or OAuth profile. Constructors copy metadata; registration and instance assertion signing require
 * host initialization. Assessments and static parsers can be used independently.
 */
export class OidcRelyingPartyRole extends ClientRole {
	/**
	 * Entity Type Identifier `openid_relying_party`, used to select this role's metadata block and
	 * registration profile.
	 */
	readonly type = "openid_relying_party";
	/**
	 * Return a parse result for effective protocol metadata. Establish federation trust separately.
	 */
	static parseMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return effectiveRoleSchemas.openid_relying_party(options).safeParse(metadata);
	}
	/**
	 * Return a parse result for supplied publication fields. A Superior may complete omitted
	 * requirements; establish federation trust separately.
	 */
	static parsePublicationMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return publicationRoleSchemas.openid_relying_party(options).safeParse(metadata);
	}
	/** Discover a trusted OP and create the OIDC automatic-registration authorization request. */
	automaticallyRegister(
		params: {
			readonly opEntityId: string;
			readonly redirect_uri: string;
			readonly scope?: string;
			readonly state?: string;
			readonly nonce?: string;
			readonly requestDelivery?: RequestDelivery;
			readonly requestUri?: string;
		},
		options?: BoundFederationOptions<CreateAuthorizationRequestOptions>,
	): Promise<Result<AutomaticRegistrationResult>> {
		return this.registerAutomatically({ ...params, serverEntityId: params.opEntityId }, options);
	}
}

/** Metadata is copied; initialize attaches registration routes to a host. Configuration errors throw; protocol processing reports failures through its Result or HTTP response. */
export interface OidcProviderRoleConfig extends RegistrationAccreditationPolicy {
	/** Automatic registration and PAR typing policy; method options override this strict default. */
	readonly requestObjectTyping?: ProcessAutomaticRegistrationOptions["requestObjectTyping"];
	/** Opt in to adapter-issued read-only registration access; the host enforces token permissions. Default disabled. */
	readonly registrationManagement?: ExplicitRegistrationHandlerConfig["registrationManagement"];
	readonly options?: BoundFederationOptions;
	/** Set false for an automatic-only provider. The default mounts /registration. */
	readonly registrationPath?: string | false;
	readonly metadata?: Record<string, unknown>;
	readonly trustAnchors?: TrustAnchorSet;
	/** Lifetime in seconds of signed registration responses. */
	readonly registrationResponseTtlSeconds?: number;
	/** Delegate protocol-specific registration processing to the host’s adapter. */
	readonly registrationProtocolAdapter?: RegistrationProtocolAdapter;
	/** Return a secret to include in the registration response, or undefined to omit it. */
	readonly generateClientSecret?: (sub: EntityId) => Promise<string | undefined>;
	/** Late pre-commit hook called after validation and response preparation, before `onRegistration`. */
	readonly onRegistrationInvalidation?: (sub: EntityId) => Promise<void>;
	/** Persist the accepted client metadata and optional secret for the identified client. */
	readonly onRegistration?: (
		sub: EntityId,
		clientMetadata: Record<string, unknown>,
		clientSecret?: string,
	) => Promise<void>;
}

/** Per-call policy for processing an automatic registration on an attached provider role. */
export type ProcessAutomaticRegistrationOptions = BoundFederationOptions<
	Omit<AutomaticRegistrationProcessingInput, "opEntityId" | "providerMetadataType">
>;

/** Per-call policy and transport evidence for PAR on an attached provider role. */
export type ProcessPushedAuthorizationRequestOptions = BoundFederationOptions<
	Omit<
		PushedAuthorizationProcessingInput,
		"opEntityId" | "providerMetadataType" | "providerMetadata"
	>
> & { readonly providerMetadata?: Readonly<Record<string, unknown>> };

/** Shared OIDC and OAuth provider registration integration for a federation host. */
abstract class ProviderRole implements EntityRole {
	/**
	 * Process PAR with configured replay protection and persist accepted automatic registration
	 * through the host callback.
	 */
	async processPushedAuthorizationRequest(
		request: Request,
		options: ProcessPushedAuthorizationRequestOptions = {},
	): Promise<Result<ProcessedPushedAuthorizationRequest, ClientAttestationError>> {
		if (!this.context) throw new Error("Provider role is not initialized.");
		requireReplayStorage(this.context.storage, "Pushed authorization requests");
		const effectiveOptions = bindFederationOptions(
			this.context,
			this.context.options,
			this.config.options,
			options,
		);
		effectiveOptions.signal ??= request.signal;
		const result = await processPushedAuthorizationRequest(
			request,
			assertNonEmptyTrustAnchors(this.config.trustAnchors ?? this.context.trustAnchors),
			{
				...effectiveOptions,
				opEntityId: this.context.entityId as EntityId,
				providerMetadataType: this.type,
				providerMetadata: options.providerMetadata ?? this.metadata,
				requestObjectTyping:
					options.requestObjectTyping ?? this.config.requestObjectTyping ?? "strict",
				...(this.config.trustMarkRequirements
					? { trustMarkRequirements: cloneData(this.config.trustMarkRequirements) }
					: {}),
				...(this.config.beforeRegistration
					? { beforeRegistration: this.config.beforeRegistration }
					: {}),
			},
		);
		try {
			return await this.persistAutomaticRegistration(result, effectiveOptions, "par");
		} catch {
			return err(
				federationError(FederationErrorCode.ServerError, "PAR registration persistence failed"),
			);
		}
	}

	/** Assess effective protocol metadata with explicitly supplied anchors and options. */
	static assessEntity = assessProtocolEntity;
	/** Assess protocol metadata using configured anchors, host options, and per-call overrides. */
	assessEntity(
		target: string,
		type: ProtocolEntityType,
		options: BoundFederationOptions<
			EntityAssessmentOptions & { trustAnchors?: TrustAnchorSet }
		> = {},
	) {
		return assessRoleEntity(target, type, this.config, this.context, options);
	}

	abstract readonly type: "openid_provider" | "oauth_authorization_server";
	/**
	 * Mutable metadata block copied from constructor input. Hosts compose a detached publication snapshot;
	 * changing this role object after attachment does not automatically update a Leaf or Authority EC.
	 * Validate proposed values with the static publication parser before constructing a new host.
	 */
	public readonly metadata: Record<string, unknown> = {};
	/**
	 * Map populated with the explicit-registration handler during initialization. The host copies these
	 * routes while composing roles; later map changes are not automatically remounted.
	 */
	public readonly routes = new Map<string, (request: Request) => Promise<Response>>();
	private context?: EntityContext;

	/** Detach supplied metadata and retain registration callbacks and dependencies. */
	constructor(public readonly config: OidcProviderRoleConfig) {
		this.metadata = cloneData(config.metadata ?? {});
	}

	/**
	 * Validate composed provider fields and require explicit capability for the installed registration
	 * endpoint.
	 */
	validateMetadata(metadata: Readonly<Record<string, unknown>>, context: EntityContext): void {
		// Federation §12.2 requires both the endpoint and its explicit capability.
		const methods = metadata.client_registration_types_supported;
		if (!Array.isArray(methods) || !methods.every((method) => typeof method === "string"))
			throw new TypeError(
				this.config.registrationPath === false
					? "Expected automatic registration capability"
					: "An installed registration endpoint requires client_registration_types_supported to include explicit",
			);
		if (this.config.registrationPath === false) {
			if (
				!methods.includes("automatic") ||
				methods.includes("explicit") ||
				metadata.federation_registration_endpoint !== undefined
			)
				throw new TypeError("An automatic-only provider cannot advertise explicit registration");
		} else if (!methods.includes("explicit")) {
			throw new TypeError(
				"An installed registration endpoint requires client_registration_types_supported to include explicit",
			);
		}
		assertPublicationMetadata(this.type, metadata, context?.crypto);
		if (
			methods.includes("automatic") ||
			typeof metadata.pushed_authorization_request_endpoint === "string"
		)
			requireReplayStorage(
				context.storage,
				`Provider ${context.entityId} automatic registration or PAR`,
			);
	}

	/** Bind the role to one host and install the explicit registration endpoint when enabled. */
	initialize(context: EntityContext): void {
		assertRoleOwner(this.context, context);
		this.context = context;
		const trustAnchors = assertNonEmptyTrustAnchors(
			this.config.trustAnchors ?? context.trustAnchors,
		);

		if (this.config.registrationPath === false) return;
		const registrationPath = this.config.registrationPath ?? "/registration";
		this.metadata.federation_registration_endpoint = new URL(
			registrationPath,
			context.entityId,
		).toString();

		const handler = createExplicitRegistrationHandler({
			opEntityId: context.entityId as EntityId,
			...(this.config.trustMarkRequirements
				? { trustMarkRequirements: cloneData(this.config.trustMarkRequirements) }
				: {}),
			...(this.config.beforeRegistration
				? { beforeRegistration: this.config.beforeRegistration }
				: {}),
			providerMetadataType: this.type,
			...(this.config.registrationManagement !== undefined
				? { registrationManagement: this.config.registrationManagement }
				: {}),
			crypto: context.crypto,
			trustAnchors,
			...(this.config.registrationResponseTtlSeconds !== undefined
				? { registrationResponseTtlSeconds: this.config.registrationResponseTtlSeconds }
				: {}),
			...(this.config.registrationProtocolAdapter !== undefined
				? { registrationProtocolAdapter: this.config.registrationProtocolAdapter }
				: {}),
			...(this.config.generateClientSecret !== undefined
				? { generateClientSecret: this.config.generateClientSecret }
				: {}),
			...(this.config.onRegistrationInvalidation !== undefined
				? { onRegistrationInvalidation: this.config.onRegistrationInvalidation }
				: {}),
			...(this.config.onRegistration !== undefined
				? { onRegistration: this.config.onRegistration }
				: {}),
			options: bindFederationOptions(context, context.options, this.config.options),
		});

		this.routes.set(registrationPath, handler);
	}

	/**
	 * Validate automatic registration with configured replay protection and persist accepted
	 * metadata through the host callback.
	 */
	async processAutomaticRegistration(
		requestObjectJwt: string,
		options?: ProcessAutomaticRegistrationOptions,
	): Promise<Result<ProcessedAutomaticRegistration, ClientAttestationError>> {
		if (!this.context) {
			throw new Error("Provider role is not initialized.");
		}
		const storage = this.context.storage;
		assertStorageCapabilities(storage, ["replay"], "Automatic registration");
		const trustAnchors = assertNonEmptyTrustAnchors(
			this.config.trustAnchors ?? this.context.trustAnchors,
		);
		const effectiveOptions = bindFederationOptions(
			this.context,
			this.context.options,
			this.config.options,
			options,
		);
		const result = await processAutomaticRegistration(requestObjectJwt, trustAnchors, {
			...effectiveOptions,
			storage,
			...(this.config.trustMarkRequirements
				? { trustMarkRequirements: cloneData(this.config.trustMarkRequirements) }
				: {}),
			...(this.config.beforeRegistration
				? { beforeRegistration: this.config.beforeRegistration }
				: {}),
			opEntityId: this.context.entityId as EntityId,
			providerMetadataType: this.type,
			providerMetadata: options?.providerMetadata ?? this.metadata,
			requestObjectTyping:
				options?.requestObjectTyping ?? this.config.requestObjectTyping ?? "strict",
		});

		return this.persistAutomaticRegistration(result, effectiveOptions, "automatic");
	}
	private async persistAutomaticRegistration<T extends ProcessedAutomaticRegistration>(
		result: Result<T, ClientAttestationError>,
		effectiveOptions: FederationOptions,
		flow: "automatic" | "par",
	): Promise<Result<T, ClientAttestationError>> {
		if (!result.ok) return result;

		const logger = safeLogger(effectiveOptions.logger);
		if (this.config.registrationProtocolAdapter?.validateClientMetadata) {
			let validationResult: Awaited<
				ReturnType<RegistrationProtocolAdapter["validateClientMetadata"]>
			>;
			try {
				const adapter = this.config.registrationProtocolAdapter;
				validationResult = await runAsyncOperation(
					(signal) =>
						adapter.validateClientMetadata(cloneData(result.value.trustChain.resolvedMetadata), {
							flow,
							clientMetadataType: registrationProfile(this.type).clientType,
							signal,
							...(result.value.peerResolvedOpMetadata !== undefined
								? { peerResolvedOpMetadata: cloneData(result.value.peerResolvedOpMetadata) }
								: {}),
						}),
					effectiveOptions,
				);
			} catch (error) {
				logger?.error("RP metadata validation failed in registrationProtocolAdapter");
				throw error;
			}
			if (!validationResult.ok) {
				logger?.warn("RP metadata was rejected by registrationProtocolAdapter");
				return err(
					federationError(FederationErrorCode.InvalidMetadata, validationResult.error.description),
				);
			}
		}

		const current = checkRegistrationAuthentication(result.value, effectiveOptions);
		if (!current.ok) return current;
		if (this.config.onRegistration) {
			// Persist the protocol keys used for §12.1.1.1.2 verification.
			try {
				const onRegistration = this.config.onRegistration;
				await runAsyncOperation(
					() =>
						onRegistration(
							result.value.rpEntityId,
							cloneData({
								...result.value.resolvedRpMetadata,
								jwks: { keys: result.value.protocolKeys.keys },
							}),
						),
					effectiveOptions,
				);
			} catch (error) {
				logger?.error("Automatic Client Registration failed in onRegistration");
				throw error;
			}
		}

		logger?.info("Automatic Client Registration completed");
		return result;
	}

	/**
	 * Dispatch a request to the initialized explicit-registration handler; reject when it is not
	 * mounted.
	 */
	async processExplicitRegistration(request: Request): Promise<Response> {
		const registrationPath = this.config.registrationPath ?? "/registration";
		const handler = registrationPath === false ? undefined : this.routes.get(registrationPath);
		if (!handler) {
			throw new Error("Explicit registration handler is not mounted.");
		}
		return handler(request);
	}
}

/**
 * Provider role for `openid_provider` metadata. Host initialization installs an Explicit Registration
 * endpoint by default. An automatic-only provider can set registrationPath to false. With the endpoint enabled, metadata must declare
 * `client_registration_types_supported` containing `explicit`, including when automatic processing is
 * also used. Automatic registration and PAR processing additionally require a replay store.
 */
export class OidcProviderRole extends ProviderRole {
	/**
	 * Entity Type Identifier `openid_provider`, used to select this role's metadata block and registration
	 * profile.
	 */
	readonly type = "openid_provider";
	/**
	 * Return a parse result for effective protocol metadata. Establish federation trust separately.
	 */
	static parseMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return effectiveRoleSchemas.openid_provider(options).safeParse(metadata);
	}
	/**
	 * Return a parse result for supplied publication fields. A Superior may complete omitted
	 * requirements; establish federation trust separately.
	 */
	static parsePublicationMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return publicationRoleSchemas.openid_provider(options).safeParse(metadata);
	}
}

/**
 * Alias of OidcRelyingPartyRoleConfig. OAuthClientRole selects the OAuth client/authorization-server
 * profile while sharing the client configuration contract; the alias does not introduce different
 * defaults.
 */
export type OAuthClientRoleConfig = OidcRelyingPartyRoleConfig;
/**
 * Client role for `oauth_client` metadata. It discovers a server, prepares signed authorization
 * requests, performs Explicit Client Registration, and prepares PAR requests through the selected OIDC
 * or OAuth profile. Constructors copy metadata; registration and instance assertion signing require
 * host initialization. Assessments and static parsers can be used independently.
 */
export class OAuthClientRole extends ClientRole {
	/**
	 * Entity Type Identifier `oauth_client`, used to select this role's metadata block and registration
	 * profile.
	 */
	readonly type = "oauth_client";
	/**
	 * Return a parse result for effective protocol metadata. Establish federation trust separately.
	 */
	static parseMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return effectiveRoleSchemas.oauth_client(options).safeParse(metadata);
	}
	/**
	 * Return a parse result for supplied publication fields. A Superior may complete omitted
	 * requirements; establish federation trust separately.
	 */
	static parsePublicationMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return publicationRoleSchemas.oauth_client(options).safeParse(metadata);
	}
	/**
	 * Discover a trusted authorization server and create an OAuth-profile automatic-registration
	 * request.
	 */
	automaticallyRegister(
		params: {
			readonly authorizationServerEntityId: string;
			readonly redirect_uri: string;
			readonly scope?: string;
			readonly state?: string;
			readonly nonce?: string;
			readonly requestDelivery?: RequestDelivery;
			readonly requestUri?: string;
		},
		options?: BoundFederationOptions<CreateAuthorizationRequestOptions>,
	): Promise<Result<AutomaticRegistrationResult>> {
		return this.registerAutomatically(
			{ ...params, serverEntityId: params.authorizationServerEntityId },
			options,
		);
	}
}

/**
 * Alias of OidcProviderRoleConfig. The OAuth role uses oauth_client and oauth_authorization_server
 * metadata for its registration processing; both provider classes share the configuration and callback
 * contracts.
 */
export type OAuthAuthorizationServerRoleConfig = OidcProviderRoleConfig;
/**
 * Provider role for `oauth_authorization_server` metadata. Host initialization installs an Explicit
 * Registration endpoint by default. An automatic-only provider can set registrationPath to false. With the endpoint enabled, metadata must declare
 * `client_registration_types_supported` containing `explicit`, including when automatic processing is
 * also used. Automatic registration and PAR processing additionally require a replay store.
 */
export class OAuthAuthorizationServerRole extends ProviderRole {
	/**
	 * Entity Type Identifier `oauth_authorization_server`, used to select this role's metadata block and
	 * registration profile.
	 */
	readonly type = "oauth_authorization_server";
	/**
	 * Return a parse result for effective protocol metadata. Establish federation trust separately.
	 */
	static parseMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return effectiveRoleSchemas.oauth_authorization_server(options).safeParse(metadata);
	}
	/**
	 * Return a parse result for supplied publication fields. A Superior may complete omitted
	 * requirements; establish federation trust separately.
	 */
	static parsePublicationMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return publicationRoleSchemas.oauth_authorization_server(options).safeParse(metadata);
	}
}

/**
 * Resource metadata, optional protocol keys, and trust defaults. Supplied jwks replaces metadata.jwks
 * in the copied role block. This role publishes metadata and assesses entities; it does not install a
 * protected-resource API or process access tokens.
 */
export interface OAuthResourceRoleConfig {
	readonly trustAnchors?: TrustAnchorSet;
	readonly options?: BoundFederationOptions;
	readonly metadata?: Record<string, unknown>;
	readonly jwks?: JWKSet;
}

/**
 * Publish `oauth_resource` metadata and assess other protocol entities. This role has no
 * token-validation, authorization-enforcement, or resource HTTP handler. Construction copies metadata
 * and any separately supplied protocol JWKS; the latter overrides `metadata.jwks`.
 */
export class OAuthResourceRole implements EntityRole {
	/** Assess effective protocol metadata with explicitly supplied anchors and options. */
	static assessEntity = assessProtocolEntity;
	/** Assess protocol metadata using configured anchors, host options, and per-call overrides. */
	assessEntity(
		target: string,
		type: ProtocolEntityType,
		options: BoundFederationOptions<
			EntityAssessmentOptions & { trustAnchors?: TrustAnchorSet }
		> = {},
	) {
		return assessRoleEntity(target, type, this.config, this.context, options);
	}

	/**
	 * Return a parse result for effective protocol metadata. Establish federation trust separately.
	 */
	static parseMetadata(
		metadata: unknown,
		options: MetadataValidationOptions & { profile?: "federation" | "rfc9728" } = {},
	) {
		return (
			options.profile === "rfc9728"
				? withMetadataJwkUse(OAuthResourceDocumentMetadataSchema, options)
				: effectiveRoleSchemas.oauth_resource(options)
		).safeParse(metadata);
	}
	/**
	 * Return a parse result for supplied publication fields. A Superior may complete omitted
	 * requirements; establish federation trust separately.
	 */
	static parsePublicationMetadata(metadata: unknown, options?: MetadataValidationOptions) {
		return publicationRoleSchemas.oauth_resource(options).safeParse(metadata);
	}
	/**
	 * Validate composed resource publication metadata without requiring fields completed by a
	 * Superior.
	 */
	validateMetadata(metadata: Readonly<Record<string, unknown>>, context?: EntityContext): void {
		assertPublicationMetadata(this.type, metadata, context?.crypto);
	}

	/**
	 * Entity Type Identifier `oauth_resource`, used to select this role's metadata block and registration
	 * profile.
	 */
	public readonly type = "oauth_resource";
	/**
	 * Mutable metadata block copied from constructor input. Hosts compose a detached publication snapshot;
	 * changing this role object after attachment does not automatically update a Leaf or Authority EC.
	 * Validate proposed values with the static publication parser before constructing a new host.
	 */
	public readonly metadata: Record<string, unknown> = {};
	/**
	 * Empty route map supplied to satisfy the host composition contract. This resource role installs no
	 * protocol endpoint by itself.
	 */
	public readonly routes = new Map<string, (request: Request) => Promise<Response>>();

	/**
	 * Detach supplied resource metadata and optional protocol keys before host composition.
	 */
	constructor(public readonly config: OAuthResourceRoleConfig) {
		this.metadata = cloneData(config.metadata ?? {});
		if (config.jwks) {
			this.metadata.jwks = cloneData(config.jwks);
		}
	}

	private context?: EntityContext;
	/** Attach this resource role to one host identity; cross-host reuse throws. */
	initialize(context: EntityContext): void {
		assertRoleOwner(this.context, context);
		this.context = context;
	}
}

function assertRoleOwner(current: EntityContext | undefined, context: EntityContext): void {
	if (current && current !== context)
		throw new Error("Create a separate OIDC/OAuth role instance for each host");
}

/** Per-call settings override role settings, which override attached-host settings. */
function assessRoleEntity(
	target: string,
	type: ProtocolEntityType,
	config: { readonly trustAnchors?: TrustAnchorSet; readonly options?: BoundFederationOptions },
	context: EntityContext | undefined,
	options: BoundFederationOptions<EntityAssessmentOptions> & { trustAnchors?: TrustAnchorSet },
) {
	if (!context) throw new Error("Role has not been initialized");
	return assessProtocolEntity(
		target,
		type,
		options.trustAnchors ?? config.trustAnchors ?? context?.trustAnchors ?? new Map(),
		bindFederationOptions(context, context.options, config.options, options),
	);
}

async function assessProtocolEntity(
	target: string,
	type: ProtocolEntityType,
	anchors: TrustAnchorSet,
	options: EntityAssessmentOptions,
) {
	const assessed = await assessEntity(
		entityId(target),
		anchors,
		options.mode === "resolver"
			? options
			: { ...options, ...protocolDiscoveryOptions(type, target, options) },
	);
	if (!assessed.ok) return assessed;
	const metadata = effectiveMetadata(type, assessed.value.resolvedMetadata[type], target, options);
	return metadata.ok ? assessed : metadata;
}

function protocolDiscoveryOptions(
	type: ProtocolEntityType,
	target: string,
	options: FederationOptions,
): FederationOptions {
	return {
		...options,
		chainSelection: (chains) => {
			// Accreditation issuers need not implement the subject's application protocol (§17.5).
			const eligible = chains.filter(
				(chain) =>
					chain.entityId !== target ||
					effectiveMetadata(type, chain.resolvedMetadata[type], target, options).ok,
			);
			if (!eligible.length) throw new Error("No chain supplies valid protocol metadata");
			return (options.chainSelection ?? shortestChain)(eligible);
		},
	};
}
