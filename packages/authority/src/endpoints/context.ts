/** Shared handler context: signing keys, stores, and configuration for all endpoints. */

import type {
	CryptoContext,
	EndpointAuthentication,
	EntityId,
	EntityRole,
	EntityStatementExtensions,
	EntityStatementMetadata,
	FederationEntityMetadata,
	FederationOptions,
	FederationStorage,
	JWKSet,
	SubordinateRecord,
	TrustAnchorSet,
	TrustMarkIssuerConfig,
	TrustMarkOwner,
	TrustMarkRef,
} from "@oidfed/core";

/** Resolves public Federation Entity Keys for authenticated authority endpoint clients. */
export interface AuthorityClientKeyProvider {
	/**
	 * Return the trusted public Federation Entity Keys for this client’s exact Entity Identifier,
	 * or undefined when its keys are unknown.
	 */
	getClientFederationJwks(entityId: EntityId): Promise<JWKSet | undefined>;
}

export interface HandlerContext extends EntityStatementExtensions {
	/** Anchor role is independent of having Superiors. */
	readonly isTrustAnchor?: boolean;
	trustMarkDefaults?: TrustMarkIssuerConfig["trustMarkDefaults"];
	trustMarkStatusPolicy?: TrustMarkIssuerConfig["trustMarkStatusPolicy"];
	trustMarkRequestExtensions?: TrustMarkIssuerConfig["trustMarkRequestExtensions"];
	endpointAuthentication?: EndpointAuthentication;
	readonly trustMarkIssuer?: Omit<TrustMarkIssuerConfig, "storage">;
	readonly roles?: readonly EntityRole[];
	/** The entity identifier (URL) for this authority. */
	readonly entityId: EntityId;
	/** Superior authorities this entity is subordinate to. */
	readonly authorityHints?: readonly [EntityId, ...EntityId[]];
	/** Preferred trust anchors this entity hints to resolvers in its Entity Configuration. */
	readonly trustAnchorHints?: readonly [EntityId, ...EntityId[]];
	/** Federation-only signing key provider and lifecycle manager. */
	readonly crypto: CryptoContext;
	/** Unified persistence adapter for all non-key authority state. */
	readonly storage: FederationStorage & {
		readonly subordinate: import("@oidfed/core").SubordinateReadStore;
	};
	/** Resolves remote client Federation Entity Keys for private_key_jwt endpoint auth. */
	readonly clientKeyProvider: AuthorityClientKeyProvider;
	/** Metadata published in this authority's Entity Configuration. */
	readonly metadata: EntityStatementMetadata & {
		readonly federation_entity: FederationEntityMetadata;
	};
	/** Trust marks this authority claims about itself. */
	readonly trustMarks?: ReadonlyArray<TrustMarkRef>;
	/** Mapping of trust mark type → authorized issuer entity IDs. */
	readonly trustMarkIssuers?: Record<string, string[]>;
	/** Mapping of trust mark type → owner declaration. */
	readonly trustMarkOwners?: Record<string, TrustMarkOwner>;
	/** Pre-signed trust mark delegation JWTs, keyed by trust mark type. */
	readonly trustMarkDelegations?: Record<string, string>;
	/** Trust anchors for trust chain resolution. */
	readonly trustAnchors?: TrustAnchorSet;
	/** Federation-wide options (httpClient, clock, etc.). */
	readonly options: FederationOptions;
	/** TTL in seconds for the Entity Configuration JWT. */
	readonly entityConfigurationTtlSeconds?: number;
	/** TTL in seconds for subordinate statement JWTs. */
	readonly subordinateStatementTtlSeconds?: number;
	/** Override the lifetime for newly signed statements about this record. */
	readonly subordinateLifetime?: (record: Readonly<SubordinateRecord>) => number | undefined;
	/** Load evidence from the active approved publication for this record. */
	readonly loadSubordinateStatement?: (
		record: Readonly<SubordinateRecord>,
		signal: AbortSignal,
	) => string | undefined | Promise<string | undefined>;
	/** Optional lifetime of a signed subordinate events response. */
	readonly subordinateEventsTtlSeconds?: number;
	/** TTL in seconds for issued trust mark JWTs. */
	readonly trustMarkTtlSeconds?: number;
	/** Anonymous HTTP callers use cached assessments unless explicitly disabled. */
	readonly requireAuthForFreshResolution?: boolean;
}
