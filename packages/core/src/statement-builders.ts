/** Stable builders for normal Entity Configuration and Subordinate Statement payloads. */

// biome-ignore assist/source/organizeImports: Preserve dependency evaluation order.
import type { JwsAlgorithmRegistry } from "@oidfed/crypto";
import { federationSigningOptions } from "./crypto-context.js";
import { cloneData } from "./data-copy.js";

import type { KeyringEntry } from "@oidfed/crypto";
import { isJsonData, isObject } from "./callbacks.js";
import {
	DEFAULT_ENTITY_STATEMENT_TTL_SECONDS,
	InternalErrorCode,
	JwtTyp,
	PolicyOperator,
	STANDARD_ENTITY_STATEMENT_CLAIMS,
} from "./constants.js";
import { err, type FederationError, federationError, ok, type Result } from "./errors.js";
import { signEntityStatement } from "./jose/sign.js";
import { preparePublicJwkSet } from "./jwks/public-material.js";
import { type MetadataPolicyOptions, validateMetadataPolicy } from "./metadata-policy/index.js";
import { findInvalidMetadataNullPaths } from "./metadata-values.js";
import { validatePublishedMetadata } from "./roles.js";
import type { TrustChainConstraints } from "./schemas/constraints.js";
import {
	type EntityConfigurationPayload,
	EntityConfigurationSchema,
	type SubordinateStatementPayload,
	SubordinateStatementSchema,
} from "./schemas/entity-statement.js";
import { type JWKSet, validatePublishedMetadataKeys } from "./schemas/jwk.js";
import type { FederationMetadataPolicy } from "./schemas/metadata-policy.js";
import type { TrustMarkOwner, TrustMarkRef } from "./schemas/trust-mark.js";
import { assertPositiveTtlSeconds } from "./ttl.js";
import { type Clock, type EntityId, entityId, nowSeconds } from "./types.js";

/** Distinguishes a self-issued Entity Configuration from a Subordinate Statement. */
export type EntityStatementKind = "entity-configuration" | "subordinate-statement";

/** Statement kind, identity, time, and understood-critical-claim settings for claim validation. */
export interface ValidateEntityStatementClaimsOptions {
	readonly kind: EntityStatementKind;
}

/** Metadata claims supplied when building an Entity Statement. */
export type EntityStatementMetadata = Readonly<Record<string, Readonly<Record<string, unknown>>>>;

interface StatementTimeOptions {
	readonly algorithmRegistry?: JwsAlgorithmRegistry | undefined;
	readonly clock?: Clock;
	readonly issuedAt?: number;
	readonly ttlSeconds?: number;
}

/** Additional Entity Statement claims and critical-claim declarations. */
export interface EntityStatementExtensions {
	/** Custom top-level claims; standard Entity Statement claims cannot be overridden. */
	readonly additionalClaims?: Readonly<Record<string, unknown>> | undefined;
	/** Extension claims recipients MUST understand and process (Federation §13.4). */
	readonly crit?: readonly string[] | undefined;
}

/** Validate and detach publication extensions. Throws before retaining or signing invalid data. */
export function prepareEntityStatementExtensions(
	options: EntityStatementExtensions,
): EntityStatementExtensions {
	let additionalClaims: Record<string, unknown> | undefined;
	if (options.additionalClaims !== undefined) {
		if (!isObject(options.additionalClaims) || !isJsonData(options.additionalClaims))
			throw new TypeError("Additional claims must be JSON object data");
		additionalClaims = cloneData(options.additionalClaims);
		if (!isJsonData(additionalClaims))
			throw new TypeError("Additional claims must be JSON object data");
		for (const name of Object.keys(additionalClaims)) {
			if (STANDARD_ENTITY_STATEMENT_CLAIMS.has(name))
				throw new TypeError(`Additional claim '${name}' is reserved`);
		}
	}
	const crit = options.crit === undefined ? undefined : cloneData(options.crit);
	const errors: string[] = [];
	validateCrit({ ...additionalClaims, ...(crit !== undefined ? { crit } : {}) }, errors);
	if (errors.length > 0) throw new TypeError(errors.join("; "));
	return {
		...(additionalClaims !== undefined ? { additionalClaims } : {}),
		...(crit !== undefined ? { crit } : {}),
	};
}

/** Identity, keys, metadata, and timing inputs for building an Entity Configuration payload. */
export interface BuildEntityConfigurationPayloadOptions
	extends StatementTimeOptions,
		EntityStatementExtensions {
	readonly entityId: EntityId | string;
	readonly jwks: JWKSet;
	readonly metadata: EntityStatementMetadata;
	readonly authorityHints?: readonly (EntityId | string)[];
	readonly trustAnchorHints?: readonly (EntityId | string)[];
	readonly trustMarks?: readonly TrustMarkRef[];
	readonly trustMarkIssuers?: Readonly<Record<string, readonly (EntityId | string)[]>>;
	readonly trustMarkOwners?: Readonly<Record<string, TrustMarkOwner>>;
}

/**
 * Superior and subordinate identities, keys, policy, and timing inputs for a Subordinate Statement
 * payload.
 */
export interface BuildSubordinateStatementPayloadOptions
	extends StatementTimeOptions,
		EntityStatementExtensions {
	readonly issuer: EntityId | string;
	readonly subject: EntityId | string;
	readonly jwks: JWKSet;
	readonly metadata?: EntityStatementMetadata;
	readonly metadataPolicy?: FederationMetadataPolicy | Readonly<Record<string, unknown>>;
	readonly constraints?: TrustChainConstraints;
	readonly sourceEndpoint?: string;
	readonly metadataPolicyCrit?: readonly string[];
}

/** Payload and signing options for a self-issued Entity Configuration. */
export interface SignEntityConfigurationOptions
	extends Omit<BuildEntityConfigurationPayloadOptions, "jwks"> {
	readonly signer: KeyringEntry;
	/** Maximum encoded size of the signed statement. */
	readonly maxCompactBytes?: number;
	readonly allowedFederationAlgorithms?: readonly string[] | undefined;
	readonly allowedAlgorithmsForArtifact?: import("./types.js").FederationOptions["allowedAlgorithmsForArtifact"];
	readonly alg?: string;
}

/** Payload and signing options for a Superior's Subordinate Statement. */
export interface SignSubordinateStatementOptions extends BuildSubordinateStatementPayloadOptions {
	readonly signer: KeyringEntry;
	/** Maximum encoded size of the signed statement. */
	readonly maxCompactBytes?: number;
	readonly allowedFederationAlgorithms?: readonly string[] | undefined;
	readonly allowedAlgorithmsForArtifact?: import("./types.js").FederationOptions["allowedAlgorithmsForArtifact"];
	readonly alg?: string;
}

const STANDARD_METADATA_POLICY_OPERATORS: ReadonlySet<string> = new Set(
	Object.values(PolicyOperator),
);

const EC_ONLY_CLAIMS = [
	"authority_hints",
	"trust_anchor_hints",
	"trust_marks",
	"trust_mark_issuers",
	"trust_mark_owners",
] as const;

const SS_ONLY_CLAIMS = [
	"constraints",
	"metadata_policy",
	"metadata_policy_crit",
	"source_endpoint",
] as const;

const NORMAL_STATEMENT_FORBIDDEN_CLAIMS = ["aud", "trust_anchor"] as const;

/**
 * Build a normal Entity Configuration payload and validate its publication claims.
 * Invalid identifiers, keys, lifetimes, metadata, or extensions throw before signing.
 */
export function buildEntityConfigurationPayload(
	options: BuildEntityConfigurationPayloadOptions,
): EntityConfigurationPayload {
	const eid = entityId(String(options.entityId));
	const { iat, exp } = resolveStatementTime(options);
	const extensions = prepareEntityStatementExtensions(options);
	const payload: Record<string, unknown> = {
		...extensions.additionalClaims,
		...(extensions.crit !== undefined ? { crit: extensions.crit } : {}),
		iss: eid,
		sub: eid,
		iat,
		exp,
		jwks: copyPublicJwkSet(options.jwks, options.algorithmRegistry),
		metadata: options.metadata,
	};

	const authorityHints = copyEntityIdArray(options.authorityHints, "authority_hints");
	if (authorityHints) payload.authority_hints = authorityHints;

	const trustAnchorHints = copyEntityIdArray(options.trustAnchorHints, "trust_anchor_hints");
	if (trustAnchorHints) payload.trust_anchor_hints = trustAnchorHints;

	if (options.trustMarks && options.trustMarks.length > 0) {
		payload.trust_marks = [...options.trustMarks];
	}
	if (options.trustMarkIssuers) {
		payload.trust_mark_issuers = copyTrustMarkIssuers(options.trustMarkIssuers);
	}
	if (options.trustMarkOwners) {
		payload.trust_mark_owners = { ...options.trustMarkOwners };
	}

	assertValidEntityStatementClaims(payload, "entity-configuration", options.algorithmRegistry);
	return payload as EntityConfigurationPayload;
}

/** Build and validate an Entity Configuration before signing it with the supplied signer. */
export async function signEntityConfiguration(
	options: SignEntityConfigurationOptions,
): Promise<string> {
	const payload = buildEntityConfigurationPayload({
		...options,
		jwks: options.signer.publishedJwks,
	});
	return signEntityStatement(payload as Record<string, unknown>, options.signer, {
		typ: JwtTyp.EntityStatement,
		...federationSigningOptions(options, "entity-configuration"),
		...(options.alg ? { alg: options.alg } : {}),
	});
}

/** Build a Subordinate Statement payload and reject invalid publication claims before signing. */
export function buildSubordinateStatementPayload(
	options: BuildSubordinateStatementPayloadOptions,
): SubordinateStatementPayload {
	const issuer = entityId(String(options.issuer));
	const subject = entityId(String(options.subject));
	const { iat, exp } = resolveStatementTime(options);
	const extensions = prepareEntityStatementExtensions(options);
	const payload: Record<string, unknown> = {
		...extensions.additionalClaims,
		...(extensions.crit !== undefined ? { crit: extensions.crit } : {}),
		iss: issuer,
		sub: subject,
		iat,
		exp,
		jwks: copyPublicJwkSet(options.jwks, options.algorithmRegistry),
	};

	if (options.metadata !== undefined) payload.metadata = options.metadata;
	if (options.metadataPolicy !== undefined) payload.metadata_policy = options.metadataPolicy;
	if (options.constraints !== undefined) payload.constraints = options.constraints;
	if (options.sourceEndpoint !== undefined) payload.source_endpoint = options.sourceEndpoint;
	if (options.metadataPolicyCrit && options.metadataPolicyCrit.length > 0) {
		payload.metadata_policy_crit = [...options.metadataPolicyCrit];
	}

	assertValidEntityStatementClaims(payload, "subordinate-statement", options.algorithmRegistry);
	return payload as SubordinateStatementPayload;
}

/** Build and validate a Subordinate Statement before signing it with the supplied signer. */
export async function signSubordinateStatement(
	options: SignSubordinateStatementOptions,
): Promise<string> {
	const payload = buildSubordinateStatementPayload(options);
	return signEntityStatement(payload as Record<string, unknown>, options.signer, {
		typ: JwtTyp.EntityStatement,
		...federationSigningOptions(options, "subordinate-statement"),
		...(options.alg ? { alg: options.alg } : {}),
	});
}

/**
 * Validate normal Entity Statement claim shape for the declared statement kind.
 * This does not verify a signature or establish a trust chain.
 */
export function validateEntityStatementClaims(
	payload: Readonly<Record<string, unknown>>,
	options: ValidateEntityStatementClaimsOptions,
): Result<void, FederationError> {
	const errors: string[] = [];
	const schema =
		options.kind === "entity-configuration"
			? EntityConfigurationSchema
			: SubordinateStatementSchema;
	const schemaResult = schema.safeParse(payload);
	if (!schemaResult.success) {
		for (const issue of schemaResult.error.issues) {
			const path = issue.path.length > 0 ? issue.path.map(String).join(".") : "payload";
			errors.push(`${path}: ${issue.message}`);
		}
	}

	if (options.kind === "entity-configuration") {
		forbidClaims(payload, SS_ONLY_CLAIMS, errors, "Entity Configuration");
	} else {
		forbidClaims(payload, EC_ONLY_CLAIMS, errors, "Subordinate Statement");
	}
	forbidClaims(payload, NORMAL_STATEMENT_FORBIDDEN_CLAIMS, errors, "normal Entity Statement");

	validateCrit(payload, errors);
	validateMetadataPolicyCrit(payload, errors);
	validateMetadataPolicyShape(payload, errors);
	validateMetadataValues(payload.metadata, errors);
	validateTrustMarkIssuers(payload.trust_mark_issuers, errors);

	if (errors.length > 0) {
		return err(
			federationError(
				InternalErrorCode.TrustChainInvalid,
				`Invalid Entity Statement claims: ${errors.join("; ")}`,
			),
		);
	}

	return ok(undefined);
}

/** Validate supplied publication claims without inventing required issuer, key, or time claims. */
export function validateSubordinateStatementPublicationClaims(
	payload: Readonly<Record<string, unknown>>,
	options?: MetadataPolicyOptions,
): Result<void, FederationError> {
	const errors: string[] = [];
	forbidClaims(payload, EC_ONLY_CLAIMS, errors, "Subordinate Statement");
	forbidClaims(payload, NORMAL_STATEMENT_FORBIDDEN_CLAIMS, errors, "normal Entity Statement");
	for (const name of [
		"metadata",
		"metadata_policy",
		"constraints",
		"source_endpoint",
		"crit",
		"metadata_policy_crit",
	] as const) {
		if (!Object.hasOwn(payload, name)) continue;
		const parsed = SubordinateStatementSchema.shape[name].safeParse(payload[name]);
		if (!parsed.success) errors.push(`${name}: ${parsed.error.message}`);
	}
	validateCrit(payload, errors);
	validateMetadataPolicyCrit(payload, errors);
	validateMetadataPolicyShape(payload, errors, options);
	validateMetadataValues(payload.metadata, errors);
	return errors.length
		? err(
				federationError(
					InternalErrorCode.TrustChainInvalid,
					`Invalid Subordinate Statement claims: ${errors.join("; ")}`,
				),
			)
		: ok(undefined);
}

function assertValidEntityStatementClaims(
	payload: Readonly<Record<string, unknown>>,
	kind: EntityStatementKind,
	registry?: JwsAlgorithmRegistry,
): void {
	const result = validateEntityStatementClaims(payload, { kind });
	if (!result.ok) {
		throw new Error(result.error.description);
	}
	// Publication uses supported key types; generic claim validation also serves
	// received statements and keeps RFC 7517 §5's open key-type space.
	if (payload.metadata !== undefined)
		validatePublishedMetadata(
			payload.metadata as Record<string, unknown>,
			payload.sub as string,
			registry,
		);
	if (payload.trust_mark_owners !== undefined)
		validatePublishedMetadataKeys(payload.trust_mark_owners as Record<string, unknown>, registry);
}

function copyPublicJwkSet(jwks: JWKSet, registry?: JwsAlgorithmRegistry): JWKSet {
	const prepared = preparePublicJwkSet(jwks, registry);
	if (!prepared.ok) throw new Error(prepared.error.description);
	return prepared.value;
}

function resolveStatementTime(options: StatementTimeOptions): { iat: number; exp: number } {
	const iat = options.issuedAt ?? nowSeconds(options.clock);
	const ttlSeconds = options.ttlSeconds ?? DEFAULT_ENTITY_STATEMENT_TTL_SECONDS;
	if (!Number.isFinite(iat)) {
		throw new TypeError("issuedAt must be a finite NumericDate");
	}
	assertPositiveTtlSeconds(ttlSeconds, "ttlSeconds", "safe-integer");
	const exp = iat + ttlSeconds;
	if (!Number.isFinite(exp) || exp <= iat) {
		throw new TypeError("expiration must be after issued-at");
	}
	return { iat, exp };
}

function copyEntityIdArray(
	values: readonly (EntityId | string)[] | undefined,
	field: string,
): string[] | undefined {
	if (values === undefined) return undefined;
	if (values.length === 0) {
		throw new TypeError(`${field} must not be empty`);
	}
	return values.map((value) => entityId(String(value)));
}

function copyTrustMarkIssuers(
	issuers: Readonly<Record<string, readonly (EntityId | string)[]>>,
): Record<string, string[]> {
	return Object.fromEntries(
		Object.entries(issuers).map(([type, values]) => [
			type,
			values.map((value) => entityId(String(value))),
		]),
	);
}

function forbidClaims(
	payload: Readonly<Record<string, unknown>>,
	claims: readonly string[],
	errors: string[],
	kind: string,
) {
	for (const claim of claims) {
		if (payload[claim] !== undefined) {
			errors.push(`${kind} cannot contain '${claim}'`);
		}
	}
}

function validateCrit(payload: Readonly<Record<string, unknown>>, errors: string[]) {
	if (payload.crit === undefined) return;
	const crit = payload.crit;
	if (!Array.isArray(crit)) {
		errors.push("crit must be an array of strings");
		return;
	}
	if (crit.length === 0) {
		errors.push("crit must not be empty");
		return;
	}
	const seen = new Set<string>();
	for (const claim of crit) {
		if (typeof claim !== "string") {
			errors.push("crit entries must be strings");
			continue;
		}
		if (seen.has(claim)) {
			errors.push(`crit contains duplicate claim '${claim}'`);
			continue;
		}
		seen.add(claim);
		if (STANDARD_ENTITY_STATEMENT_CLAIMS.has(claim)) {
			errors.push(`crit cannot list standard Entity Statement claim '${claim}'`);
			continue;
		}
		if (!Object.hasOwn(payload, claim) || payload[claim] === undefined) {
			errors.push(`crit references missing claim '${claim}'`);
		}
	}
}

function validateMetadataPolicyCrit(payload: Readonly<Record<string, unknown>>, errors: string[]) {
	if (payload.metadata_policy_crit === undefined) return;
	const crit = payload.metadata_policy_crit;
	if (!Array.isArray(crit)) {
		errors.push("metadata_policy_crit must be an array of strings");
		return;
	}
	if (crit.length === 0) {
		errors.push("metadata_policy_crit must not be empty");
		return;
	}
	const seen = new Set<string>();
	for (const operator of crit) {
		if (typeof operator !== "string") {
			errors.push("metadata_policy_crit entries must be strings");
			continue;
		}
		if (seen.has(operator)) {
			errors.push(`metadata_policy_crit contains duplicate operator '${operator}'`);
			continue;
		}
		seen.add(operator);
		if (STANDARD_METADATA_POLICY_OPERATORS.has(operator)) {
			errors.push(`metadata_policy_crit cannot list standard operator '${operator}'`);
		}
	}
}

function validateMetadataPolicyShape(
	payload: Readonly<Record<string, unknown>>,
	errors: string[],
	options?: MetadataPolicyOptions,
) {
	if (payload.metadata_policy === undefined) return;
	const valid = validateMetadataPolicy(payload.metadata_policy, options);
	if (!valid.ok) errors.push(valid.error.description);
}

function validateMetadataValues(value: unknown, errors: string[]) {
	if (value === undefined) return;
	if (!isJsonObject(value)) {
		errors.push("metadata must be a JSON object");
		return;
	}
	for (const [key, child] of Object.entries(value)) {
		if (child !== null && !Array.isArray(child) && !isJsonObject(child)) {
			errors.push(`metadata.${key} must be a JSON object`);
		}
	}
	for (const path of findInvalidMetadataNullPaths(value)) {
		errors.push(`metadata.${path.join(".")} must not be null`);
	}
}

function validateTrustMarkIssuers(value: unknown, errors: string[]) {
	if (value === undefined) return;
	if (!isJsonObject(value)) {
		errors.push("trust_mark_issuers must be a JSON object");
		return;
	}
	for (const [trustMarkType, issuers] of Object.entries(value)) {
		if (!Array.isArray(issuers)) {
			errors.push(`trust_mark_issuers.${trustMarkType} must be an array`);
			continue;
		}
		for (const issuer of issuers) {
			if (typeof issuer !== "string") {
				errors.push(`trust_mark_issuers.${trustMarkType} entries must be strings`);
			} else {
				try {
					entityId(issuer);
				} catch {
					errors.push(`trust_mark_issuers.${trustMarkType} entries must be Entity Identifiers`);
				}
			}
		}
	}
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
	return !!value && typeof value === "object" && !Array.isArray(value);
}
