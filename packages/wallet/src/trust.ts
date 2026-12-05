/** Wallet participant trust, supplied evidence, protocol keys, and shared operation limits. */

import {
	composeFederationStorage,
	createTrustChainOperation,
	DEFAULT_MAX_CHAIN_LENGTH,
	DEFAULT_MAX_RESPONSE_BYTES,
	decodeEntityStatement,
	entityId,
	err,
	FederationErrorCode,
	type FederationOptions,
	InternalErrorCode,
	isProtocolSignerPublished,
	type JWKSet,
	JWKSetSchema,
	MemoryFederationStorage,
	nowSeconds,
	ok,
	type ParsedEntityStatement,
	type PreparedTrustChain,
	prepareTrustChainValidation,
	type Result,
	resolveEntityKeys,
	resolveTrustChains,
	safeLogger,
	selectTrustChain,
	type TrustAnchorSet,
	type ValidatedTrustChain,
	validateTrustChain,
	withMetadataJwkUse,
} from "@oidfed/core";
import type { KeyringEntry } from "@oidfed/crypto";
import {
	credentialIssuerMetadataFor,
	effectiveRoleSchemas,
	type WalletRoleType,
} from "./metadata.js";

/**
 * Shared federation, supplied-evidence, and offline settings for wallet operations. Static discovery
 * and verification receive an explicit anchor argument; instance methods resolve anchor defaults
 * separately. Wallet operations share a fetch budget across discovery, candidate validation, AS
 * discovery, and protocol-key retrieval. A supplied chain remains untrusted until validation succeeds.
 */
export interface WalletTrustOptions extends FederationOptions {
	/** Local anchor configuration for signed-object creation and role defaults. */
	readonly trustAnchors?: TrustAnchorSet;
	/** Preconstructed statements for the target; untrusted until validation succeeds. */
	readonly trustChain?: readonly string[];
	/** Additional supplied chains, keyed by their subjects, for offline integrations. */
	readonly entityChains?: ReadonlyMap<string, readonly string[]>;
	/** Block library network calls. Multi-hop chains also need intermediate ECs in entityConfigurations or a preloaded cache. */
	readonly offline?: boolean;
	readonly trustMarkIssuerKeys?: ReadonlyMap<string, JWKSet>;
}

/**
 * Validated participant identifier, effective role metadata, and its supporting chain. readonly
 * declarations constrain assignments in TypeScript; they do not freeze the returned nested metadata or
 * chain. A declared object of this type is not proof that validation ran.
 */
export interface TrustedWalletEntity {
	readonly entityId: string;
	readonly metadata: Readonly<Record<string, unknown>>;
	readonly trustChain: ValidatedTrustChain;
}

export function failure(description: string): Result<never> {
	return err({ code: FederationErrorCode.InvalidRequest, description });
}

/** Keep one fetch budget across discovery, external AS discovery, and protocol-key lookups. */
export function operationOptions<T extends WalletTrustOptions>(options: T): Result<T> {
	if (options.httpClient && operationStates.has(options.httpClient)) return ok(options);
	const operation = createTrustChainOperation(options);
	if (!operation.ok) return operation;
	const client = operation.value.options.httpClient;
	if (!client) return failure("Missing operation transport");
	let storage = options.storage;
	if (!storage?.capabilities.includes("cache")) {
		const cache = new MemoryFederationStorage({
			namespace: storage?.namespace ?? "wallet-operation",
			capabilities: ["cache"],
			...(options.clock ? { clock: options.clock } : {}),
		});
		storage = storage ? composeFederationStorage({ base: storage, cache }) : cache;
	}
	const scoped = {
		...options,
		storage,
		httpClient: async (input: string | URL | Request, init?: RequestInit) => {
			if (options.offline) {
				safeLogger(options.logger)?.warn(
					"Supply the missing federation evidence or protocol keys for offline trust evaluation",
				);
			}
			return client(input, init);
		},
	};
	operationStates.set(scoped.httpClient, {
		exhausted: operation.value.exhausted,
		explicitTransport: typeof options.httpClient === "function",
	});
	return ok(scoped);
}

// Options are copied for nested discoveries; the shared transport retains its budget identity.
const operationStates = new WeakMap<
	object,
	{ exhausted: () => boolean; explicitTransport: boolean }
>();

/** The budget wrapper also exists when discovery defaults to fetch. Status retrieval needs host policy. */
export function hasExplicitTransport(options: WalletTrustOptions): boolean {
	return (
		!!options.httpClient && (operationStates.get(options.httpClient)?.explicitTransport ?? true)
	);
}

/** Partial discovery must never turn a shared resource limit into success. */
export function operationExhausted(options: WalletTrustOptions): boolean {
	return (
		options.signal?.aborted === true ||
		(options.httpClient ? (operationStates.get(options.httpClient)?.exhausted() ?? false) : false)
	);
}

interface ChainCandidate {
	readonly statements: readonly string[];
	readonly entityConfigurations: FederationOptions["entityConfigurations"];
}

interface ChainCandidates {
	readonly chains: readonly ChainCandidate[];
	readonly incomplete: boolean;
	readonly source: "supplied" | "hint" | "embedded" | "discovery";
}

/** Internal policy for evidence carried by the artifact being verified. */
type EmbeddedChainPolicy = "hint" | "required-when-present";

interface EmbeddedChainEvidence {
	readonly chain?: readonly string[] | undefined;
	readonly policy?: EmbeddedChainPolicy | undefined;
}

function chainLimitFailure(chain: readonly string[], options: WalletTrustOptions) {
	const maxLength = options.maxChainLength ?? DEFAULT_MAX_CHAIN_LENGTH;
	if (!Number.isSafeInteger(maxLength) || maxLength <= 0 || chain.length > maxLength)
		return "Invalid or exceeded maxChainLength";
	if (
		!chain.length ||
		chain.length > (options.maxChainDepth ?? 8) + 2 ||
		chain.reduce((total, jwt) => total + jwt.length, 0) >
			(options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES)
	)
		return "chain exceeds configured limits";
	return undefined;
}

/** Collect supplied or discovered target chains without treating them as validated evidence. */
export async function candidates(
	id: string,
	anchors: TrustAnchorSet,
	options: WalletTrustOptions,
): Promise<Result<ChainCandidates>> {
	try {
		entityId(id);
	} catch {
		return failure("Invalid federation entity identifier");
	}
	if (!anchors.size) return failure("Pinned trust anchors are required");
	if (options.signal?.aborted) return failure("Operation cancelled");
	const supplied = options.trustChain ?? options.entityChains?.get(id);
	if (supplied) {
		const limit = chainLimitFailure(supplied, options);
		if (limit)
			return failure(limit === "chain exceeds configured limits" ? `Supplied ${limit}` : limit);
		return ok({
			chains: [{ statements: [...supplied], entityConfigurations: options.entityConfigurations }],
			incomplete: false,
			source: "supplied",
		});
	}
	if (options.offline) {
		safeLogger(options.logger)?.warn("Supply a trust chain for offline trust evaluation");
		return failure("Offline operation requires a supplied trust chain");
	}
	const resolved = await resolveTrustChains(entityId(id), anchors, options);
	if (options.signal?.aborted) return failure("Operation cancelled");
	if (operationExhausted(options) || (resolved.incomplete && options.chainSelection))
		return failure("Trust chain discovery was incomplete");
	if (!resolved.chains.length)
		return err(
			resolved.errors[0] ?? {
				code: InternalErrorCode.TrustChainInvalid,
				description: "No trust chain found",
			},
		);
	return ok({
		incomplete: resolved.incomplete === true,
		source: "discovery",
		chains: [...resolved.chains]
			.sort((a, b) => a.statements.length - b.statements.length)
			.map((chain) => ({
				statements: chain.statements,
				entityConfigurations: chain.entityConfigurations ?? options.entityConfigurations,
			})),
	});
}

/**
 * Validate effective metadata for the requested wallet role and bind issuer identity where
 * applicable.
 */
export function roleMetadata(
	type: WalletRoleType,
	id: string,
	chain: {
		readonly entityId: string;
		readonly resolvedMetadata: Readonly<Record<string, unknown>>;
		readonly statements?: readonly (ParsedEntityStatement | string)[];
		readonly discovery?: { readonly trustChain: ValidatedTrustChain };
	},
	options?: Pick<FederationOptions, "maxCompactBytes" | "algorithmRegistry">,
): Result<Record<string, unknown>> {
	if (chain.entityId !== id)
		return failure("Trust chain subject does not match the requested entity");
	if (type === "openid_credential_issuer") {
		// Wallet §6.3.1 binds each supplied declaration, not just the final policy output.
		// Resolver assessments authenticate these statements through the resolver response.
		for (const statement of chain.statements ?? chain.discovery?.trustChain.statements ?? []) {
			const decoded =
				typeof statement === "string" ? decodeEntityStatement(statement, options) : ok(statement);
			if (!decoded.ok) return failure("Invalid Credential Issuer statement evidence");
			const payload = decoded.value.payload;
			const metadata = payload.metadata?.openid_credential_issuer;
			if (
				metadata &&
				Object.hasOwn(metadata, "credential_issuer") &&
				metadata.credential_issuer !== payload.sub
			)
				return failure("credential_issuer must equal the Entity Statement subject");
		}
	}
	const schema =
		type === "openid_credential_issuer"
			? credentialIssuerMetadataFor(options?.algorithmRegistry)
			: effectiveRoleSchemas[type];
	const parsed = withMetadataJwkUse(schema, options).safeParse(chain.resolvedMetadata[type]);
	if (!parsed.success)
		return err({
			code: FederationErrorCode.InvalidMetadata,
			description:
				chain.resolvedMetadata[type] === undefined
					? `Entity ${id} publishes no ${type} metadata`
					: `Invalid ${type} metadata for ${id}: ${parsed.error.issues.map((issue) => `${issue.path.join(".") || type}: ${issue.message}`).join(", ")}`,
		});
	if (type === "openid_credential_issuer" && parsed.data.credential_issuer !== id)
		return failure("credential_issuer must equal the federation entity identifier");
	return ok(parsed.data);
}

/**
 * Malformed or oversized embedded input fails before discovery. For an admissible hint,
 * prefer caller evidence and try discovery if the hint cannot establish trust.
 * Wallet draft 06 §8.4 requires checking a present chain. Strict mode uses that
 * evidence exclusively when present. The offline option controls network access.
 */
async function* candidateAttempts(
	id: string,
	anchors: TrustAnchorSet,
	options: WalletTrustOptions,
	{ chain: headerChain, policy: embeddedChainPolicy = "hint" }: EmbeddedChainEvidence = {},
): AsyncGenerator<Result<ChainCandidates>> {
	if (headerChain !== undefined) {
		const limit = chainLimitFailure(headerChain, options);
		if (limit) {
			yield failure(limit === "chain exceeds configured limits" ? `Embedded ${limit}` : limit);
			return;
		}
		if (embeddedChainPolicy === "required-when-present") {
			const embedded = await candidates(id, anchors, { ...options, trustChain: headerChain });
			yield embedded.ok ? ok({ ...embedded.value, source: "embedded" }) : embedded;
			return;
		}
	}
	if (options.trustChain !== undefined || options.entityChains?.has(id)) {
		yield await candidates(id, anchors, options);
		return;
	}
	if (headerChain !== undefined) {
		// candidates also checks the subject identifier, anchor configuration and cancellation.
		const hinted = await candidates(id, anchors, { ...options, trustChain: headerChain });
		yield hinted.ok ? ok({ ...hinted.value, source: "hint" }) : hinted;
		if (options.offline) return;
	}
	yield await candidates(id, anchors, options);
}

/** A terminal failure applies to the signed request regardless of which path is tried. */
export type PathResult<T> = Result<T> & { readonly terminal?: true };

interface WalletPathEvidence extends EmbeddedChainEvidence {
	readonly accept?: (entity: TrustedWalletEntity) => PathResult<true> | Promise<PathResult<true>>;
}

interface TrustedPath {
	readonly entity: TrustedWalletEntity;
	readonly statements: readonly string[];
}

/**
 * Yield trusted paths with effective wallet-role metadata. In online hint mode,
 * asking for another path after a successful hint can start discovery.
 */
async function* trustedPaths(
	type: WalletRoleType,
	id: string,
	anchors: TrustAnchorSet,
	options: WalletTrustOptions,
	evidence?: WalletPathEvidence,
): AsyncGenerator<PathResult<TrustedPath>> {
	safeLogger(options?.logger)?.debug("Validating wallet federation trusted entity evidence");

	let yielded = false;
	let last = "No valid wallet trust chain";
	for await (const paths of candidateAttempts(id, anchors, options, evidence)) {
		if (!paths.ok) {
			yield paths;
			return;
		}
		const eligible: TrustedPath[] = [];
		for (const path of paths.value.chains) {
			const checked = await validateTrustChain(path.statements, anchors, {
				...options,
				entityConfigurations: path.entityConfigurations,
				verboseErrors: true,
			});
			if (!checked.valid) {
				last = checked.errors.map((error) => error.message).join("; ");
				continue;
			}
			const metadata = roleMetadata(type, id, checked.chain, options);
			if (!metadata.ok) {
				last = metadata.error.description;
				continue;
			}
			if (operationExhausted(options)) {
				yield failure("Wallet operation cancelled or exhausted its fetch budget");
				return;
			}
			const entity = { entityId: id, metadata: metadata.value, trustChain: checked.chain };
			const accepted = evidence?.accept && (await evidence.accept(entity));
			if (operationExhausted(options)) {
				yield failure("Wallet operation cancelled or exhausted its fetch budget");
				return;
			}
			if (accepted && !accepted.ok) {
				if (accepted.terminal) {
					yield accepted;
					return;
				}
				last = accepted.error.description;
				continue;
			}
			if (checked.chain.expiresAt <= nowSeconds(options.clock)) {
				last = "Wallet trust chain expired during validation";
				continue;
			}
			safeLogger(options?.logger)?.info("Wallet entity trust validation completed");
			const trusted = { entity, statements: path.statements };
			if (options.chainSelection) eligible.push(trusted);
			else {
				yielded = true;
				yield ok(trusted);
			}
		}
		if (operationExhausted(options)) {
			yield failure("Wallet operation cancelled or exhausted its fetch budget");
			return;
		}
		const now = nowSeconds(options.clock);
		const current = eligible.filter(({ entity }) => entity.trustChain.expiresAt > now);
		if (eligible.length && !current.length) last = "Wallet trust chains expired before selection";
		if (current.length) {
			const selected = selectTrustChain(
				current.map(({ entity }) => entity.trustChain),
				options,
			);
			if (!selected.ok) {
				yield selected;
				return;
			}
			const chosen = current.find(({ entity }) => entity.trustChain === selected.value);
			yield chosen ? ok(chosen) : failure("Selected wallet chain is unavailable");
			return;
		}
	}
	if (!yielded) {
		safeLogger(options?.logger)?.warn("Wallet entity trust validation rejected");
		yield err({ code: InternalErrorCode.TrustChainInvalid, description: last });
	}
}

export async function* trustedEntities(
	type: WalletRoleType,
	id: string,
	anchors: TrustAnchorSet,
	options: WalletTrustOptions,
	evidence?: WalletPathEvidence,
): AsyncGenerator<Result<TrustedWalletEntity>> {
	for await (const path of trustedPaths(type, id, anchors, options, evidence))
		yield path.ok ? ok(path.value.entity) : path;
}

export async function trustedPath(
	type: WalletRoleType,
	id: string,
	anchors: TrustAnchorSet,
	options: WalletTrustOptions,
	evidence?: WalletPathEvidence,
): Promise<PathResult<TrustedPath>> {
	for await (const candidate of trustedPaths(type, id, anchors, options, evidence))
		return candidate;
	return failure("No valid wallet trust chain");
}

export async function trustedEntity(
	type: WalletRoleType,
	id: string,
	anchors: TrustAnchorSet,
	options: WalletTrustOptions,
	evidence?: WalletPathEvidence,
): Promise<Result<TrustedWalletEntity>> {
	const path = await trustedPath(type, id, anchors, options, evidence);
	return path.ok ? ok(path.value.entity) : path;
}

/** Prepare all eligible verifier chains, retaining deferred contextual metadata for completion. */
export async function prepareVerifierCandidates(
	id: string,
	anchors: TrustAnchorSet,
	options: WalletTrustOptions,
	evidence?: EmbeddedChainEvidence,
): Promise<
	Result<{
		readonly chains: readonly PreparedTrustChain[];
		readonly source: ChainCandidates["source"];
	}>
> {
	safeLogger(options?.logger)?.debug("Preparing Credential Verifier Trust Chain validation");

	let last = "No valid verifier chain";
	for await (const paths of candidateAttempts(id, anchors, options, evidence)) {
		if (!paths.ok) return paths;
		const eligible: PreparedTrustChain[] = [];
		for (const path of paths.value.chains) {
			const checked = await prepareTrustChainValidation(path.statements, anchors, {
				...options,
				entityConfigurations: path.entityConfigurations,
				verboseErrors: true,
				deferredClaims: [{ entityType: "openid_credential_verifier", parameter: "dcql_queries" }],
			});
			if (!checked.ok) {
				last = checked.error.description;
				continue;
			}
			const metadata = roleMetadata("openid_credential_verifier", id, checked.value, options);
			if (metadata.ok) {
				eligible.push(checked.value);
			} else last = metadata.error.description;
		}
		if (operationExhausted(options))
			return failure("Wallet operation cancelled or exhausted its fetch budget");
		if (eligible.length) return ok({ chains: eligible, source: paths.value.source });
	}
	safeLogger(options?.logger)?.warn("Verifier trust preparation rejected");
	return err({ code: InternalErrorCode.TrustChainInvalid, description: last });
}

/** Select prepared verifier evidence for later contextual completion. */
export async function prepareVerifier(
	id: string,
	anchors: TrustAnchorSet,
	options: WalletTrustOptions,
	headerChain?: readonly string[],
): Promise<Result<PreparedTrustChain>> {
	const candidates = await prepareVerifierCandidates(id, anchors, options, { chain: headerChain });
	if (!candidates.ok) return candidates;
	const first = candidates.value.chains[0];
	return first ? ok(first) : failure("No verifier chain available");
}

/**
 * Resolve protocol keys from validated participant metadata, keeping Federation Entity Keys
 * separate.
 */
export async function protocolKeys(
	entity: {
		readonly trustChain: Pick<ValidatedTrustChain, "resolvedMetadata" | "statements">;
	},
	type: WalletRoleType,
	options: WalletTrustOptions,
): Promise<Result<JWKSet>> {
	const metadata = entity.trustChain.resolvedMetadata[type];
	if (!metadata) return failure("Missing protocol metadata");
	// An effective inline set is authoritative, including an immediate superior's replacement.
	const selected = metadata.jwks !== undefined ? { jwks: metadata.jwks } : metadata;
	if (options.offline && selected.jwks === undefined)
		return failure("Offline verification requires locally available protocol keys");
	const federationKeys = entity.trustChain.statements[0]?.payload.jwks;
	if (!federationKeys) return failure("Missing authenticated federation keys");
	const owner = entity.trustChain.statements[0]?.payload.sub;
	if (!owner) return failure("Missing authenticated key owner");
	const resolved = await resolveEntityKeys(selected, federationKeys, {
		...options,
		expectedIssuer: owner,
		expectedOwner: owner,
	});
	if (!resolved.ok) return resolved;
	const keys = { keys: resolved.value.keys };
	if (keys.keys.length === 0) return failure("Verification requires usable protocol keys");
	// Wallet Federation §6.4.1 requires unique identifiers for verifier keys,
	// including keys obtained through the shared protocol-key resolver.
	if (type === "openid_credential_verifier" && !JWKSetSchema.safeParse(keys).success) {
		return failure("Credential Verifier keys must have unique, nonempty kid values");
	}
	return ok(keys);
}

/** Federation Entity Keys require explicit authorization for attestation signing. */
export type ProviderKeySource = "protocol" | "federation";
export async function providerSigningKeys(
	trustChain: ValidatedTrustChain,
	options: WalletTrustOptions,
	source: ProviderKeySource = "protocol",
): Promise<Result<JWKSet>> {
	if (source === "protocol") return protocolKeys({ trustChain }, "openid_wallet_provider", options);
	const jwks = trustChain.statements[0]?.payload.jwks;
	return source === "federation" && jwks
		? ok(jwks)
		: failure("Invalid Wallet Provider signing key source");
}

/** Bind an outbound signer to the same effective protocol keys as the receiving role. */
export async function requirePublishedProtocolSigner(
	trustChain: Pick<ValidatedTrustChain, "resolvedMetadata" | "statements" | "expiresAt">,
	type: WalletRoleType,
	signer: KeyringEntry,
	options: WalletTrustOptions,
): Promise<Result<true>> {
	const keys = await protocolKeys({ trustChain }, type, options);
	if (!keys.ok) return keys;
	if (options.signal?.aborted || trustChain.expiresAt <= nowSeconds(options.clock))
		return failure("Signing evidence expired or was cancelled");
	if (!isProtocolSignerPublished(signer, keys.value.keys, options.algorithmRegistry))
		return failure("Selected signer is absent from the authenticated protocol JWKS");
	return ok(true);
}
