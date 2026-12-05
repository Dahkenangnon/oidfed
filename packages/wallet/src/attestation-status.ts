/** Verify signed Status Lists and evaluate the entry referenced by a Wallet or Verifier Attestation. */

import {
	BodyLimitExceeded,
	DEFAULT_CLOCK_SKEW_SECONDS,
	DEFAULT_HTTP_TIMEOUT_MS,
	DEFAULT_MAX_RESPONSE_BYTES,
	type HttpClient,
	type JWKSet,
	JwsService,
	type JwsServiceOptions,
	matchesJwtType,
	nowSeconds,
	parseContentTypeHeader,
	readBytesWithLimit,
	runAsyncOperation,
	sha256Hex,
	validateFetchUrl,
	waitForOperation,
} from "@oidfed/core";
import {
	DEFAULT_MAX_COMPACT_JWS_BYTES,
	decodeBase64url,
	decodeCompactJws,
	utf8Decode,
} from "@oidfed/crypto";
import { z } from "zod";
import {
	type AttestationStatusCache,
	type AttestationStatusCacheEntry,
	orderStatusList,
	readStatusCache,
} from "./attestation-status-cache.js";

export type {
	AttestationStatusCache,
	AttestationStatusCacheEntry,
} from "./attestation-status-cache.js";

const mediaType = "application/statuslist+jwt";

function isListUri(uri: string): boolean {
	return (
		!/[^\u0021-\u007e]|%(?![\da-fA-F]{2})|[#\\]/u.test(uri) &&
		uri.toLowerCase().startsWith("https://") &&
		validateFetchUrl(uri).ok
	);
}

/** Status reference carried by a Wallet or Verifier Attestation JWT. */
export const AttestationStatusClaimSchema = z.looseObject({
	status_list: z.looseObject({
		uri: z.string().refine(isListUri, "Expected a permitted HTTPS status list URI"),
		idx: z.int().nonnegative(),
	}),
});

/** Reference in an attestation to a Status List URI and the entry index to check. */
export type AttestationStatusClaim = z.infer<typeof AttestationStatusClaimSchema>;

const claimsSchema = z.looseObject({
	sub: z.string(),
	iss: z.string().min(1).optional(),
	iat: z.number(),
	exp: z.number().optional(),
	ttl: z.number().positive().optional(),
	status_list: z.looseObject({
		bits: z.union([z.literal(1), z.literal(2), z.literal(4), z.literal(8)]),
		lst: z.string().min(1),
		aggregation_uri: z.url().optional(),
	}),
});
/**
 * Inputs for authorizing Status List verification keys. The attester identity comes from verified
 * attestation evidence. The list's issuer claim is an unverified lookup hint.
 */
export interface StatusListSignerContext {
	/** Identity from the already authenticated attestation. */
	readonly attesterId: string;
	readonly listUri: string;
	/** Unverified JWT claim. Authorize keys independently for this attester and URI. */
	readonly statusIssuer?: string;
	/** Offline key resolution must use locally available evidence. */
	readonly offline: boolean;
	readonly signal: AbortSignal;
}

interface SharedStatusOptions extends Omit<JwsServiceOptions, "signal"> {
	readonly expectedAudience?: string;
	readonly maxListAgeSeconds?: number;
	/** Apply only to status values that the draft reserves for applications. */
	readonly acceptApplicationStatus?: (value: number) => boolean;
	/** Deadline for cache lookup, retrieval and verification, in milliseconds. */
	readonly httpTimeoutMs?: number;
	readonly maxResponseBytes?: number;
	readonly maxDecompressedBytes?: number;
	readonly allowedHosts?: readonly string[];
	readonly blockedCIDRs?: readonly string[];
	/** Return authorized public keys or undefined to decline trust in the Status Issuer. */
	readonly resolveSignerKeys: (
		context: StatusListSignerContext,
	) => JWKSet | undefined | Promise<JWKSet | undefined>;
	readonly cache?: {
		readonly store: AttestationStatusCache;
		/** Stable namespace for the application's trust policy in a shared cache. */
		readonly scope: string;
		readonly maxAgeSeconds?: number;
	};
}

/**
 * Both modes require an `engine` to verify signatures and a `resolveSignerKeys` callback
 * to authorize public keys for the authenticated attester and list URI.
 * @remarks Online mode requires httpClient. Cache-only mode forbids network retrieval and needs a
 * usable cached list. A shared cache takes a store and a stable policy scope. cache.maxAgeSeconds
 * limits reuse after retrieval; maxListAgeSeconds limits age since list issuance.
 * expectedAudience binds an audience-restricted list. maxResponseBytes and maxDecompressedBytes
 * bound retrieval and decoding. Use acceptApplicationStatus to interpret application-specific
 * values.
 */
export type AttestationStatusValidatorOptions = SharedStatusOptions &
	(
		| {
				readonly mode?: "online";
				/** Transport must enforce destination and DNS policy, manual redirects and HTTP cache revalidation. */
				readonly httpClient: HttpClient;
		  }
		| { readonly mode: "cache-only"; readonly httpClient?: never }
	);

/**
 * Reason a status check failed validation. Use this for diagnostics when the result kind is
 * invalid.
 */
export type AttestationStatusInvalidReason =
	| "configuration"
	| "reference"
	| "transport_policy"
	| "unsupported_format"
	| "claims"
	| "audience"
	| "subject"
	| "signer"
	| "signature"
	| "expired"
	| "freshness"
	| "list_data"
	| "index"
	| "cache"
	| "cache_conflict"
	| "list_rollback"
	| "ordering_unavailable"
	| "verification_timeout"
	| "status_policy";

/**
 * A checked list yields a status value and an accepted decision. Check accepted even when
 * signature verification succeeded. Unavailable means retrieval or cached evidence was
 * unavailable; invalid means the check failed validation or policy; cancelled means the operation
 * was interrupted.
 * @remarks expiresAt is the list token's exclusive Unix expiry when present. usableUntil can
 * impose an earlier deadline under local freshness or cache policy.
 */
export type AttestationStatusResult =
	| {
			readonly kind: "checked";
			/** Decoded status value at the attestation’s index. */
			readonly value: number;
			/** Whether the value allows the attestation under the configured status policy. */
			readonly accepted: boolean;
			/** Exclusive Unix expiry of the signed Status List Token, when present. */
			readonly expiresAt?: number;
			/** Earlier limit on this decision when local list freshness or cache policy applies. */
			readonly usableUntil?: number;
			/** Where the verified Status List Token was obtained. */
			readonly source: "network" | "cache";
	  }
	| {
			readonly kind: "unavailable";
			readonly reason: "retrieval" | "retrieval_timeout" | "cache_miss";
	  }
	| { readonly kind: "invalid"; readonly reason: AttestationStatusInvalidReason }
	| { readonly kind: "cancelled" };

/**
 * Check the status reference from an already authenticated attestation against its attester's
 * policy. Set offline to use available local evidence only.
 */
export interface AttestationStatusCheck {
	/** Claim from an already authenticated attestation, validated again here before use. */
	readonly status: unknown;
	/** Authenticated attester identity supplied to signer authorization and cache scoping. */
	readonly attesterId: string;
	/** Require cached evidence. Defaults to true in cache-only mode and false in online mode. */
	readonly offline?: boolean;
	/** Cancel retrieval and verification for this check. */
	readonly signal?: AbortSignal;
}

/**
 * Checks a Wallet or Verifier Attestation status reference. Inspect the returned kind and, for a
 * checked list, its accepted decision.
 */
export interface AttestationStatusValidator {
	/**
	 * Verify the signed list and evaluate the referenced entry. Inspect kind first, then accepted
	 * for a checked list.
	 */
	check(input: AttestationStatusCheck): Promise<AttestationStatusResult>;
}

function invalid(reason: AttestationStatusInvalidReason) {
	return { kind: "invalid", reason } as const;
}

function unavailable(reason: Extract<AttestationStatusResult, { kind: "unavailable" }>["reason"]) {
	return { kind: "unavailable", reason } as const;
}
const cancelled = Object.freeze({ kind: "cancelled" } as const);

function positiveInteger(value: number): number {
	if (!Number.isSafeInteger(value) || value <= 0)
		throw new RangeError("Status list limits must be positive safe integers");
	return value;
}

/** Split an HTTP list of directives without treating commas in quoted values as delimiters. */
function cacheDirectives(value: string): Map<string, (string | undefined)[]> | undefined {
	const directives = new Map<string, (string | undefined)[]>();
	const empty = /[ \t]*(?:,|$)/y;
	const directive =
		/[ \t]*([!#$%&'*+.^_`|~0-9A-Za-z-]+)(?:[ \t]*=[ \t]*("(?:[^"\\]|\\.)*"|[!#$%&'*+.^_`|~0-9A-Za-z-]+))?[ \t]*(?:,|$)/y;
	let offset = 0;
	while (offset < value.length) {
		empty.lastIndex = offset;
		if (empty.test(value)) {
			offset = empty.lastIndex;
			continue;
		}
		directive.lastIndex = offset;
		const match = directive.exec(value);
		const name = match?.[1]?.toLowerCase();
		if (!name) return undefined;
		const values = directives.get(name);
		if (values) values.push(match?.[2]);
		else directives.set(name, [match?.[2]]);
		offset = directive.lastIndex;
	}
	return directives;
}

/** HTTP freshness is a fallback when the signed list omits both bounds. */
function httpFreshUntil(
	headers: Headers,
	receivedAt: number,
	responseDelay: number,
	signedBounds: boolean,
): number {
	const directives = cacheDirectives(headers.get("cache-control") ?? "");
	if (!directives) return receivedAt;
	if (directives.has("no-store")) return -Infinity;
	if (signedBounds) return Infinity;
	if (directives.has("no-cache")) return receivedAt;
	const maxAges = directives.get("max-age");
	const age = headers.get("age") ?? "0";
	if (!/^\d+$/u.test(age) || !Number.isSafeInteger(Number(age))) return receivedAt;
	const date = Date.parse(headers.get("date") ?? "") / 1000;
	const responseAge = Math.max(
		Number(age) + responseDelay,
		Number.isFinite(date) ? receivedAt - date : 0,
	);
	if (maxAges) {
		const value = maxAges[0]?.match(/^(?:"(\d+)"|(\d+))$/u);
		const seconds = Number(value?.[1] ?? value?.[2]);
		return maxAges.length === 1 && Number.isSafeInteger(seconds)
			? receivedAt + seconds - responseAge
			: receivedAt;
	}
	const expires = headers.get("expires");
	if (expires === null) return Infinity;
	const expiry = Date.parse(expires) / 1000;
	return Number.isFinite(expiry)
		? expiry + receivedAt - (Number.isFinite(date) ? date : receivedAt) - responseAge
		: receivedAt;
}

/**
 * Create a checker for signed Token Status List draft-21 JWTs referenced by authenticated Wallet
 * or Verifier Attestations.
 * @param options - Supply a crypto engine, a signer-key resolver and either a protected HTTP
 * client for online checks or `mode: "cache-only"` for offline checks.
 * @returns A reusable validator. Its `check` method reports the entry decision, a retrieval or
 * validation failure, or cancellation.
 * @throws TypeError during construction for invalid configuration, such as a missing engine,
 * missing signer-key resolver, or an HTTP client supplied in cache-only mode.
 * @throws RangeError during construction for invalid numeric limits.
 *
 * @example
 * Configure an online check for one provider and its Status List. Supply the provider’s
 * independently trusted status-signing keys and a transport that enforces network policy.
 * ```ts
 * import type { HttpClient, JWKSet } from "@oidfed/core";
 * import { createWebCryptoEngine } from "@oidfed/crypto/web";
 * import { createAttestationStatusValidator } from "@oidfed/wallet";
 *
 * export function providerStatus(httpClient: HttpClient, trustedKeys: JWKSet) {
 *   const provider = "https://provider.example";
 *   return createAttestationStatusValidator({
 *     engine: createWebCryptoEngine(),
 *     httpClient,
 *     allowedHosts: ["provider.example"],
 *     resolveSignerKeys({ attesterId, listUri, statusIssuer }) {
 *       if (attesterId !== provider || listUri !== provider + "/status") return undefined;
 *       if (statusIssuer !== undefined && statusIssuer !== provider) return undefined;
 *       return trustedKeys;
 *     },
 *   });
 * }
 * ```
 */
export function createAttestationStatusValidator(
	options: AttestationStatusValidatorOptions,
): AttestationStatusValidator {
	return statusValidatorForSigner(options, "allow-missing");
}

/** Raw response shared only while verifying one signed request across candidate provider paths. */
export interface StatusListRetrieval {
	list?: {
		kind: "fetched";
		uri: string;
		jwt: string;
		headers: Headers;
		receivedAt: number;
		responseDelay: number;
	};
}

/** Unlabelled protocol keys are eligible when trust comes from the authenticated provider metadata. */
export function statusValidatorForSigner(
	options: AttestationStatusValidatorOptions,
	keyId: "allow-missing" | "allow-unidentified-keys",
	retrieval?: StatusListRetrieval,
): AttestationStatusValidator {
	const transport = options.httpClient;
	const cacheOnly = options.mode === "cache-only";
	const expectedAudience = options.expectedAudience;
	const acceptApplicationStatus = options.acceptApplicationStatus;
	const maxListAge =
		options.maxListAgeSeconds === undefined
			? undefined
			: positiveInteger(options.maxListAgeSeconds);
	const skew = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
	if (cacheOnly ? transport !== undefined : typeof transport !== "function")
		throw new TypeError("Configure a protected status transport or select cache-only mode");
	if (expectedAudience !== undefined && (typeof expectedAudience !== "string" || !expectedAudience))
		throw new TypeError("Status list audience must be a nonempty string");
	const resolveSignerKeys = options.resolveSignerKeys;
	const cache = options.cache ? { ...options.cache } : undefined;
	const maxAge = positiveInteger(cache?.maxAgeSeconds ?? 300);
	const timeout = positiveInteger(options.httpTimeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS);
	if (timeout > 2_147_483_647) throw new RangeError("Status list timeout exceeds the timer limit");
	const maxResponse = positiveInteger(options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES);
	const maxCompact = positiveInteger(options.maxCompactBytes ?? DEFAULT_MAX_COMPACT_JWS_BYTES);
	const maxDecompressed = positiveInteger(options.maxDecompressedBytes ?? 1024 * 1024);
	const allowedHosts = options.allowedHosts ? [...options.allowedHosts] : undefined;
	const blockedCIDRs = options.blockedCIDRs ? [...options.blockedCIDRs] : undefined;
	const crypto = {
		engine: options.engine,
		maxCompactBytes: maxCompact,
		clock: options.clock ?? { now: () => Date.now() / 1000 },
		...(options.clockSkewSeconds !== undefined
			? { clockSkewSeconds: options.clockSkewSeconds }
			: {}),
		...(options.algorithmRegistry ? { algorithmRegistry: options.algorithmRegistry } : {}),
		...(options.allowedAlgorithms ? { allowedAlgorithms: [...options.allowedAlgorithms] } : {}),
		...(options.maxVerificationCandidates !== undefined
			? { maxVerificationCandidates: options.maxVerificationCandidates }
			: {}),
	};
	if (
		typeof resolveSignerKeys !== "function" ||
		(cache && (!cache.scope.trim() || typeof cache.store.transact !== "function"))
	)
		throw new TypeError(
			"Status list validation requires a signer resolver and an atomic store with a scope when caching",
		);
	// Validate cryptographic configuration at construction.
	new JwsService(crypto);

	function allowed(uri: string): boolean {
		return (
			isListUri(uri) &&
			validateFetchUrl(uri, {
				...(allowedHosts ? { allowedHosts } : {}),
				...(blockedCIDRs ? { blockedCIDRs } : {}),
			}).ok
		);
	}

	async function fetchList(uri: string, signal: AbortSignal) {
		if (!transport) return invalid("configuration");
		let target = uri;
		for (let hop = 0; hop <= 3; hop++) {
			signal.throwIfAborted();
			if (!allowed(target)) return invalid("transport_policy");
			const requestedAt = performance.now();
			const response = await Promise.resolve()
				.then(() => {
					signal.throwIfAborted();
					const init = {
						method: "GET",
						redirect: "manual",
						cache: "no-cache",
						credentials: "omit",
						referrerPolicy: "no-referrer",
						headers: { Accept: mediaType },
						signal,
					} satisfies RequestInit & { cache: "no-cache" };
					return transport(target, init);
				})
				.catch(() => undefined);
			if (!response) return unavailable("retrieval");
			if (
				signal.aborted ||
				response.redirected ||
				response.type === "opaqueredirect" ||
				!response.ok ||
				parseContentTypeHeader(response.headers.get("content-type"))?.mediaType.toLowerCase() !==
					mediaType ||
				!response.body
			) {
				void response.body?.cancel().catch(() => undefined);
				signal.throwIfAborted();
				if (response.redirected || response.type === "opaqueredirect")
					return invalid("transport_policy");
				if ([301, 302, 303, 307, 308].includes(response.status)) {
					const location = response.headers.get("location");
					if (!location || /[^\u0021-\u007e]|%(?![\da-fA-F]{2})|[#\\]/u.test(location) || hop === 3)
						return invalid("transport_policy");
					try {
						target = new URL(location, target).href;
					} catch {
						return invalid("transport_policy");
					}
					continue;
				}
				return response.ok ? invalid("unsupported_format") : unavailable("retrieval");
			}
			const responseDelay = (performance.now() - requestedAt) / 1000;
			const receivedAt = nowSeconds(crypto.clock);
			let bytes: Uint8Array | null;
			try {
				bytes = await readBytesWithLimit(response.body, maxResponse, signal);
			} catch (error) {
				return error instanceof BodyLimitExceeded ? invalid("list_data") : unavailable("retrieval");
			}
			return bytes
				? {
						kind: "fetched" as const,
						uri,
						jwt: utf8Decode(bytes, { fatal: true }),
						headers: response.headers,
						receivedAt,
						responseDelay,
					}
				: invalid("list_data");
		}
		return invalid("transport_policy");
	}

	async function verifyList(
		jwt: string,
		uri: string,
		attesterId: string,
		offline: boolean,
		signal: AbortSignal,
	) {
		if (jwt.length > maxResponse) return invalid("list_data");
		signal.throwIfAborted();
		let decoded: ReturnType<typeof decodeCompactJws>;
		try {
			decoded = decodeCompactJws(jwt, {
				maxBytes: maxCompact,
				algorithmRegistry: crypto.algorithmRegistry,
			});
		} catch {
			return invalid("claims");
		}
		if (!matchesJwtType(decoded.header.typ, "statuslist+jwt")) return invalid("unsupported_format");
		const untrusted = claimsSchema.safeParse(decoded.payload);
		if (!untrusted.success) return invalid("claims");
		if (untrusted.data.sub !== uri) return invalid("subject");
		const audience = decoded.payload.aud;
		if (
			audience !== undefined &&
			(!expectedAudience ||
				(audience !== expectedAudience &&
					!(
						Array.isArray(audience) &&
						audience.every((value) => typeof value === "string" && value.length > 0) &&
						audience.includes(expectedAudience)
					)))
		)
			return invalid("audience");

		const keys = await Promise.resolve()
			.then(() =>
				resolveSignerKeys({
					attesterId,
					listUri: uri,
					offline,
					signal,
					...(untrusted.data.iss !== undefined ? { statusIssuer: untrusted.data.iss } : {}),
				}),
			)
			.catch(() => undefined);
		signal.throwIfAborted();
		if (!keys) return invalid("signer");
		const verified = await new JwsService({ ...crypto, signal }).verifyJwt(
			jwt,
			{ keys: keys.keys.filter((key) => key?.kty !== "oct") },
			{ typ: { expected: "statuslist+jwt", comparison: "media-type" }, keyId },
		);
		if (!verified.ok)
			return invalid(verified.error.code === "ERR_EXPIRED" ? "expired" : "signature");
		return { kind: "authenticated" as const, claims: claimsSchema.parse(verified.value.payload) };
	}

	function timeFailure(claims: z.infer<typeof claimsSchema>, now: number) {
		if (claims.exp !== undefined && claims.exp <= now) return "expired";
		if (claims.iat > now + skew || (maxListAge !== undefined && now - claims.iat > maxListAge))
			return "freshness";
		return undefined;
	}

	function decision(
		value: number,
		source: "network" | "cache",
		expiresAt: number | undefined,
		usableUntil: number,
	): AttestationStatusResult {
		try {
			const applicationSpecific = value === 3 || (value >= 12 && value <= 15);
			const accepted =
				value === 0 || (applicationSpecific && acceptApplicationStatus?.(value) === true);
			return {
				kind: "checked",
				value,
				accepted,
				source,
				...(expiresAt !== undefined && { expiresAt }),
				...(usableUntil < (expiresAt ?? Infinity) && { usableUntil }),
			};
		} catch {
			return invalid("status_policy");
		}
	}

	type VerifiedList = {
		readonly kind: "list";
		readonly claims: z.infer<typeof claimsSchema>;
		readonly fingerprint: string;
		readonly bytes: Uint8Array;
		readonly source: "network" | "cache";
		readonly usableUntil?: number;
	};
	type ListFailure = Exclude<AttestationStatusResult, { kind: "checked" }>;
	type ListResult = VerifiedList | ListFailure;

	async function authenticate(
		jwt: string,
		uri: string,
		attesterId: string,
		offline: boolean,
		source: VerifiedList["source"],
		signal: AbortSignal,
	): Promise<ListResult> {
		const checked = await verifyList(jwt, uri, attesterId, offline, signal);
		if (checked.kind !== "authenticated") return checked;
		const reason = timeFailure(checked.claims, nowSeconds(crypto.clock));
		if (reason) return invalid(reason);
		const compressed = Uint8Array.from(decodeBase64url(checked.claims.status_list.lst));
		const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream("deflate"));
		const bytes = await readBytesWithLimit(stream, maxDecompressed, signal).catch(() => undefined);
		signal.throwIfAborted();
		if (!bytes) return invalid("list_data");
		// Hash the signed payload so a new signature over the same claims remains idempotent.
		const payload = jwt.slice(jwt.indexOf(".") + 1, jwt.lastIndexOf("."));
		const fingerprint = cache ? await sha256Hex(payload, crypto.engine) : "";
		return { kind: "list", claims: checked.claims, bytes, fingerprint, source };
	}

	function operationBudget(signal?: AbortSignal) {
		const end = performance.now() + timeout;
		const deadline = nowSeconds(crypto.clock) + timeout / 1000;
		return {
			deadline,
			async run<T>(task: (signal: AbortSignal) => T | Promise<T>, cap = timeout): Promise<T> {
				const remaining = end - performance.now();
				if (remaining <= 0) throw new DOMException("Operation timed out", "TimeoutError");
				return runAsyncOperation(task, {
					httpTimeoutMs: Math.min(cap, remaining),
					...(signal ? { signal } : {}),
				});
			},
		};
	}
	type Budget = ReturnType<typeof operationBudget>;

	async function verifyEvidence(
		budget: Budget,
		jwt: string,
		uri: string,
		attesterId: string,
		offline: boolean,
		source: VerifiedList["source"],
	): Promise<ListResult> {
		try {
			return await budget.run((signal) =>
				authenticate(jwt, uri, attesterId, offline, source, signal),
			);
		} catch (error) {
			return invalid(
				error instanceof DOMException && error.name === "TimeoutError"
					? "verification_timeout"
					: "list_data",
			);
		}
	}

	async function transact<T>(
		budget: Budget,
		key: string,
		expiry: number | undefined,
		select: (current: unknown) => { result: T; next?: AttestationStatusCacheEntry },
	): Promise<T | "ordering_unavailable"> {
		if (!cache) return "ordering_unavailable";
		try {
			const deadline = Math.min(budget.deadline, expiry ?? Infinity);
			return await budget.run((signal) =>
				cache.store.transact<T>(key, { signal, deadline }, (current) => {
					signal.throwIfAborted();
					return select(current);
				}),
			);
		} catch {
			return "ordering_unavailable";
		}
	}

	type Lookup =
		| { kind: "hit"; list: VerifiedList }
		| { kind: "refresh"; failure?: AttestationStatusInvalidReason };

	async function lookup(
		key: string,
		uri: string,
		attesterId: string,
		offline: boolean,
		budget: Budget,
	): Promise<Lookup> {
		if (!cache) return { kind: "refresh" };
		let record: ReturnType<typeof readStatusCache>;
		try {
			const stored = await budget.run(
				(signal) => cache.store.get(key, signal),
				Math.min(100, timeout / 4),
			);
			record = readStatusCache(stored, nowSeconds(crypto.clock));
		} catch {
			return { kind: "refresh", failure: "ordering_unavailable" };
		}
		if (record === "corrupt") return { kind: "refresh", failure: "ordering_unavailable" };
		if (record?.version.conflict) return { kind: "refresh", failure: "cache_conflict" };
		if (!record?.snapshot) return { kind: "refresh" };
		const snapshot = record.snapshot;
		const list = await verifyEvidence(budget, snapshot.jwt, uri, attesterId, offline, "cache");
		if (list.kind !== "list") {
			if (list.kind === "invalid" && list.reason !== "expired" && list.reason !== "freshness")
				return { kind: "refresh", failure: list.reason };
			return { kind: "refresh" };
		}
		if (
			list.claims.iat !== record.version.issuedAt ||
			list.fingerprint !== record.version.fingerprint
		)
			return { kind: "refresh", failure: "cache" };
		const result = await transact<"current" | "changed">(
			budget,
			key,
			Math.min(list.claims.exp ?? Infinity, snapshot.usableUntil),
			(current) => {
				const live = readStatusCache(current, nowSeconds(crypto.clock));
				return {
					result:
						live &&
						live !== "corrupt" &&
						!live.version.conflict &&
						live.version.issuedAt === list.claims.iat &&
						live.version.fingerprint === list.fingerprint &&
						live.snapshot?.jwt === snapshot.jwt &&
						live.snapshot.usableUntil === snapshot.usableUntil
							? "current"
							: "changed",
				};
			},
		);
		return result === "current"
			? { kind: "hit", list: { ...list, usableUntil: snapshot.usableUntil } }
			: { kind: "refresh", failure: "ordering_unavailable" };
	}

	async function resolveList(
		uri: string,
		attesterId: string,
		offline: boolean,
		budget: Budget,
	): Promise<ListResult> {
		const key = cache
			? `wallet:attestation-status:v3:${await budget.run(() =>
					sha256Hex(JSON.stringify([cache.scope, attesterId, uri]), crypto.engine),
				)}`
			: undefined;
		const previousFetch = !offline && retrieval?.list?.uri === uri ? retrieval.list : undefined;
		const lookupResult =
			key && !previousFetch
				? await lookup(key, uri, attesterId, offline, budget)
				: { kind: "refresh" as const };
		if (lookupResult.kind === "hit") return lookupResult.list;
		const { failure } = lookupResult;
		if (offline) return failure ? invalid(failure) : unavailable("cache_miss");
		let fetched: Awaited<ReturnType<typeof fetchList>>;
		try {
			fetched = previousFetch ?? (await budget.run((signal) => fetchList(uri, signal)));
			if (retrieval && fetched.kind === "fetched") retrieval.list = fetched;
		} catch (error) {
			if (failure) return invalid(failure);
			return error instanceof DOMException && error.name === "TimeoutError"
				? unavailable("retrieval_timeout")
				: invalid("list_data");
		}
		if (fetched.kind !== "fetched")
			return fetched.kind === "unavailable" && failure ? invalid(failure) : fetched;
		const list = await verifyEvidence(budget, fetched.jwt, uri, attesterId, false, "network");
		if (list.kind !== "list" || !key) return list;
		const { iat, exp, ttl } = list.claims;
		const usableUntil = Math.min(
			fetched.receivedAt + Math.min(maxAge, ttl ?? maxAge),
			exp ?? Infinity,
			maxListAge === undefined ? Infinity : iat + maxListAge,
			httpFreshUntil(
				fetched.headers,
				fetched.receivedAt,
				fetched.responseDelay,
				ttl !== undefined || exp !== undefined,
			),
		);
		const ordered = await transact<"current" | AttestationStatusInvalidReason>(
			budget,
			key,
			exp,
			(current) => {
				const now = nowSeconds(crypto.clock);
				const reason = timeFailure(list.claims, now);
				if (reason) return { result: reason };
				return orderStatusList(
					current,
					{
						version: {
							issuedAt: iat,
							fingerprint: list.fingerprint,
							conflict: false,
							retainUntil: Math.max(now, usableUntil) + Math.max(maxAge, timeout / 1000),
						},
						...(usableUntil > now ? { snapshot: { jwt: fetched.jwt, usableUntil } } : {}),
					},
					now,
				);
			},
		);
		if (ordered !== "current") return invalid(ordered);
		// A response with no reusable lifetime can still serve the request that fetched it.
		return usableUntil > fetched.receivedAt ? { ...list, usableUntil } : list;
	}

	const pending = new Map<string, Promise<ListResult>>();
	return {
		async check(input) {
			if (input.signal?.aborted) return cancelled;
			const reference = AttestationStatusClaimSchema.safeParse(input.status);
			if (!reference.success || typeof input.attesterId !== "string" || !input.attesterId.trim())
				return invalid("reference");
			const { uri, idx } = reference.data.status_list;
			if (!allowed(uri)) return invalid("transport_policy");
			const offline = input.offline ?? cacheOnly;
			if (cacheOnly && !offline) return invalid("configuration");
			const key = JSON.stringify([input.attesterId, uri]);
			try {
				let task = offline ? undefined : pending.get(key);
				if (!task) {
					task = resolveList(
						uri,
						input.attesterId,
						offline,
						operationBudget(offline ? input.signal : undefined),
					);
					if (!offline && pending.size < 64) {
						task = task.finally(() => pending.delete(key));
						pending.set(key, task);
					}
				}
				// The shared operation started no later than this caller, with the same overall budget.
				const list = await waitForOperation(task, [input.signal]);
				if (list.kind !== "list") return list;
				const now = nowSeconds(crypto.clock);
				const reason = timeFailure(list.claims, now);
				if (reason) return invalid(reason);
				if (list.usableUntil !== undefined && list.usableUntil <= now) return invalid("freshness");
				const bits = list.claims.status_list.bits;
				const perByte = 8 / bits;
				const byte = list.bytes[Math.floor(idx / perByte)];
				if (byte === undefined) return invalid("index");
				return decision(
					(byte >>> ((idx % perByte) * bits)) & ((1 << bits) - 1),
					list.source,
					list.claims.exp,
					Math.min(
						list.usableUntil ?? Infinity,
						maxListAge === undefined ? Infinity : list.claims.iat + maxListAge,
					),
				);
			} catch (error) {
				return input.signal?.aborted
					? cancelled
					: invalid(
							error instanceof DOMException && error.name === "TimeoutError"
								? "verification_timeout"
								: "list_data",
						);
			}
		},
	};
}
