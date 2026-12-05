/** OpenID4VCI Appendix D.1 key statements used with Wallet Federation §8.5.2. */
import {
	checkApplicationJwtHeader,
	cloneData,
	DEFAULT_CLOCK_SKEW_SECONDS,
	decodeApplicationJwt,
	decodeEntityConfiguration,
	JWKSchema,
	type JWKSet,
	JwsService,
	nowSeconds,
	ok,
	type Result,
	runAsyncOperation,
	type TrustAnchorSet,
} from "@oidfed/core";
import { assertPublicJwk } from "@oidfed/crypto";
import { z } from "zod";
import {
	failure,
	operationExhausted,
	type ProviderKeySource,
	providerSigningKeys,
	type TrustedWalletEntity,
	trustedEntity,
	type WalletTrustOptions,
} from "./trust.js";

const typ = "key-attestation+jwt";
const chainHeader = z.tuple([z.string()], z.string()).optional();
const strings = z.array(z.string()).min(1).optional();

// RFC 7519 permits any string without a colon. When present, a colon requires
// RFC 3986 URI syntax; preserve the original identifier for exact comparison.
function isStringOrUri(value: string): boolean {
	if (!value.includes(":")) return true;
	if (/[^A-Za-z0-9._~!$&'()*+,;=:/?#@%[\]-]|%(?![0-9a-fA-F]{2})/.test(value)) return false;
	const prefix = /^[A-Za-z][A-Za-z0-9+.-]*:(?:\/\/([^/?#]*))?/.exec(value);
	if (!prefix) return false;
	const rest = value.slice(prefix[0].length);
	if (/[[\]]/.test(rest) || rest.indexOf("#") !== rest.lastIndexOf("#")) return false;
	const authority = prefix[1];
	if (authority === undefined) return true;
	const host = /^(?:[^@[\]]*@)?(?:\[([^\]]+)\]|[^:@[\]]*)(?::[0-9]*)?$/.exec(authority);
	if (!host) return false;
	const literal = host[1];
	if (literal === undefined) return true;
	// IP literals can be IPv6 (including embedded IPv4) or IPvFuture.
	return (
		/^[vV][0-9a-fA-F]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+$/.test(literal) ||
		(/^[0-9a-fA-F:.]+$/.test(literal) && URL.canParse(`http://[${literal}]/`))
	);
}

const claimsSchema = z.looseObject({
	iss: z.string().refine(isStringOrUri).optional(),
	iat: z.int(),
	exp: z.int().optional(),
	attested_keys: z.array(JWKSchema).min(1),
	key_storage: strings,
	user_authentication: strings,
	certification: z.url().optional(),
	nonce: z.string().optional(),
	status: z.record(z.string(), z.unknown()).optional(),
});

/**
 * Context for the host's Key Attestation signer lookup. Use authenticated provider evidence when
 * present and treat decoded header values as lookup hints.
 */
export interface KeyAttestationSignerContext {
	/** Unverified lookup hints. The resolver authorizes the signer independently. */
	readonly header: Readonly<Record<string, unknown>>;
	/** When present, the host must authorize its keys specifically for this provider. */
	readonly provider?: TrustedWalletEntity;
	readonly offline: boolean;
}
/**
 * Verify the Key Attestation for the selected OpenID4VCI proof type. The issuer authenticates the
 * surrounding proof and checks the server nonce separately. A JWT proof requires an expiry on the
 * embedded Key Attestation.
 */
export interface KeyAttestationVerificationOptions extends WalletTrustOptions {
	/**
	 * The surrounding Credential Request proof type. Select jwt if the attestation is in a JWT
	 * proof header.
	 */
	readonly proofType: "jwt" | "attestation";
	/** Expected Wallet Provider Entity Identifier when verifying provider evidence. */
	readonly providerId?: string;
	/** Recipient identifier for a Key Attestation that carries aud. */
	readonly expectedAudience?: string;
	/** Select protocol or Federation Entity Keys when using a provider as the signer. */
	readonly providerKeySource?: ProviderKeySource;
	/** Use an independently trusted storage component, certificate or local key policy. */
	readonly resolveSignerKeys?: (
		context: KeyAttestationSignerContext,
		signal: AbortSignal,
	) => KeyAttestationSigner | undefined | Promise<KeyAttestationSigner | undefined>;
}
/**
 * Public keys authorized by the host to verify a Key Attestation, with an optional exclusive Unix
 * expiry for that authorization.
 */
export interface KeyAttestationSigner {
	readonly jwks: JWKSet;
	readonly expiresAt?: number;
}
/**
 * Authenticated Key Attestation claims, including attested_keys and the optional nonce. keySource
 * identifies the authorized signing keys. A standalone signer authorized by the host can have no
 * federation provider. The issuer still checks the surrounding Credential Request proof and
 * nonce.
 */
export interface VerifiedKeyAttestation {
	/**
	 * Includes iat, attested_keys and any nonce to check against the
	 * issuer’s challenge.
	 */
	readonly claims: Readonly<z.infer<typeof claimsSchema>>;
	/** Validated Wallet Provider when federation evidence identified one. */
	readonly provider?: TrustedWalletEntity;
	/** Identifies provider keys or a signer explicitly authorized by the host. */
	readonly keySource: ProviderKeySource | "host";
	/** Exclusive acceptance deadline including JWT clock tolerance and any earlier trust deadline. */
	readonly expiresAt?: number;
}
export async function verifyKeyAttestation(
	jwt: string,
	anchors: TrustAnchorSet,
	options: KeyAttestationVerificationOptions,
): Promise<Result<VerifiedKeyAttestation>> {
	if (options.proofType !== "jwt" && options.proofType !== "attestation")
		return failure("Choose the Credential Request proof type");
	const decoded = decodeApplicationJwt(jwt, options);
	if (!decoded.ok) return decoded;
	const { header, payload } = decoded.value;
	if (payload.aud !== undefined && !options.expectedAudience)
		return failure(
			"An audience-restricted Key Attestation requires the receiving issuer identifier",
		);
	const checked = checkApplicationJwtHeader(
		header,
		typ,
		options.allowedAlgorithms,
		options.algorithmRegistry,
	);
	if (!checked.ok) return checked;
	const parsed = claimsSchema.safeParse(payload);
	if (!parsed.success || (options.proofType === "jwt" && parsed.data.exp === undefined))
		return failure("Invalid Key Attestation claims for this proof type");
	const claims = parsed.data;
	const skew = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
	if (claims.iat > nowSeconds(options.clock) + skew)
		return failure("Key Attestation issuance time is in the future");
	try {
		for (const key of claims.attested_keys) assertPublicJwk(key, options.algorithmRegistry);
	} catch {
		return failure("Key Attestation contains an invalid public key");
	}
	const chain = chainHeader.safeParse(header.trust_chain);
	if (!chain.success) return failure("Malformed Key Attestation trust_chain");
	let id = options.providerId;
	const providerChain = chain.data ?? options.trustChain;
	if (providerChain !== undefined) {
		if (!providerChain[0]) return failure("Empty Key Attestation provider chain");
		const leaf = decodeEntityConfiguration(providerChain[0], options);
		if (!leaf.ok || (id !== undefined && leaf.value.payload.sub !== id))
			return failure("Key Attestation chain does not identify the expected provider");
		id = leaf.value.payload.sub;
	}

	async function verifySigner(
		provider?: TrustedWalletEntity,
	): Promise<Result<VerifiedKeyAttestation>> {
		let signer: KeyAttestationSigner | undefined;
		const resolve = options.resolveSignerKeys;
		if (resolve) {
			try {
				signer = await runAsyncOperation(
					(signal) =>
						resolve(
							{
								header: cloneData(header),
								...(provider && { provider: cloneData(provider) }),
								offline: options.offline === true,
							},
							signal,
						),
					options,
				);
			} catch {
				return failure("Key Attestation signer lookup failed or was cancelled");
			}
		} else if (provider) {
			if (claims.iss !== undefined && claims.iss !== provider.entityId)
				return failure("Key Attestation issuer does not match the authenticated Wallet Provider");
			const keys = await providerSigningKeys(
				provider.trustChain,
				options,
				options.providerKeySource,
			);
			if (!keys.ok) return keys;
			signer = { jwks: keys.value };
		}
		if (!signer || (signer.expiresAt !== undefined && !Number.isFinite(signer.expiresAt)))
			return failure("An authorized Key Attestation signer is required");
		const verified = await runAsyncOperation(
			(signal) =>
				new JwsService({ ...options, signal }).verifyJwt(jwt, signer.jwks, {
					typ: { expected: typ, comparison: "media-type" },
					keyId: "allow-unidentified-keys",
					...(payload.aud !== undefined && options.expectedAudience
						? { audience: { expected: options.expectedAudience, mode: "contains" as const } }
						: {}),
				}),
			options,
		);
		if (!verified.ok) return verified;
		const expiresAt = Math.min(
			claims.exp === undefined ? Infinity : claims.exp + skew,
			provider?.trustChain.expiresAt ?? Infinity,
			signer.expiresAt ?? Infinity,
		);
		if (!(expiresAt > nowSeconds(options.clock)) || operationExhausted(options))
			return failure("Key Attestation signing evidence expired or was cancelled");
		return ok({
			claims,
			...(provider && { provider }),
			keySource: options.resolveSignerKeys ? "host" : (options.providerKeySource ?? "protocol"),
			...(Number.isFinite(expiresAt) && { expiresAt }),
		});
	}
	if (id === undefined) return verifySigner();
	const receipts = new WeakMap<TrustedWalletEntity, VerifiedKeyAttestation>();
	const trusted = await trustedEntity("openid_wallet_provider", id, anchors, options, {
		chain: chain.data,
		policy: "required-when-present",
		async accept(provider) {
			const result = await verifySigner(provider);
			if (!result.ok) return result;
			receipts.set(provider, result.value);
			return ok(true as const);
		},
	});
	if (!trusted.ok) return trusted;
	const receipt = receipts.get(trusted.value);
	return receipt && (receipt.expiresAt ?? Infinity) > nowSeconds(options.clock)
		? ok(receipt)
		: failure("Key Attestation evidence expired during path selection");
}
