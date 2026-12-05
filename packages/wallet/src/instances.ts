/** Expose federation operations for holder wallets and verifier instances. */

import {
	type BoundFederationOptions,
	bindFederationOptions,
	createClientAttestationProof,
	createClientAttestationRequestHeaders,
	type FederationOptions,
	type TrustAnchorSet,
} from "@oidfed/core";
import type { KeyringEntry } from "@oidfed/crypto";
import type {
	AuthorizationRequestContext,
	AuthorizationRequestCreationOptions,
	AuthorizationRequestOptions,
	PreparedAuthorizationRequest,
	ValidatedWalletRequest,
	WalletAuthorizationRequest,
} from "./authorization-request.js";
import { createDcApiSignature, verifyDcApiRequest } from "./authorization-request.js";
import type { FederatedCredentialVerificationOptions } from "./credential-verification.js";
import type { SignedDcApiRequest } from "./dc-api.js";
import {
	type CredentialIssuerDiscoveryOptions,
	CredentialIssuerRole,
	CredentialVerifierRole,
	WalletProviderRole,
} from "./roles.js";
import { failure, type WalletTrustOptions } from "./trust.js";

/** Reusable crypto, transport and policy settings. Storage and trust anchors are bound to the instance at construction. */
export interface WalletInstanceConfig extends FederationOptions {
	readonly trustAnchors?: TrustAnchorSet;
}

type CallOptions<T extends FederationOptions> = Omit<BoundFederationOptions<T>, "trustAnchors">;

/**
 * A provider-issued Wallet Attestation and the instance signer that proves possession to the
 * receiving Authorization Server. Supply the current request's challenge when required.
 */
export interface WalletAuthenticationHeadersInput {
	/** Signed Wallet Attestation obtained from the provider. */
	readonly attestationJwt: string;
	/** Private-key handle corresponding to the attestation's cnf.jwk. */
	readonly instanceSigner: KeyringEntry;
	/** Issuer identifier of the receiving Authorization Server. */
	readonly audience: string;
	readonly challenge?: string;
	/** Additional signed PoP claims permitted by the OAuth profile. */
	readonly claims?: Readonly<Record<string, unknown>>;
	/** Optional independent DPoP JWT for this HTTP request. */
	readonly dpopJwt?: string;
}

/**
 * Inputs a verifier terminal uses to sign a Request Object with its instance key and attach the
 * provider-issued Verifier Attestation.
 */
export interface AttestedAuthorizationRequestInput {
	/** Organizational verifier named in the provider-issued attestation's sub. */
	readonly verifierId: string;
	readonly request: Readonly<Record<string, unknown>>;
	readonly verifierAttestation: string;
	/** Terminal key corresponding to cnf.jwk in the Verifier Attestation. */
	readonly instanceSigner: KeyringEntry;
}

class CredentialConsumer {
	protected readonly anchors: TrustAnchorSet;
	constructor(protected readonly config: WalletInstanceConfig) {
		this.anchors = config.trustAnchors ?? new Map();
	}
	/** Apply the same bound crypto dependencies and algorithm policy intersection as federation hosts. */
	protected options<T extends BoundFederationOptions>(call: T) {
		return {
			...call,
			...bindFederationOptions(
				{ crypto: this.config, storage: this.config.storage },
				this.config,
				call,
			),
			trustAnchors: this.anchors,
		};
	}
	/** Verify the credential's technical issuer and signing key against the same trusted issuer path
	 * (§8.7). The format adapter verifies the credential, and the framework supplies entitlement
	 * policy. The key must appear in the current effective issuer JWKS. A removed key cannot
	 * establish historical authorization. Offline verification needs the credential's protected chain.
	 * The result's validUntil is an exclusive Unix timestamp in seconds.
	 */
	verifyFederatedCredential(
		credential: string,
		options: CallOptions<FederatedCredentialVerificationOptions>,
	) {
		return CredentialVerifierRole.verifyFederatedCredential(
			credential,
			this.anchors,
			this.options(options),
		);
	}
}

/**
 * The Holder’s wallet software (§5). Operations use local trust settings without publishing a federation identity.
 * See the [wallet workflows](https://oidfed.com/docs/features/16.wallet).
 * @example
 * ```ts
 * import { WalletInstance, type WalletInstanceConfig } from "@oidfed/wallet";
 *
 * export function walletFor(config: WalletInstanceConfig) {
 *   return new WalletInstance(config);
 * }
 * ```
 */
export class WalletInstance extends CredentialConsumer {
	readonly #prepared = new WeakSet<PreparedAuthorizationRequest>();
	readonly #validated = new WeakSet<ValidatedWalletRequest>();

	/** Re-evaluate the provider's federation membership (§8.2). Schedule refreshes in the wallet. */
	discoverWalletProvider(providerId: string, options: CallOptions<WalletTrustOptions> = {}) {
		return WalletProviderRole.discover(providerId, this.anchors, this.options(options));
	}
	/** Resolve one candidate issuer and its Authorization Servers (§8.3), including a candidate from a listing or credential offer. */
	discoverCredentialIssuer(
		issuerId: string,
		options: CallOptions<CredentialIssuerDiscoveryOptions> = {},
	) {
		return CredentialIssuerRole.discover(issuerId, this.anchors, this.options(options));
	}
	/** Validate the organizational verifier's federation metadata (§8.6). A signed request needs separate validation. */
	discoverCredentialVerifier(verifierId: string, options: CallOptions<WalletTrustOptions> = {}) {
		return CredentialVerifierRole.discover(verifierId, this.anchors, this.options(options));
	}
	/** Check the outer request and its retrieval location (§§8.1, 8.6). Pass the original handle to completeAuthorizationRequest on this same wallet instance. */
	async prepareAuthorizationRequest(
		request: WalletAuthorizationRequest,
		options: CallOptions<AuthorizationRequestOptions> = {},
	) {
		const prepared = await CredentialVerifierRole.prepareAuthorizationRequest(
			request,
			this.anchors,
			this.options(options),
		);
		if (prepared.ok) this.#prepared.add(prepared.value);
		return prepared;
	}
	/** Authenticate the signed request under the prepared verifier or terminal path and apply request policies. Use verifyDcApiRequest for signed DC API requests. The wallet owns consent and presentation. */
	async completeAuthorizationRequest(
		prepared: PreparedAuthorizationRequest,
		jwt: string,
		context?: AuthorizationRequestContext,
	) {
		if (!this.#prepared.has(prepared))
			return failure("Request preparation belongs to a different wallet");
		const result = await CredentialVerifierRole.completeAuthorizationRequest(
			prepared,
			jwt,
			context,
		);
		if (result.ok) this.#validated.add(result.value);
		return result;
	}
	/** Check a proposed redirect against the original validated request's current evidence (§7.1.1). */
	validateResponseRedirect(result: ValidatedWalletRequest, uri: string) {
		if (!this.#validated.has(result))
			return failure("Request evidence belongs to a different wallet");
		return CredentialVerifierRole.validateResponseRedirect(result, uri);
	}
	/** Authenticate one DC API signature and bind the request to the origin received from the platform. */
	async verifyDcApiRequest(
		input: SignedDcApiRequest,
		origin: string,
		options: CallOptions<AuthorizationRequestOptions> = {},
		context?: AuthorizationRequestContext,
	) {
		const checked = await verifyDcApiRequest(
			input,
			origin,
			this.anchors,
			this.options(options),
			context,
		);
		if (checked.ok) this.#validated.add(checked.value.result);
		return checked;
	}
	/** Sign a fresh dedicated OAuth draft-12 PoP for the AS and return headers for one PAR or Token request (§8.5.1).
	 * The wallet supplies its provider-issued attestation and sends the returned headers itself.
	 */
	async createWalletAuthenticationHeaders(
		input: WalletAuthenticationHeadersInput,
		options: CallOptions<FederationOptions> = {},
	) {
		const { attestationJwt, instanceSigner, dpopJwt, ...params } = input;
		const settings = this.options(options);
		const proof = await createClientAttestationProof(params, instanceSigner, {
			...settings,
			profile: "draft-12",
		});
		if (!proof.ok) return proof;
		return createClientAttestationRequestHeaders(
			{ attestationJwt, popJwt: proof.value, ...(dpopJwt !== undefined && { dpopJwt }) },
			settings,
		);
	}
}

/** Attested terminal or reader acting for an organizational Credential Verifier (§8.1). */
export class CredentialVerifierInstance extends CredentialConsumer {
	/** Produce this terminal's signature for an OpenID4VP multisigned DC API request. */
	createDcApiSignature(
		input: AttestedAuthorizationRequestInput,
		options: CallOptions<AuthorizationRequestCreationOptions> = {},
	) {
		if (typeof input.verifierAttestation !== "string")
			return failure("A signed Verifier Attestation is required");
		return createDcApiSignature(
			input.verifierId,
			input.request,
			input.instanceSigner,
			this.options(options),
			input.verifierAttestation,
		);
	}
	/** Sign a presentation request with the terminal key and attach the provider's attestation.
	 * The receiving wallet independently verifies both organizations and their authorization (§8.1.2).
	 */
	createAttestedAuthorizationRequest(
		input: AttestedAuthorizationRequestInput,
		options: CallOptions<AuthorizationRequestCreationOptions> = {},
	) {
		return CredentialVerifierRole.createAttestedAuthorizationRequest(
			input.verifierId,
			input.request,
			input.verifierAttestation,
			input.instanceSigner,
			this.options(options),
		);
	}
}
