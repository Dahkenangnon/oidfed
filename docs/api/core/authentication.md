# Client and endpoint authentication

Choose endpoint authentication independently from application sessions. Private-key JWT assertions, Client Attestation proofs, challenge storage, and custom method handlers have different trust inputs. Supply the responder's Entity Identifier as the audience; an endpoint URL is not a replacement.

## Choose a Client Attestation profile

Existing callers use OAuth draft 07. Pass `profile: "draft-12"` to issue an attestation with a required `iat` and authenticate it with `authenticateClientAttestationRequest`. The host chooses the profile and proof method using the peer's metadata. A failed verification ends that request. The concatenated serialization belongs to draft 07. [OAuth Client Attestation draft 12, §§4–7](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12#section-4)

For the same token request, an Authorization Server can advertise either or both methods.

| Token authentication method | Request headers | Proof key |
|---|---|---|
| `attest_jwt_client_auth` | `OAuth-Client-Attestation` and `OAuth-Client-Attestation-PoP` | The dedicated JWT uses the attested client key. An additional `DPoP` header uses its own configured DPoP verification policy. |
| `attest_jwt_client_auth_dpop` | `OAuth-Client-Attestation` and `DPoP` | A single request-bound DPoP proof uses the attested client key. |

The example assumes the client already holds an attestation and its matching signing key. Create a fresh proof each time.

<!-- oidfed-example -->
```typescript
import {
  createClientAttestationProof, createClientAttestationRequestHeaders, createDpopProof,
  type FederationOptions, type Result,
} from "@oidfed/core";
import type { KeyringEntry } from "@oidfed/crypto";

function unwrap<T>(result: Result<T>): T {
  if (!result.ok) throw new Error(result.error.description);
  return result.value;
}

export async function tokenRequestHeaders(
  attestationJwt: string, clientKey: KeyringEntry, engine: FederationOptions["engine"],
  method: "attestation_pop_jwt" | "dpop_combined",
  freshness: { challenge?: string; nonce?: string } = {},
) {
  const profile = { engine, profile: "draft-12" } as const;
  const audience = "https://as.example";
  if (method === "attestation_pop_jwt") {
    // The dedicated proof identifies the AS by its issuer identifier.
    const proof = freshness.challenge === undefined ? { audience } : { audience, challenge: freshness.challenge };
    const popJwt = unwrap(await createClientAttestationProof(proof, clientKey, profile));
    return unwrap(createClientAttestationRequestHeaders({ attestationJwt, popJwt }));
  }

  // The combined proof signs the HTTP method and URI using the same client key.
  const request = { endpoint: "authorization-server", method: "POST", url: audience + "/token" } as const;
  const proofOptions = freshness.nonce === undefined ? { engine } : { engine, nonce: freshness.nonce };
  const dpopJwt = unwrap(await createDpopProof(request, clientKey, proofOptions));
  return unwrap(createClientAttestationRequestHeaders({ proofMethod: method, attestationJwt, dpopJwt }));
}
```

On the receiving server, pass the incoming HTTP headers and the client ID from the request when present. Supply the externally visible method and URL from trusted server configuration and request routing. The attester's optional `iss` and protected header are lookup hints. `getAttester` must return public keys for an independently trusted attester. Core supports asymmetric attester signatures.

<!-- oidfed-example -->
```typescript
import {
  authenticateClientAttestationRequest, type DedicatedProofAuthenticationOptions,
  type VerifiedClientAttestationRequest,
} from "@oidfed/core";
import { encodeBase64url, jwkThumbprint, type CryptoEngine } from "@oidfed/crypto";

export async function authenticateTokenRequest(
  headers: Headers, receiver: Pick<DedicatedProofAuthenticationOptions,
    "engine" | "storage" | "clientId" | "getAttester" | "acceptClient">,
  method: "attestation_pop_jwt" | "dpop_combined",
  independentDpop = false,
) {
  const audience = "https://as.example";
  const request = { endpoint: "authorization-server", method: "POST", url: audience + "/token" } as const;
  const policy = { ...receiver, profile: "draft-12", audience } as const;
  // Return the structured error so the route can send the corresponding protocol response.
  return authenticateClientAttestationRequest(headers, method === "dpop_combined"
    ? { ...policy, proofMethod: method, dpop: { request } }
    : { ...policy, ...(independentDpop ? { dpop: { request } } : {}) });
}

// Save this binding with the refresh token at issuance.
export async function refreshBinding(engine: CryptoEngine, verified: VerifiedClientAttestationRequest) {
  const { sub, cnf } = verified.attestation;
  return { clientId: sub, instanceKey: encodeBase64url(await jwkThumbprint(engine, cnf.jwk)) };
}

// On redemption, authenticate the new request before comparing it with the saved binding.
export async function matchesRefreshBinding(
  engine: CryptoEngine, saved: Awaited<ReturnType<typeof refreshBinding>>,
  fresh: VerifiedClientAttestationRequest,
) {
  const current = await refreshBinding(engine, fresh);
  return current.clientId === saved.clientId && current.instanceKey === saved.instanceKey;
}
```

The Authorization Server stores the binding with the refresh token and redeems it only when the comparison succeeds. Independent DPoP may use a different key. The binding comes from the authenticated Client Attestation’s `cnf.jwk`. A profile that specifies another binding must define how to prove it at redemption. [OAuth Client Attestation draft 12 §§10.3 and 13](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12#section-10.3)

For a dedicated proof alongside independent DPoP, also pass `dpop: { request }`. At a protected resource, pass the original request headers, including `Authorization: DPoP <access-token>`. The host authenticates that token, authorizes access to the resource and supplies its value and authenticated `cnf.jkt` as `accessToken` and `tokenKeyThumbprint`. Core matches the presented credential, proof key, token hash, HTTP method and target URI. Set `dpop.allowedAlgorithms` for the proof key. If configured, the general `allowedAlgorithms` list also applies. [RFC 9449 §7](https://www.rfc-editor.org/rfc/rfc9449.html#section-7)

DPoP freshness uses the proof's `iat` by default. Add `expectedNonce` to require an exact server nonce as well. To use the server's clock for freshness, pass `dpop: { request, freshness: { mode: "nonce", verify } }`. The host callback authenticates the nonce for this request and returns `ok({ issuedAt, expiresAt })` in Unix seconds. Its expiry and any earlier proof expiry bound acceptance. This mode replaces `expectedNonce` and `maxAgeSeconds`. [RFC 9449 §4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)

In draft 12, `acceptClient` returns `true` to accept, `false` to deny, or `{ error: "use_fresh_attestation" }` when the host needs a more recently issued attestation.

Core consumes one-time proofs after verifying the request and applying `acceptClient`. When both proofs are present, it claims the dedicated proof first. That claim remains consumed if the DPoP claim fails. Create fresh proofs for a retry. Choosing `freshness-only` permits reuse within the validity window. A replay-store or crypto-provider failure is a server error.

Use `fetchAttestationChallenges` to read both the dedicated challenge and the DPoP nonce, or `fetchAttestationChallenge` for just the dedicated challenge. Keep the latest values for each server. An authorization server sends a fresh challenge or nonce with its `400` response. A protected resource sends the corresponding header and identifies the error in the `WWW-Authenticate` challenge of its `401` response. [OAuth Client Attestation draft 12 §6](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12#section-6)

The `client_attestation_pop_methods_supported` field advertises an additional attestation signal at an Authorization Server or resource. Its `none` value allows omission of the signal. Token endpoint client authentication uses `token_endpoint_auth_methods_supported`. [OAuth Client Attestation draft 12 §§7.5–7.6](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12#section-7.5)

## `authenticateClientAttestation`

[Source](../../../packages/core/src/client-attestation.ts)

Verify an attestation and proof pair with attester trust, audience, freshness, replay, and the required host acceptance policy. Handle the returned failure before accepting the client.

```typescript signature
authenticateClientAttestation(attestationJwt: string, popJwt: string, options: AuthenticateClientAttestationOptions): Promise<Result<VerifiedClientAttestation, ClientAttestationError>>;
```

## `AuthenticateClientAttestationOptions`

[Source](../../../packages/core/src/client-attestation.ts)

Trust, freshness, audience, and replay settings for client-attestation authentication.

```typescript signature
interface AuthenticateClientAttestationOptions
	extends Omit<ClientAttestationVerificationOptions, "expectedAudience"> {
	readonly allowedProofAlgorithms?: readonly string[];
	readonly audience: string;
	readonly clientId?: string;
	readonly expectedChallenge?: string;
	readonly maxProofAgeSeconds?: number;

	readonly freshness?: ClientAttestationFreshness;
	readonly replay?: ClientAttestationReplay;
	readonly acceptClient: (
		verified: VerifiedClientAttestation,
		signal?: AbortSignal,
	) => boolean | Promise<boolean>;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `allowedProofAlgorithms?` | `readonly string[]` | Proof-of-possession signing algorithms. An explicit general protocol allowlist further restricts this list. |
| `audience` | `string` | Expected recipient identity. Federation endpoint assertions use the responder's Entity Identifier, not its URL origin. |
| `clientId?` | `string` | Optional expected client instance identifier; it must match the verified attestation subject. |
| `expectedChallenge?` | `string` | Challenge value the verifier expects to see in the proof. |
| `maxProofAgeSeconds?` | `number` | Maximum accepted age in seconds of the proof's iat. |
| `freshness?` | `ClientAttestationFreshness` | Attestation freshness policy: a maximum iat age or host-verified challenge. This is separate from proof replay protection. |
| `replay?` | `ClientAttestationReplay` | Proof replay policy using an atomic JWT identifier store, challenge consumption, or freshness alone. |
| `acceptClient` | `( verified: VerifiedClientAttestation, signal?: AbortSignal, ) => boolean \| Promise<boolean>` | Final host acceptance policy after cryptographic attestation and proof verification. |
| `signal?` | `AbortSignal` | Cancellation signal for the waiting caller and cooperative work started by this operation. |
| `httpTimeoutMs?` | `number` | Timeout in milliseconds for bounded transport or host callbacks; defaults to 10000. |
| `clock?` | `Clock` | NumericDate time source; omitted clocks use the runtime's current time. |
| `trustResolution?` | `import("./trust-chain/assessment.js").TrustResolutionSource` | Acquisition source; protocol consumers still validate the returned subject chain. |
| `chainSelection?` | `ChainSelectionStrategy` | Select among validated candidates eligible for the current operation. |
| `authentication?` | `EndpointClientAuthentication` | Authentication settings for the endpoint or outgoing request described by this contract. |
| `getEndpointAuthentication?` | `EndpointAuthenticationProvider` | Select authentication for each outgoing federation endpoint request. Mutually exclusive with authentication. |
| `additionalParameters?` | `EndpointAdditionalParameters` | Extension selectors for outgoing requests; reserved names and conflicting fixed selectors are rejected. |
| `trustMarkVerification?` | `TrustMarkVerificationOptions` | Issuer-evidence and accreditation-resolution options for evaluating published Trust Marks. |
| `trustMarkIssuerKeys?` | `ReadonlyMap<string, JWKSet>` | Independently supplied issuer keys for evaluating published Trust Marks. |
| `trustMarkProfiles?` | `readonly TrustMarkProfile[]` | Explicitly recognized framework JWT types and their optional claim-validation policies. |
| `offline?` | `boolean` | Disallow network access when only supplied evidence is permitted. |
| `httpClient?` | `HttpClient` | Host HTTP transport; defaults to the runtime's fetch implementation. |
| `entityConfigurations?` | `ReadonlyMap<string, string> \| undefined` | Subject Entity Configuration JWTs used during chain validation; signatures and identity bindings still need validation. |
| `storage?` | `FederationStorage \| undefined` | Storage for standalone calls. Hosted calls inherit storage from their entity. |
| `logger?` | `Logger` | Optional host logger. Library calls are message-only, nonblocking, and protected from sink failures. |
| `clockSkewSeconds?` | `number` | Allowed time-claim leeway in seconds; the default verifier allowance is 60 seconds. |
| `maxChainDepth?` | `number` | Maximum recursive discovery depth; defaults to 8. |
| `maxChainLength?` | `number` | Maximum statements in a validated chain, including both ECs. Default: 100; resource policy, not a protocol limit. |
| `maxResolutionSteps?` | `number` | Maximum eligible branch expansions per resolution, including reused statements. Default: 1000. |
| `maxAuthorityHints?` | `number` | Maximum authority hints examined for an entity; defaults to 10. |
| `maxConcurrentFetches?` | `number` | Maximum concurrent fetches during chain traversal and collection refresh; defaults to 6. |
| `cacheMaxTtlSeconds?` | `number` | Fetched EC and Subordinate Statement cache retention cap in seconds; defaults to 3600 and is bounded by the statement's `exp`. Applies to statement fetchers using a cache. |
| `maxResponseBytes?` | `number` | Maximum response or decoded token size in bytes for APIs applying this limit; the shared default is 524288. |
| `blockedCIDRs?` | `string[]` | Additional blocked IP ranges applied by URL fetch validation. |
| `allowedHosts?` | `string[]` | Optional exact hostname allowlist applied before outbound fetching. |
| `authorityHintFilter?` | `(hint: URL, subject: EntityId) => boolean` | Host predicate for accepting an authority hint before traversal. |
| `understoodCriticalClaims?` | `ReadonlySet<string>` | Extension claim names the application actually understands and processes; unknown critical claims are rejected. |
| `maxTotalFetches?` | `number` | Maximum HTTP client calls; discovery helpers share the allowance across discovery and candidate validation. Cached and supplied statements use no allowance. Core accepts zero. Default: 50. |
| `customPolicyOperators?` | `readonly PolicyOperatorDefinition[]` | Federation-defined policy operators in addition to the seven standard ones. Forwarded to `resolveMetadataPolicy` and `applyMetadataPolicy` during trust-chain validation. |
| `customConstraintChecks?` | `readonly ConstraintCheckDefinition[]` | Federation-defined constraints checked against authenticated chains. Unknown names are ignored. |
| `trustChain?` | `readonly string[]` | Supplied or validated Trust Chain, in the representation declared by this contract. |
| `allowedAttestationAlgorithms?` | `readonly string[]` | Attestation signing algorithms. An explicit general protocol allowlist further restricts this list. |
| `getAttester` | `( issuer: string, header: Readonly<Record<string, unknown>>, signal: AbortSignal, ) => Result<TrustedClientAttester> \| Promise<Result<TrustedClientAttester>>` | The issuer and header are unverified lookup hints, never trust evidence. |

## `authenticatedEndpointCaller`

[Source](../../../packages/core/src/endpoint-authentication.ts)

Read authentication context established for a request by the endpoint authentication layer.

```typescript signature
authenticatedEndpointCaller(request: Request): string | undefined;
```

## `authenticateEndpointRequest`

[Source](../../../packages/core/src/endpoint-authentication.ts)

Shared credential verification for Authority, Leaf, and Collection endpoints.

```typescript signature
authenticateEndpointRequest(request: Request, form: URLSearchParams, config: EndpointAuthenticationConfig, options: FederationOptions): Promise<Result<string | undefined, EndpointAuthenticationError>>;
```

## `ClientAssertionOptions`

[Source](../../../packages/core/src/jose/client-assertion.ts)

Lifetime, clock, timeout, and cancellation settings for creating a client assertion.

```typescript signature
interface ClientAssertionOptions
	extends Pick<FederationOptions, "signal" | "httpTimeoutMs" | "engine"> {
	readonly expiresInSeconds?: number;
	/** NumericDate clock used for iat and exp. */
	readonly clock?: Clock;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `expiresInSeconds?` | `number` | Assertion lifetime in seconds; defaults to 60 and must be finite and positive. |
| `clock?` | `Clock` | NumericDate time source; omitted clocks use the runtime's current time. |
| `signal?` | `AbortSignal` | Cancellation signal for the waiting caller and cooperative work started by this operation. |
| `httpTimeoutMs?` | `number` | Timeout in milliseconds for bounded transport or host callbacks; defaults to 10000. |

## `ClientAttestation`

[Source](../../../packages/core/src/client-attestation.ts)

Draft-07 claims, including the confirmation key. For draft 12, `ClientInstanceAttestation` requires `iat` and accepts an optional `iss`.

```typescript signature
type ClientAttestation = z.infer<typeof AttestationSchema>;
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `iss` | `string` | Issuer of the signed artifact. Its required identity relationship depends on the artifact being validated. |
| `sub` | `string` | Client instance identifier attested by the issuer. |
| `exp` | `number` | Expiration time as a finite NumericDate in seconds since the Unix epoch. |
| `cnf` | `{ [key: string]: unknown; jwk: JWK; }` | Public confirmation JWK binding the attestation to the client instance's proof key. |
| `iat?` | `undefined \| number` | Issuance time as a finite NumericDate in seconds since the Unix epoch. |
| `nbf?` | `undefined \| number` | NumericDate before which the JWT must not be accepted. |
| `wallet_name?` | `undefined \| string` | Human-readable wallet name published in relying-party metadata. |
| `wallet_link?` | `undefined \| string` | URL for wallet information published in relying-party metadata. |

## `ClientAttestationError`

[Source](../../../packages/core/src/client-attestation.ts)

Protocol error for the host's authentication response.

```typescript signature
interface ClientAttestationError extends FederationError {
	readonly attestationError?:
		| "invalid_dpop_proof"
		| "use_dpop_nonce"
		| "use_attestation_challenge"
		| "use_fresh_attestation"
		| "invalid_client_attestation";
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `attestationError?` | `\| "invalid_dpop_proof" \| "use_dpop_nonce" \| "use_attestation_challenge" \| "use_fresh_attestation" \| "invalid_client_attestation"` | Indicates which credential, challenge or DPoP nonce the client needs to replace. |
| `code` | `FederationErrorCode \| InternalErrorCode` | Error code for the failure; use the declared union for the allowed values. |
| `description` | `string` | Human-readable explanation or informational description, according to the owning contract. |
| `cause?` | `unknown` | Original diagnostic cause, when retained. Do not expose it directly in an HTTP error response. |
| `remoteError?` | `{ readonly code: string; readonly status: number }` | Untrusted responder details; code remains a typed local classification. |

## `ClientAttestationFreshness`

[Source](../../../packages/core/src/client-attestation.ts)

Policy for deciding whether attestation evidence is recent enough.

```typescript signature
type ClientAttestationFreshness =
	| { readonly mode: "iat"; readonly maxAgeSeconds?: number }
	| {
			readonly mode: "challenge";
			readonly verify: (
				challenge: string,
				signal: AbortSignal,
			) => Result<VerifiedAttestationChallenge> | Promise<Result<VerifiedAttestationChallenge>>;
	  };
```

## `clientAttestationHeaders`

[Source](../../../packages/core/src/client-attestation.ts)

Build the HTTP header representation of a Client Attestation and proof pair.

```typescript signature
clientAttestationHeaders(attestationJwt: string, popJwt: string): Result<Headers>;
```

## `ClientAttestationOptions`

[Source](../../../packages/core/src/client-attestation.ts)

Shared federation settings and an optional chain used by client-attestation operations.

```typescript signature
interface ClientAttestationOptions extends FederationOptions {
	readonly profile?: "draft-07";
	readonly trustChain?: readonly string[];
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `trustChain?` | `readonly string[]` | Supplied or validated Trust Chain, in the representation declared by this contract. |
| `trustResolution?` | `import("./trust-chain/assessment.js").TrustResolutionSource` | Acquisition source; protocol consumers still validate the returned subject chain. |
| `chainSelection?` | `ChainSelectionStrategy` | Select among validated candidates eligible for the current operation. |
| `authentication?` | `EndpointClientAuthentication` | Authentication settings for the endpoint or outgoing request described by this contract. |
| `getEndpointAuthentication?` | `EndpointAuthenticationProvider` | Select authentication for each outgoing federation endpoint request. Mutually exclusive with authentication. |
| `additionalParameters?` | `EndpointAdditionalParameters` | Extension selectors for outgoing requests; reserved names and conflicting fixed selectors are rejected. |
| `trustMarkVerification?` | `TrustMarkVerificationOptions` | Issuer-evidence and accreditation-resolution options for evaluating published Trust Marks. |
| `trustMarkIssuerKeys?` | `ReadonlyMap<string, JWKSet>` | Independently supplied issuer keys for evaluating published Trust Marks. |
| `trustMarkProfiles?` | `readonly TrustMarkProfile[]` | Explicitly recognized framework JWT types and their optional claim-validation policies. |
| `offline?` | `boolean` | Disallow network access when only supplied evidence is permitted. |
| `httpClient?` | `HttpClient` | Host HTTP transport; defaults to the runtime's fetch implementation. |
| `entityConfigurations?` | `ReadonlyMap<string, string> \| undefined` | Subject Entity Configuration JWTs used during chain validation; signatures and identity bindings still need validation. |
| `clock?` | `Clock` | NumericDate time source; omitted clocks use the runtime's current time. |
| `storage?` | `FederationStorage \| undefined` | Storage for standalone calls. Hosted calls inherit storage from their entity. |
| `logger?` | `Logger` | Optional host logger. Library calls are message-only, nonblocking, and protected from sink failures. |
| `httpTimeoutMs?` | `number` | Timeout in milliseconds for bounded transport or host callbacks; defaults to 10000. |
| `clockSkewSeconds?` | `number` | Allowed time-claim leeway in seconds; the default verifier allowance is 60 seconds. |
| `maxChainDepth?` | `number` | Maximum recursive discovery depth; defaults to 8. |
| `maxChainLength?` | `number` | Maximum statements in a validated chain, including both ECs. Default: 100; resource policy, not a protocol limit. |
| `maxResolutionSteps?` | `number` | Maximum eligible branch expansions per resolution, including reused statements. Default: 1000. |
| `maxAuthorityHints?` | `number` | Maximum authority hints examined for an entity; defaults to 10. |
| `maxConcurrentFetches?` | `number` | Maximum concurrent fetches during chain traversal and collection refresh; defaults to 6. |
| `cacheMaxTtlSeconds?` | `number` | Fetched EC and Subordinate Statement cache retention cap in seconds; defaults to 3600 and is bounded by the statement's `exp`. Applies to statement fetchers using a cache. |
| `signal?` | `AbortSignal` | Cancellation signal for the waiting caller and cooperative work started by this operation. |
| `maxResponseBytes?` | `number` | Maximum response or decoded token size in bytes for APIs applying this limit; the shared default is 524288. |
| `blockedCIDRs?` | `string[]` | Additional blocked IP ranges applied by URL fetch validation. |
| `allowedHosts?` | `string[]` | Optional exact hostname allowlist applied before outbound fetching. |
| `authorityHintFilter?` | `(hint: URL, subject: EntityId) => boolean` | Host predicate for accepting an authority hint before traversal. |
| `understoodCriticalClaims?` | `ReadonlySet<string>` | Extension claim names the application actually understands and processes; unknown critical claims are rejected. |
| `maxTotalFetches?` | `number` | Maximum HTTP client calls; discovery helpers share the allowance across discovery and candidate validation. Cached and supplied statements use no allowance. Core accepts zero. Default: 50. |
| `customPolicyOperators?` | `readonly PolicyOperatorDefinition[]` | Federation-defined policy operators in addition to the seven standard ones. Forwarded to `resolveMetadataPolicy` and `applyMetadataPolicy` during trust-chain validation. |
| `customConstraintChecks?` | `readonly ConstraintCheckDefinition[]` | Federation-defined constraints checked against authenticated chains. Unknown names are ignored. |

## `ClientAttestationReplay`

[Source](../../../packages/core/src/client-attestation.ts)

Replay-protection settings for attestation proofs.

```typescript signature
type ClientAttestationReplay =
	| { readonly mode: "jti" }
	| {
			readonly mode: "challenge";
			readonly consume: (
				challenge: string,
				expiresAt: number,
				signal: AbortSignal,
			) => boolean | Promise<boolean>;
	  }
	| { readonly mode: "freshness-only" };
```

## `ClientAttestationVerificationOptions`

[Source](../../../packages/core/src/client-attestation.ts)

Receiver binding for an attestation that supplies aud (RFC 7519 §4.1.3).

```typescript signature
interface ClientAttestationVerificationOptions extends ClientAttestationOptions {
	readonly expectedAudience?: string;
	readonly allowedAttestationAlgorithms?: readonly string[];
	/** The issuer and header are unverified lookup hints, never trust evidence. */
	readonly getAttester: (
		issuer: string,
		header: Readonly<Record<string, unknown>>,
		signal: AbortSignal,
	) => Result<TrustedClientAttester> | Promise<Result<TrustedClientAttester>>;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `expectedAudience?` | `string` | Recipient identity used for checking a present aud claim or a required proof audience. |
| `allowedAttestationAlgorithms?` | `readonly string[]` | Attestation signing algorithms. An explicit general protocol allowlist further restricts this list. |
| `getAttester` | `( issuer: string, header: Readonly<Record<string, unknown>>, signal: AbortSignal, ) => Result<TrustedClientAttester> \| Promise<Result<TrustedClientAttester>>` | The issuer and header are unverified lookup hints, never trust evidence. |
| `trustChain?` | `readonly string[]` | Supplied or validated Trust Chain, in the representation declared by this contract. |
| `trustResolution?` | `import("./trust-chain/assessment.js").TrustResolutionSource` | Acquisition source; protocol consumers still validate the returned subject chain. |
| `chainSelection?` | `ChainSelectionStrategy` | Select among validated candidates eligible for the current operation. |
| `authentication?` | `EndpointClientAuthentication` | Authentication settings for the endpoint or outgoing request described by this contract. |
| `getEndpointAuthentication?` | `EndpointAuthenticationProvider` | Select authentication for each outgoing federation endpoint request. Mutually exclusive with authentication. |
| `additionalParameters?` | `EndpointAdditionalParameters` | Extension selectors for outgoing requests; reserved names and conflicting fixed selectors are rejected. |
| `trustMarkVerification?` | `TrustMarkVerificationOptions` | Issuer-evidence and accreditation-resolution options for evaluating published Trust Marks. |
| `trustMarkIssuerKeys?` | `ReadonlyMap<string, JWKSet>` | Independently supplied issuer keys for evaluating published Trust Marks. |
| `trustMarkProfiles?` | `readonly TrustMarkProfile[]` | Explicitly recognized framework JWT types and their optional claim-validation policies. |
| `offline?` | `boolean` | Disallow network access when only supplied evidence is permitted. |
| `httpClient?` | `HttpClient` | Host HTTP transport; defaults to the runtime's fetch implementation. |
| `entityConfigurations?` | `ReadonlyMap<string, string> \| undefined` | Subject Entity Configuration JWTs used during chain validation; signatures and identity bindings still need validation. |
| `clock?` | `Clock` | NumericDate time source; omitted clocks use the runtime's current time. |
| `storage?` | `FederationStorage \| undefined` | Storage for standalone calls. Hosted calls inherit storage from their entity. |
| `logger?` | `Logger` | Optional host logger. Library calls are message-only, nonblocking, and protected from sink failures. |
| `httpTimeoutMs?` | `number` | Timeout in milliseconds for bounded transport or host callbacks; defaults to 10000. |
| `clockSkewSeconds?` | `number` | Allowed time-claim leeway in seconds; the default verifier allowance is 60 seconds. |
| `maxChainDepth?` | `number` | Maximum recursive discovery depth; defaults to 8. |
| `maxChainLength?` | `number` | Maximum statements in a validated chain, including both ECs. Default: 100; resource policy, not a protocol limit. |
| `maxResolutionSteps?` | `number` | Maximum eligible branch expansions per resolution, including reused statements. Default: 1000. |
| `maxAuthorityHints?` | `number` | Maximum authority hints examined for an entity; defaults to 10. |
| `maxConcurrentFetches?` | `number` | Maximum concurrent fetches during chain traversal and collection refresh; defaults to 6. |
| `cacheMaxTtlSeconds?` | `number` | Fetched EC and Subordinate Statement cache retention cap in seconds; defaults to 3600 and is bounded by the statement's `exp`. Applies to statement fetchers using a cache. |
| `signal?` | `AbortSignal` | Cancellation signal for the waiting caller and cooperative work started by this operation. |
| `maxResponseBytes?` | `number` | Maximum response or decoded token size in bytes for APIs applying this limit; the shared default is 524288. |
| `blockedCIDRs?` | `string[]` | Additional blocked IP ranges applied by URL fetch validation. |
| `allowedHosts?` | `string[]` | Optional exact hostname allowlist applied before outbound fetching. |
| `authorityHintFilter?` | `(hint: URL, subject: EntityId) => boolean` | Host predicate for accepting an authority hint before traversal. |
| `understoodCriticalClaims?` | `ReadonlySet<string>` | Extension claim names the application actually understands and processes; unknown critical claims are rejected. |
| `maxTotalFetches?` | `number` | Maximum HTTP client calls; discovery helpers share the allowance across discovery and candidate validation. Cached and supplied statements use no allowance. Core accepts zero. Default: 50. |
| `customPolicyOperators?` | `readonly PolicyOperatorDefinition[]` | Federation-defined policy operators in addition to the seven standard ones. Forwarded to `resolveMetadataPolicy` and `applyMetadataPolicy` during trust-chain validation. |
| `customConstraintChecks?` | `readonly ConstraintCheckDefinition[]` | Federation-defined constraints checked against authenticated chains. Unknown names are ignored. |

## `createAttestationChallengeHandler`

[Source](../../../packages/core/src/attestation-challenge.ts)

Create a POST-only challenge handler around the host's issuance callback. The callback receives a bounded cancellation signal; issuance failures produce a generic HTTP 500 response. The host owns challenge generation, expiration, and any one-time consumption.

```typescript signature
createAttestationChallengeHandler(issue: (request: Request, signal: AbortSignal) => string | AttestationChallenges | Promise<string | AttestationChallenges>, options: FederationOptions): (request: Request) => Promise<Response>;
```

## `createAttestationChallengeResponse`

[Source](../../../packages/core/src/attestation-challenge.ts)

Create a JSON response containing the supplied challenge and `Cache-Control: no-store`. Empty challenges and values containing carriage returns or newlines throw `TypeError`. The host generates and tracks the challenge.

```typescript signature
createAttestationChallengeResponse(value: string | AttestationChallenges): Response;
```

## `createClientAssertion`

[Source](../../../packages/core/src/jose/client-assertion.ts)

Create a `private_key_jwt` assertion with `iss` and `sub` set to `clientId`, a single `aud`, a fresh random `jti`, and `iat`/`exp`. The default lifetime is 60 seconds. Invalid identifiers, clocks, or lifetimes reject before signing; signing is bounded by timeout and cancellation. Federation endpoint clients and OIDC/OAuth clients share this helper.

```typescript signature
createClientAssertion(clientId: string, audience: string, signer: KeyringEntry, options: ClientAssertionOptions): Promise<string>;
```

## `createClientAttestation`

[Source](../../../packages/core/src/client-attestation.ts)

Sign with the attester's key. Draft 12 allows the issuer hint to be omitted and supplies the current issuance time by default.

```typescript signature
createClientAttestation(issuer: string, params: CreateClientAttestationParams, signer: KeyringEntry, options: ClientAttestationOptions): Promise<Result<string>>;
createClientAttestation(issuer: string | undefined, params: CreateClientAttestationParams, signer: KeyringEntry, options: ClientInstanceAttestationOptions): Promise<Result<string>>;
```

## `CreateClientAttestationParams`

[Source](../../../packages/core/src/client-attestation.ts)

Subject, confirmation key, expiry, and additional claims for creating a client attestation.

```typescript signature
interface CreateClientAttestationParams {
	readonly subject: string;
	readonly confirmationKey: JWK;
	readonly expiresAt: number;
	readonly claims?: Readonly<Record<string, unknown>>;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `subject` | `string` | Subject identity for the statement, mark, or authentication being processed. |
| `confirmationKey` | `JWK` | Public key bound to the client instance by the attestation. |
| `expiresAt` | `number` | Expiration or eligibility deadline as a NumericDate in seconds; the owning API defines the evidence it bounds. |
| `claims?` | `Readonly<Record<string, unknown>>` | Claims associated with the artifact or selected for this operation. |

## `createClientAttestationProof`

[Source](../../../packages/core/src/client-attestation.ts)

Each invocation creates a new jti. Reuse the attestation, never its proof.

```typescript signature
createClientAttestationProof(params: CreateClientAttestationProofParams, signer: KeyringEntry, options: ClientAttestationOptions): Promise<Result<string>>;
createClientAttestationProof(params: Omit<CreateClientAttestationProofParams, "clientId">, signer: KeyringEntry, options: ClientInstanceAttestationOptions): Promise<Result<string>>;
```

## `CreateClientAttestationProofParams`

[Source](../../../packages/core/src/client-attestation.ts)

Client identity, audience, and signing inputs for an attestation proof of possession.

```typescript signature
interface CreateClientAttestationProofParams {
	readonly clientId: string;
	readonly audience: string;
	readonly challenge?: string;
	readonly claims?: Readonly<Record<string, unknown>>;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `clientId` | `string` | Client Entity Identifier used as the assertion issuer and subject. |
| `audience` | `string` | Expected recipient identity. Federation endpoint assertions use the responder's Entity Identifier, not its URL origin. |
| `challenge?` | `string` | Challenge supplied for attestation freshness or proof replay checks. |
| `claims?` | `Readonly<Record<string, unknown>>` | Claims associated with the artifact or selected for this operation. |

## `createEndpointAuthenticatedHandler`

[Source](../../../packages/core/src/endpoint-authentication.ts)

Wrap an endpoint handler with method, POST form, and credential checks. The caller matches the route before invoking the wrapper. Set `route.fixedQuery` to identify routing parameters for form conflict checks and `route.operationParameterNames` to supply the hosted operation's selectors.

```typescript signature
createEndpointAuthenticatedHandler(config: EndpointAuthenticationConfig, inner: (request: Request) => Promise<Response>, options: FederationOptions, nativeMethod?: "GET" | "POST", unorderedParameters?: readonly string[], route?: { readonly fixedQuery?: URLSearchParams; readonly operationParameterNames?: readonly string[] }): (request: Request) => Promise<Response>;
```

## `CustomEndpointClientAuthentication`

[Source](../../../packages/core/src/endpoint-client.ts)

A host-supplied authentication method for an outgoing federation endpoint request.

```typescript signature
interface CustomEndpointClientAuthentication {
	readonly method: string;
	/** Responder Entity Identifier for credential audience binding; do not infer it from the URL origin. */
	readonly audience: string;
	readonly prepare: (input: Readonly<{
		endpoint: string;
		audience: string;
		signal: AbortSignal;
	}>) => {
		readonly parameters?: Readonly<Record<string, string>>;
		readonly headers?: Readonly<Record<string, string>>;
	} | Promise<{
		readonly parameters?: Readonly<Record<string, string>>;
		readonly headers?: Readonly<Record<string, string>>;
	}>;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `method` | `string` | Authentication method or native HTTP method, as specified by this contract. |
| `audience` | `string` | Expected recipient identity. Federation endpoint assertions use the responder's Entity Identifier, not its URL origin. |
| `prepare` | `( input: Readonly<{ endpoint: string; audience: string; signal: AbortSignal }>, ) => \| { readonly parameters?: Readonly<Record<string, string>>; readonly headers?: Readonly<Record<string, string>>; } \| Promise<{ readonly parameters?: Readonly<Record<string, string>>; readonly headers?: Readonly<Record<string, string>>; }>` | Prepare authentication headers or form fields for the exact endpoint and configured audience. |

## `EndpointAuthentication`

[Source](../../../packages/core/src/endpoint-authentication.ts)

Custom endpoint authentication methods and the hook for obtaining trusted transport evidence.

```typescript signature
interface EndpointAuthentication {
	readonly methods?: Readonly<Record<string, EndpointAuthenticationMethod>>;
	/** May return evidence synchronously or asynchronously; failures reject authentication. */
	readonly transportEvidence?: (request: Request) => unknown | Promise<unknown>;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `methods?` | `Readonly<Record<string, EndpointAuthenticationMethod>>` | Own-name registry of custom authentication methods; private_key_jwt and none are handled by core. |
| `transportEvidence?` | `(request: Request) => unknown \| Promise<unknown>` | May return evidence synchronously or asynchronously; failures reject authentication. |

## `EndpointAuthenticationConfig`

[Source](../../../packages/core/src/endpoint-authentication.ts)

Accepted methods and verification dependencies for a federation endpoint.

```typescript signature
interface EndpointAuthenticationConfig {
	readonly receiverEntityId: string;
	readonly methods: readonly string[];

	readonly getClientFederationJwks?: (client: EntityId) => Promise<JWKSet | undefined>;
	readonly allowedAlgorithms?: readonly string[];
	readonly extensions?: EndpointAuthentication;
	readonly operationParameterNames?: readonly string[];
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `receiverEntityId` | `string` | Entity Identifier of the receiving endpoint used as the client-assertion audience. |
| `methods` | `readonly string[]` | Authentication methods accepted by the endpoint; include none to permit anonymous requests. |
| `getClientFederationJwks?` | `(client: EntityId) => Promise<JWKSet \| undefined>` | Look up independently trusted Federation Entity Keys for the authenticating client. |
| `allowedAlgorithms?` | `readonly string[]` | Optional algorithm allowlist, applied in addition to the library's supported algorithms. |
| `extensions?` | `EndpointAuthentication` | Host authentication-method implementations and optional transport evidence. |
| `operationParameterNames?` | `readonly string[]` | Selectors that require a matching form value when present in a POST URL. |

## `EndpointAuthenticationContext`

[Source](../../../packages/core/src/endpoint-client.ts)

Request context from traversal; standalone clients may not know the responder identity.

```typescript signature
interface EndpointAuthenticationContext {
	readonly endpoint: string;
	/** Entity Identifier from the calling operation, never inferred from the endpoint origin. */
	readonly responder?: EntityId;
	readonly signal?: AbortSignal;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `endpoint` | `string` | Serving or remote endpoint URL; request extension contexts use status, list, or retrieval instead. |
| `responder?` | `EntityId` | Known hosting entity identity and anchor role used to bind serving and authentication behavior. |
| `signal?` | `AbortSignal` | Cancellation signal for the waiting caller and cooperative work started by this operation. |

## `EndpointAuthenticationError`

[Source](../../../packages/core/src/endpoint-authentication.ts)

Controlled protocol response from a host authentication verifier.

```typescript signature
interface EndpointAuthenticationError extends FederationError {
	readonly authenticationResponse?: {
		readonly error: "invalid_client" | "invalid_client_attestation" | "invalid_dpop_proof" | "use_dpop_nonce" | "use_attestation_challenge" | "use_fresh_attestation";
		readonly status?: 400 | 401;
		readonly scheme?: "Bearer" | "DPoP";
		readonly headers?: Readonly<Record<string, string>>;
	};
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `authenticationResponse?` | `{ readonly error: \| "invalid_client" \| "invalid_client_attestation" \| "invalid_dpop_proof" \| "use_dpop_nonce" \| "use_attestation_challenge" \| "use_fresh_attestation"; readonly status?: 400 \| 401; readonly scheme?: "Bearer" \| "DPoP"; readonly headers?: Readonly<Record<string, string>>; }` | Approved authentication error details used when constructing the HTTP response. |
| `code` | `FederationErrorCode \| InternalErrorCode` | Error code for the failure; use the declared union for the allowed values. |
| `description` | `string` | Human-readable explanation or informational description, according to the owning contract. |
| `cause?` | `unknown` | Original diagnostic cause, when retained. Do not expose it directly in an HTTP error response. |
| `remoteError?` | `{ readonly code: string; readonly status: number }` | Untrusted responder details; code remains a typed local classification. |

A resource advertising both schemes can set `authenticationResponse: { status: 401, scheme: "DPoP", error: "use_fresh_attestation", headers: { "WWW-Authenticate": "Bearer, DPoP" } }` for a request authenticated with DPoP. The result is `Bearer, DPoP error="use_fresh_attestation"`. DPoP proof and nonce errors always use the DPoP challenge.

## `endpointAuthenticationErrorResponse`

[Source](../../../packages/core/src/endpoint-authentication.ts)

Render only approved authentication headers; arbitrary host errors remain private.

```typescript signature
endpointAuthenticationErrorResponse(error: EndpointAuthenticationError): Response;
```

## `EndpointAuthenticationInput`

[Source](../../../packages/core/src/endpoint-authentication.ts)

Request information supplied to endpoint authentication.

```typescript signature
interface EndpointAuthenticationInput {
	readonly signal?: AbortSignal;
	readonly receiverEntityId: string;
	readonly parameters: Readonly<Record<string, readonly string[]>>;
	readonly headers: Readonly<Record<string, string>>;
	/** Supplied by the host transport integration, never inferred from identity headers. */
	readonly transport?: unknown;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `signal?` | `AbortSignal` | Cancellation signal for the waiting caller and cooperative work started by this operation. |
| `receiverEntityId` | `string` | Entity Identifier of the receiving endpoint used as the client-assertion audience. |
| `parameters` | `Readonly<Record<string, readonly string[]>>` | Detached request form values, preserving repeated values for custom verification. |
| `headers` | `Readonly<Record<string, string>>` | HTTP request headers supplied to the custom verifier. |
| `transport?` | `unknown` | Supplied by the host transport integration, never inferred from identity headers. |

## `EndpointAuthenticationMethod`

[Source](../../../packages/core/src/endpoint-authentication.ts)

A registered authentication method and the parameters or headers it understands.

```typescript signature
interface EndpointAuthenticationMethod {
	readonly parameters?: readonly string[];
	readonly headers?: readonly string[];
	readonly detect?: (input: EndpointAuthenticationInput) => boolean;
	readonly authenticate: (input: EndpointAuthenticationInput) => Result<{
		entityId: string;
	}, EndpointAuthenticationError> | Promise<Result<{
		entityId: string;
	}, EndpointAuthenticationError>>;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `parameters?` | `readonly string[]` | Credential parameter names this custom method recognizes. They must be carried in the POST form rather than the URL. |
| `headers?` | `readonly string[]` | HTTP credential header names this custom method recognizes. |
| `detect?` | `(input: EndpointAuthenticationInput) => boolean` | Return whether the request contains credentials belonging to this authentication method. |
| `authenticate` | `( input: EndpointAuthenticationInput, ) => \| Result<{ entityId: string }, EndpointAuthenticationError> \| Promise<Result<{ entityId: string }, EndpointAuthenticationError>>` | Verify this method's credentials and return the authenticated Entity Identifier or a controlled error. |

## `EndpointAuthenticationProvider`

[Source](../../../packages/core/src/endpoint-client.ts)

Return undefined to request anonymous access. Failure never falls back to anonymous access.

```typescript signature
type EndpointAuthenticationProvider = (
	context: Readonly<EndpointAuthenticationContext>,
) => EndpointClientAuthentication | undefined | Promise<EndpointClientAuthentication | undefined>;
```

## `EndpointClientAuthentication`

[Source](../../../packages/core/src/endpoint-client.ts)

Authentication settings for an outgoing federation endpoint request.

```typescript signature
type EndpointClientAuthentication = PrivateKeyJwtEndpointAuthentication | CustomEndpointClientAuthentication;
```

## `endpointCredentialParameterNames`

[Source](../../../packages/core/src/endpoint-authentication.ts)

Credentials declared by authentication methods belong in the POST form, never the URL.

```typescript signature
endpointCredentialParameterNames(extensions?: EndpointAuthentication): ReadonlySet<string>;
```

## `fetchAttestationChallenge`

[Source](../../../packages/core/src/attestation-challenge.ts)

POST to a challenge endpoint and return its nonempty `attestation_challenge` value. The request requires HTTP 200, rejects redirects, and does not cache a challenge or retry the protected operation automatically.

```typescript signature
fetchAttestationChallenge(endpoint: string, options: FederationOptions): Promise<Result<string>>;
```

## `invokeVerificationPolicy`

[Source](../../../packages/core/src/client-attestation.ts)

Bound application verification hooks and release the caller promptly on cancellation.

```typescript signature
invokeVerificationPolicy<T>(policy: (context: T, signal?: AbortSignal) => boolean | Promise<boolean>, context: T, options: FederationOptions, operation?: string): Promise<Result<true>>;
```

## `parseClientAttestationHeaders`

[Source](../../../packages/core/src/client-attestation.ts)

Fetch Headers combines duplicates; combined values fail the single-JWT grammar.

```typescript signature
parseClientAttestationHeaders(headers: Headers, options?: Pick<FederationOptions, "maxResponseBytes">): Result<{ attestationJwt: string; popJwt: string; }, ClientAttestationError>;
```

## `parseConcatenatedClientAttestation`

[Source](../../../packages/core/src/client-attestation.ts)

ACA §7.2 syntax parsing; authenticate the returned pair before accepting its claims.

```typescript signature
parseConcatenatedClientAttestation(value: string, options?: Pick<ClientAttestationOptions, "maxResponseBytes">): Result<{ attestationJwt: string; popJwt: string; }>;
```

## `PrivateKeyJwtEndpointAuthentication`

[Source](../../../packages/core/src/endpoint-client.ts)

Client identity, responder audience, and signing credentials for `private_key_jwt` authentication.

```typescript signature
interface PrivateKeyJwtEndpointAuthentication {
	readonly method: "private_key_jwt";
	readonly clientId: string;
	/** Entity Identifier of the responder, which may differ from the endpoint origin (§8.8). */
	readonly audience: string;
	readonly signer: KeyringEntry;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `method` | `"private_key_jwt"` | Authentication method or native HTTP method, as specified by this contract. |
| `clientId` | `string` | Client Entity Identifier used as the assertion issuer and subject. |
| `audience` | `string` | Expected recipient identity. Federation endpoint assertions use the responder's Entity Identifier, not its URL origin. |
| `signer` | `KeyringEntry` | Signing capability and its public algorithm/key identifier. Private-key custody stays with the implementation. |

## `readAttestationChallenge`

[Source](../../../packages/core/src/attestation-challenge.ts)

A returned challenge replaces the previous challenge for the next request (draft-07 §8.1).

```typescript signature
readAttestationChallenge(headers: Headers): Result<string | undefined>;
```

## `serializeClientAttestation`

[Source](../../../packages/core/src/client-attestation.ts)

Syntactic serialization only; receivers must authenticate the pair.

```typescript signature
serializeClientAttestation(attestationJwt: string, popJwt: string): Result<string>;
```

## `TrustedClientAttester`

[Source](../../../packages/core/src/client-attestation.ts)

Verification keys accepted for an attester, with an optional trust-evidence deadline.

```typescript signature
interface TrustedClientAttester {
	readonly allowUnidentifiedKeys?: boolean;
	readonly jwks: JWKSet;
	/** Expiry of the attester's trust evidence, independently of the attestation lifetime. */
	readonly expiresAt?: number;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `allowUnidentifiedKeys?` | `boolean` | When enabled, try unlabeled attester keys after exact JWT `kid` matches, within the verification candidate limit. |
| `jwks` | `JWKSet` | JSON Web Key Set. The owning API determines whether these are Federation Entity Keys or protocol keys. |
| `expiresAt?` | `number` | Expiration or eligibility deadline as a NumericDate in seconds; the owning API defines the evidence it bounds. |

## `validateEndpointAuthentication`

[Source](../../../packages/core/src/endpoint-authentication.ts)

Validate the endpoint's method configuration and extension handlers before accepting requests.

```typescript signature
validateEndpointAuthentication(config: EndpointAuthenticationConfig): EndpointAuthenticationConfig;
```

## `VerifiedAttestationChallenge`

[Source](../../../packages/core/src/client-attestation.ts)

Challenge evidence returned after verification.

```typescript signature
interface VerifiedAttestationChallenge {
	readonly issuedAt: number;
	readonly expiresAt: number;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `issuedAt` | `number` | Issuance time as a NumericDate in seconds. |
| `expiresAt` | `number` | Expiration or eligibility deadline as a NumericDate in seconds; the owning API defines the evidence it bounds. |

## `VerifiedClientAssertion`

[Source](../../../packages/core/src/jose/client-auth.ts)

The client identity and claims obtained from a verified client assertion.

```typescript signature
interface VerifiedClientAssertion {
	readonly clientId: string;
	readonly issuedAt?: number;
	readonly expiresAt: number;
	readonly jti: string;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `clientId` | `string` | Client Entity Identifier used as the assertion issuer and subject. |
| `issuedAt?` | `number` | Issuance time as a NumericDate in seconds. |
| `expiresAt` | `number` | Expiration or eligibility deadline as a NumericDate in seconds; the owning API defines the evidence it bounds. |
| `jti` | `string` | JWT identifier used for replay protection, scoped to issuer and audience. |

## `VerifiedClientAttestation`

[Source](../../../packages/core/src/client-attestation.ts)

The attestation and proof information returned after successful client authentication.

```typescript signature
interface VerifiedClientAttestation<T = ClientAttestation> {
	readonly attestation: T;
	readonly attester: TrustedClientAttester;
	/** Current verification deadline, including trust and proof freshness where applicable. */
	readonly expiresAt: number;
}
```

Fields (including inherited fields):

| Field | Declared type | Description |
|---|---|---|
| `attestation` | `T` | Verified client-attestation claims and their confirmation key. |
| `attester` | `TrustedClientAttester` | Independently trusted attester identity, public keys, and evidence deadline. |
| `expiresAt` | `number` | Expiration or eligibility deadline as a NumericDate in seconds; the owning API defines the evidence it bounds. |

## `verifyClientAssertion`

[Source](../../../packages/core/src/jose/client-auth.ts)

Verify a `private_key_jwt` client assertion against the client's JWKS and expected audience.

```typescript signature
verifyClientAssertion(assertion: string, jwks: JWKSet, expectedAudience: string, options: JwsServiceOptions & { clockSkewSeconds?: number; clock?: Clock; allowedAlgorithms?: readonly string[]; storage?: FederationStorage | undefined; signal?: AbortSignal; httpTimeoutMs?: number; }): Promise<Result<VerifiedClientAssertion, FederationError>>;
```

## `verifyClientAttestation`

[Source](../../../packages/core/src/client-attestation.ts)

Verify the attestation JWT against an independently trusted attester and the configured freshness policy. Authentication also requires the instance's proof.

```typescript signature
verifyClientAttestation(jwt: string, options: ClientAttestationVerificationOptions): Promise<Result<VerifiedClientAttestation, ClientAttestationError>>;
verifyClientAttestation(jwt: string, options: ClientInstanceVerificationOptions): Promise<Result<VerifiedClientAttestation<ClientInstanceAttestation>, ClientAttestationError>>;
```

The policies below receive verified caller identity and sanitized parameters. See [the endpoint authentication guide](../../features/7.5.endpoint-authentication.md).

## `FederationEndpointOperation`

```typescript signature
type FederationEndpointOperation =
	| "fetch"
	| "list"
	| "extended-list"
	| "resolve"
	| "collection"
	| "historical-keys"
	| "subordinate-events"
	| "trust-mark"
	| "trust-mark-list"
	| "trust-mark-status"
	| "custom";
```

## `EndpointAuthorizationInput`

```typescript signature
interface EndpointAuthorizationInput {
	readonly endpoint: FederationEndpointOperation;
	readonly receiverEntityId: string;
	readonly caller: string | undefined;
	readonly parameters: Readonly<Record<string, readonly string[] | undefined>>;
	readonly signal: AbortSignal;
}
```

## `EndpointAuthorizationPolicy`

```typescript signature
type EndpointAuthorizationPolicy = (
	input: Readonly<EndpointAuthorizationInput>,
) => boolean | Promise<boolean>;
```
