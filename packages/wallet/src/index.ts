/**
 * Compose issuer, verifier and provider roles on federation hosts. Wallet and verifier instances
 * use standalone APIs to check federation evidence and prepare protocol messages.
 * @packageDocumentation
 */

export type {
	AuthenticatedWalletRequest,
	AuthenticateWalletOptions,
	AuthenticateWalletRequestOptions,
	CreateWalletAttestationParams,
	VerifiedWalletAttestation,
	WalletAttestationCreationOptions,
	WalletAttestationVerificationOptions,
} from "./attestation.js";
export { authenticateWalletRequest } from "./attestation.js";
export {
	type AttestationStatusCache,
	type AttestationStatusCacheEntry,
	type AttestationStatusCheck,
	type AttestationStatusClaim,
	AttestationStatusClaimSchema,
	type AttestationStatusInvalidReason,
	type AttestationStatusResult,
	type AttestationStatusValidator,
	type AttestationStatusValidatorOptions,
	createAttestationStatusValidator,
	type StatusListSignerContext,
} from "./attestation-status.js";
export type {
	AuthorizationRequestContext,
	AuthorizationRequestCreationOptions,
	AuthorizationRequestOptions,
	PreparedAuthorizationRequest,
	ValidatedWalletRequest,
	WalletAuthorizationRequest,
} from "./authorization-request.js";
export type {
	CredentialIssuerHint,
	FederatedCredentialError,
	FederatedCredentialVerificationOptions,
	VerifiedCredentialSignature,
	VerifiedFederatedCredential,
} from "./credential-verification.js";
export { combineDcApiSignatures, type DcApiJws, type SignedDcApiRequest } from "./dc-api.js";
export {
	type AttestedAuthorizationRequestInput,
	CredentialVerifierInstance,
	type WalletAuthenticationHeadersInput,
	WalletInstance,
	type WalletInstanceConfig,
} from "./instances.js";
export type {
	KeyAttestationSigner,
	KeyAttestationSignerContext,
	KeyAttestationVerificationOptions,
	VerifiedKeyAttestation,
} from "./key-attestation.js";
export type {
	CredentialIssuerMetadata,
	CredentialIssuerPublicationMetadata,
	CredentialVerifierMetadata,
	CredentialVerifierProviderMetadata,
	CredentialVerifierProviderPublicationMetadata,
	CredentialVerifierPublicationMetadata,
	DcqlQuery,
	WalletProviderMetadata,
	WalletProviderPublicationMetadata,
} from "./metadata.js";
export type { AttestationStatusPolicy } from "./provider-status.js";
export type {
	AttestationVerificationOptions,
	CredentialIssuerDiscoveryOptions,
	CredentialIssuerRoleConfig,
	CredentialVerificationOptions,
	CredentialVerifierProviderRoleConfig,
	CredentialVerifierRoleConfig,
	DiscoveredCredentialIssuer,
	WalletProviderRoleConfig,
	WalletRoleConfig,
} from "./roles.js";
export {
	CredentialIssuerRole,
	CredentialVerifierProviderRole,
	CredentialVerifierRole,
	WalletProviderRole,
} from "./roles.js";
export type { ProviderKeySource, TrustedWalletEntity, WalletTrustOptions } from "./trust.js";
export type {
	VerifiedVerifierAttestation,
	VerifierAttestationCreationOptions,
	VerifierAttestationParams,
	VerifierAttestationStatusPolicy,
} from "./verifier-attestation.js";
