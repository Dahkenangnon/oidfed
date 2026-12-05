# @oidfed/wallet

<p align="center">
  <a href="https://www.npmjs.com/package/@oidfed/wallet"><img alt="npm" src="https://img.shields.io/npm/v/@oidfed/wallet.svg" /></a>
  <a href="https://www.npmjs.com/package/@oidfed/wallet"><img alt="downloads" src="https://img.shields.io/npm/dm/@oidfed/wallet.svg" /></a>
  <a href="https://github.com/Dahkenangnon/oidfed/blob/main/packages/wallet/LICENSE"><img alt="license" src="https://img.shields.io/npm/l/@oidfed/wallet.svg" /></a>
  <a href="https://packagephobia.com/result?p=@oidfed/wallet"><img alt="install size" src="https://packagephobia.com/badge?p=@oidfed/wallet" /></a>
  <a href="https://github.com/Dahkenangnon/oidfed/blob/main/scripts/coverage-check.sh"><img alt="coverage" src="https://img.shields.io/badge/coverage-%E2%89%A590%25-brightgreen" /></a>
</p>

<div align="center">
  <img src="https://raw.githubusercontent.com/Dahkenangnon/oidfed/main/apps/shared/assets/wallet.png" alt="@oidfed/wallet banner" width="600" />
</div>

<p align="center">
  <a href="https://www.npmjs.com/package/@oidfed/core">@oidfed/core</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/authority">@oidfed/authority</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/leaf">@oidfed/leaf</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/oidc">@oidfed/oidc</a> &nbsp;•&nbsp;
  <b>@oidfed/wallet</b> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/cli">@oidfed/cli</a>
</p>

Wallet Provider, Credential Verifier Provider, Credential Issuer, and Credential Verifier roles for [OpenID Federation for Wallet Architectures 1.0, Draft 06](https://openid.net/specs/openid-federation-wallet-1_0-06.html).

> **Warning.** Support for Wallet Architectures drafts is experimental. The Credential Verifier Provider role and verifier instance attestations follow [draft 06 §8.1](https://openid.net/specs/openid-federation-wallet-1_0-06.html#section-8.1). Adopting a newer draft may require integration changes and affect interoperability.

Attach these roles to a `Leaf`, `TrustAnchor`, or `Intermediate` in its `roles` option. A holder’s wallet uses `WalletInstance`. An attested terminal uses `CredentialVerifierInstance`. Both clients run directly in the application. For trust discovery, supply a verification engine and pinned Trust Anchors. Core supplies trust-chain validation, metadata policies, key resolution, and replay storage contracts.

Install the standalone wallet package with `pnpm add @oidfed/wallet@4`. To attach a role to a Leaf, install `@oidfed/leaf` alongside it.

The package supports JWT Wallet Attestations, proof-of-possession authentication, federation-backed Request Object checks, supplied chains, offline validation, and credential-format integrations. Your VCI/VP engine owns protocol endpoints, sessions, credential selection, and presentation processing.

See the [wallet API reference](https://oidfed.com/docs/api/wallet) for public roles, signatures, validation contracts, and usage examples.

## Start with your actor

A wallet can verify an incoming presentation request with just its locally configured engine and anchors. For a request by reference, retrieve the JWT from the approved URI before completing it.

```ts
import { WalletInstance, type WalletInstanceConfig } from "@oidfed/wallet";

export async function receiveInline(config: WalletInstanceConfig, clientId: string, jwt: string) {
  const wallet = new WalletInstance(config);
  const prepared = await wallet.prepareAuthorizationRequest({ client_id: clientId, request: jwt });
  if (!prepared.ok) return prepared;
  return wallet.completeAuthorizationRequest(prepared.value, jwt);
}
```

A reader signs the Request Object with its own attested key. Its verifier organization supplies the Entity Identifier. The provider supplies the Verifier Attestation.

```ts
import { CredentialVerifierInstance, type AttestedAuthorizationRequestInput, type WalletInstanceConfig } from "@oidfed/wallet";

export function signAtTerminal(config: WalletInstanceConfig, input: AttestedAuthorizationRequestInput) {
  return new CredentialVerifierInstance(config).createAttestedAuthorizationRequest(input);
}
```

For mobile app setup, see [React Native compatibility](https://oidfed.com/docs/features/11.10.react-native).

All four roles expose `parsePublicationMetadata()` for partial publications and `parseMetadata()` for completed effective metadata. Matching `*PublicationMetadata` types are available from the package entrypoint; see the [metadata reference](https://oidfed.com/docs/api/wallet/reference/type-aliases/WalletProviderMetadata).

## Migrating from 3.0

A role instance can inherit `walletProfile: "draft-06"`. The signed Wallet Attestation may omit `iss` in this profile. Read the validated provider identity from the verification result. If your application specifically needs the signed claim, handle its absence.

```ts
import type { CredentialIssuerRole } from "@oidfed/wallet";

export async function identifyWalletProvider(issuer: CredentialIssuerRole, jwt: string) {
  const result = await issuer.verifyWalletAttestation(jwt);
  if (!result.ok) throw new Error(result.error.description);
  return {
    providerId: result.value.provider.entityId,
    claimedIssuer: result.value.attestation.iss,
  };
}
```

Configure signing keys by role. Use `signing.walletAttestation` for a Wallet Provider, `signing.verifierAttestation` for a Credential Verifier Provider, and `signing.authorizationRequest` for a Credential Verifier. A Credential Issuer delegates credential signing to its issuance engine.

For issuance under Wallet Architectures draft 06, select `walletProfile: "draft-06"` when creating a Wallet Attestation and authenticate the HTTP headers with `authenticateWalletRequest()`. This uses OAuth Client Attestation draft 12. Existing integrations that use OAuth Client Attestation draft 07 can continue to call `authenticateWallet()`.

For credential verification under §8.7, `verifyFederatedCredential()` requires the signing key in the issuer’s current effective inline `openid_credential_issuer.jwks`. A credential whose key has left that set cannot be verified through this API.
