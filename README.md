![OidFed](./apps/shared/assets/banners/root.png)

# oidfed

Build OpenID Federation trust infrastructure in JavaScript and TypeScript. Choose a federation host for each Entity Identifier. A Trust Anchor, an Intermediate Authority, or a Leaf takes on the entity's federation responsibilities and publishes its signed Entity Configuration.

Attach the protocol roles your application needs to that host. Roles contribute metadata and can provide handlers. `@oidfed/oidc` supplies OpenID Connect and OAuth roles. `@oidfed/wallet` supplies Wallet Provider, Credential Issuer, and Credential Verifier roles. Use `@oidfed/core` on its own for operations such as trust-chain validation, metadata policy, and Trust Mark verification.

The libraries use standard transport APIs such as `Request` and `Response`. Applications supply crypto operations and signing custody through explicit contracts, using Web Crypto or their chosen backend. The same package test suite runs on Node.js, Deno, Bun, workerd (the Cloudflare Workers runtime), Electron, Chromium, Firefox, and WebKit.

> [!IMPORTANT]
> Post-quantum signatures are opt-in. OidFed supports ML-DSA-44, ML-DSA-65, and ML-DSA-87 for federation statements on compatible runtimes. Confirm peer support and HTTP size limits before switching a signer. [Configure ML-DSA](docs/features/11.7.crypto.md#post-quantum-signatures)

## Implemented specifications and features

| Specification | Implementation |
|---|---|
| [OpenID Federation 1.1](https://openid.net/specs/openid-federation-1_1-final.html) | Entity Configuration and Subordinate Statement signing and verification; trust-chain discovery and validation; metadata policies and constraints; Trust Mark issuance, validation, status, listing, and delegation; federation endpoints. |
| [OpenID Federation for OpenID Connect 1.1](https://openid.net/specs/openid-federation-connect-1_1-final.html) | OIDC and OAuth entity metadata, with automatic and explicit OIDC client registration. |
| [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html) | The combined trust framework and OIDC/OAuth functionality from which the two 1.1 specifications were separated. |
| [Extended Subordinate Listing 1.0, Draft 03](https://openid.net/specs/openid-federation-extended-listing-1_0-03.html) | Opaque `from` / `next` pagination, repeated Trust Mark type filters, audit timestamps, and selected Subordinate Statement claims. |
| [Subordinate Events Endpoint 1.0, Draft 01](https://openid.net/specs/openid-federation-subordinate-events-1_0-01.html) | Signed subordinate event history, transactional lifecycle recording, and verified event retrieval. |
| [Entity Collection Endpoint 1.0, Draft 01](https://openid.net/specs/openid-federation-entity-collection-1_0-01.html) | Discovery of direct and indirect subordinates, with filters, informational metadata, language selection, and opaque pagination. Federation Entities and independent applications can serve the endpoint. |
| [Wallet Architectures 1.0, Draft 06](https://openid.net/specs/openid-federation-wallet-1_0-06.html) | Wallet and verifier providers, issuer and verifier roles, Wallet and Key Attestation checks, and trust in credential issuers through their current published keys. |

> **Warning.** Support for the draft extensions listed above is experimental and targets the revisions shown. Adopting a newer draft may require changes to application code or configuration and may affect interoperability with other implementations.

The two Federation 1.1 specifications separate the functionality defined in 1.0 and introduce no new functionality. Optional endpoints and registration features require the corresponding metadata and configuration; see the package documentation below.

See the [OpenID Federation ecosystem](https://oidfed.com/ecosystem/) for related specifications, implementations, and deployment examples.

## Packages

| Package | Use it for |
|---|---|
| [`@oidfed/crypto`](https://oidfed.com/docs/api/crypto) | Portable crypto engines, signing custody, keyring snapshots and compact JWS utilities; independent of existing host crypto APIs. |
| [`@oidfed/core`](https://oidfed.com/docs/api/core) | Entity Statements, trust-chain resolution and validation, metadata policy, Trust Marks, Entity Collection, and the shared storage contract. |
| [`@oidfed/authority`](https://oidfed.com/docs/api/authority) | Trust Anchors and Intermediates: subordinate management, statement issuance, and federation endpoint handlers. |
| [`@oidfed/leaf`](https://oidfed.com/docs/api/leaf) | Leaf Entity Configurations and trust-chain discovery. |
| [`@oidfed/oidc`](https://oidfed.com/docs/api/oidc) | OIDC and OAuth roles composed into an authority or leaf, with federation registration for OPs and RPs. |
| [`@oidfed/wallet`](https://oidfed.com/docs/api/wallet) | Wallet ecosystem roles, trust discovery, Wallet Attestations, presentation request policies, and credential-format integrations. |

Install the host and protocol packages your application uses. Add Core or Crypto directly when your code imports them.

## Usage

Create a Trust Anchor with your [crypto engine and federation keyring](https://oidfed.com/docs/api/crypto).

```sh
pnpm add @oidfed/authority @oidfed/core
```

```ts
import { TrustAnchor } from "@oidfed/authority";
import { MemoryFederationStorage, type CryptoContext } from "@oidfed/core";

export async function createAnchor(crypto: CryptoContext) {
  const entityId = "https://anchor.example";
  const anchor = await TrustAnchor.create({
    entityId,
    crypto,
    storage: new MemoryFederationStorage({ namespace: entityId }),
    metadata: {
      federation_entity: {
        federation_fetch_endpoint: `${entityId}/fetch`,
        federation_list_endpoint: `${entityId}/list`,
      },
    },
  });
  return anchor;
}
```

Create the anchor once at startup with `const anchor = await createAnchor(crypto)`, then serve each request through `await anchor.handleRequest(request)` over HTTPS. Configure [durable storage](https://oidfed.com/docs/features/11.6.storage-adapters) for deployment.

### Attach a protocol role

This Leaf publishes OIDC Relying Party metadata under its own Entity Identifier. Supply independently trusted anchors and a keyring with the federation signing purpose and the `request_object` and `client_assertion` protocol signing purposes.

```sh
pnpm add @oidfed/leaf @oidfed/oidc @oidfed/core
```

```ts
import type { CryptoContext, TrustAnchorSet } from "@oidfed/core";
import { Leaf } from "@oidfed/leaf";
import { OidcRelyingPartyRole } from "@oidfed/oidc";

export async function createRelyingParty(crypto: CryptoContext, trustAnchors: TrustAnchorSet) {
  const entityId = "https://rp.example";
  const rp = new OidcRelyingPartyRole({
    signing: { requestObject: "request_object", clientAssertion: "client_assertion" },
    metadata: {
      redirect_uris: [`${entityId}/callback`],
      response_types: ["code"],
      client_registration_types_supported: ["automatic", "explicit"],
    },
  });
  const leaf = await Leaf.create({
    entityId,
    authorityHints: ["https://anchor.example"],
    crypto,
    trustAnchors,
    metadata: { federation_entity: { organization_name: "Example RP" } },
    roles: [rp],
  });
  return { leaf, rp };
}
```

Use the Leaf's `handleRequest()` to serve federation requests, and call the role from your OIDC application. The [host and role guide](https://oidfed.com/docs/features/1.1.entity-roles) explains how to choose an appropriate host. The [participant walkthrough](https://oidfed.com/#quickstart) shows how to publish, enroll, and monitor a Leaf for your chosen OIDC or Wallet role.

## Resources

- [Documentation](https://oidfed.com/docs) and [v3 migration guide](https://oidfed.com/docs/features/11.9.migration-v3)
- [Demo federations](https://fed.oidfed.com) and [Explorer](https://explore.oidfed.com)
- [Learn OpenID Federation](https://learn.oidfed.com)
- [Security policy](https://github.com/Dahkenangnon/oidfed/blob/main/SECURITY.md) and [Contributing](https://github.com/Dahkenangnon/oidfed/blob/main/CONTRIBUTING.md)
- [Discuss your federation integration](mailto:dah.kenangnon@gmail.com)
