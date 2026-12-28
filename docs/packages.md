# Choose packages for your application

Install the packages you import. These commands include the Core helpers and Web Crypto adapter used in the guides.

| Goal | Install | Responsibility |
|---|---|---|
| Verify a remote participant | `pnpm add @oidfed/core @oidfed/crypto` | Discover and validate a chain against independently configured anchor keys. |
| Run a Trust Anchor or Intermediate | `pnpm add @oidfed/authority @oidfed/core @oidfed/crypto` | Enroll subordinates, sign statements, and serve federation endpoints. |
| Publish a Leaf | `pnpm add @oidfed/leaf @oidfed/core @oidfed/crypto` | Publish the participant’s signed Entity Configuration. |
| Add OIDC or OAuth to a host | `pnpm add @oidfed/oidc` | Attach provider, relying party, or OAuth roles to the host you chose. |
| Integrate a wallet application | `pnpm add @oidfed/wallet @oidfed/core @oidfed/crypto` | Check wallet federation evidence and attestations. Add a host package when publishing a participant role. |

The SDK uses standard Web APIs and runs on Node.js, Deno, Bun, workerd, Electron, Chromium, Firefox, and WebKit. The [Quickstart](quickstart.md) uses TypeScript in a Node ES module. A verifier supplies a crypto engine and trusted anchor keys. A signing host also supplies a keyring. Use the built-in `@oidfed/crypto/web` adapter for Web Crypto. Install the optional `jose` peer when choosing `@oidfed/crypto/jose`.

See the [software key example](examples/software-crypto.ts), [production key custody](features/11.7.crypto.md), or [API reference](https://oidfed.com/docs/api).

## Specification coverage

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

Guide section numbers refer to Federation 1.0. The two final 1.1 specifications separate the trust framework from its OpenID Connect integration.
