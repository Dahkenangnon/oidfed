# @oidfed/authority

<p align="center">
  <a href="https://www.npmjs.com/package/@oidfed/authority"><img alt="npm" src="https://img.shields.io/npm/v/@oidfed/authority.svg" /></a>
  <a href="https://www.npmjs.com/package/@oidfed/authority"><img alt="downloads" src="https://img.shields.io/npm/dm/@oidfed/authority.svg" /></a>
  <a href="https://github.com/Dahkenangnon/oidfed/blob/main/packages/authority/LICENSE"><img alt="license" src="https://img.shields.io/npm/l/@oidfed/authority.svg" /></a>
  <a href="https://packagephobia.com/result?p=@oidfed/authority"><img alt="install size" src="https://packagephobia.com/badge?p=@oidfed/authority" /></a>
  <a href="https://github.com/Dahkenangnon/oidfed/blob/main/scripts/coverage-check.sh"><img alt="coverage" src="https://img.shields.io/badge/coverage-%E2%89%A590%25-brightgreen" /></a>
</p>

<div align="center">
  <img src="https://raw.githubusercontent.com/Dahkenangnon/oidfed/main/apps/shared/assets/authority.png" alt="@oidfed/authority banner" width="600" />
</div>

<p align="center">
  <a href="https://www.npmjs.com/package/@oidfed/core">@oidfed/core</a> &nbsp;•&nbsp;
  <b>@oidfed/authority</b> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/leaf">@oidfed/leaf</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/oidc">@oidfed/oidc</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/wallet">@oidfed/wallet</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/cli">@oidfed/cli</a>
</p>

`TrustAnchor` and `Intermediate` host federation authorities. Use them to manage subordinates, issue statements, serve federation endpoints, and enforce policy. If the same entity also acts as an OP, an OAuth authorization server, or a wallet participant, attach the corresponding protocol role in the host's `roles` option. See the [host and role guide](https://oidfed.com/docs/features/1.1.entity-roles).

Targets the final [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html) specification and its successor specifications:
* [OpenID Federation 1.1](https://openid.net/specs/openid-federation-1_1-final.html) (protocol-independent layer)
* [OpenID Federation for OpenID Connect 1.1](https://openid.net/specs/openid-federation-connect-1_1-final.html) (protocol-specific layer)
* [Extended Subordinate Listing, Draft 03](https://openid.net/specs/openid-federation-extended-listing-1_0-03.html)
* [Subordinate Events, Draft 01](https://openid.net/specs/openid-federation-subordinate-events-1_0-01.html)
* [Entity Collection, Draft 01](https://openid.net/specs/openid-federation-entity-collection-1_0-01.html)

> **Warning.** Support for these draft extensions is experimental. Adopting a newer draft may require integration changes and affect interoperability.

## Install

Choose the command for your preferred JavaScript package manager or runtime:

```bash
# npm
npm install @oidfed/authority

# pnpm
pnpm add @oidfed/authority

# yarn
yarn add @oidfed/authority

# bun
bun add @oidfed/authority

# Deno (npm packages)
deno add npm:@oidfed/authority
```

## Quick Start

Install the Authority, its Core memory storage adapter, and the crypto package for the keyring and Web Crypto engine.

```bash
npm install @oidfed/authority @oidfed/core @oidfed/crypto
```

```ts
import { StaticKeyring, type Signer } from "@oidfed/crypto";
import { createWebCryptoEngine } from "@oidfed/crypto/web";
import { TrustAnchor } from "@oidfed/authority";
import { MemoryFederationStorage } from "@oidfed/core";

export async function createAuthority(federationSigner: Signer) {
  const engine = createWebCryptoEngine(); // Choose or inject a backend in the application.
  const authority = await TrustAnchor.create({
    entityId: "https://ta.example.org",
    crypto: { engine, keyring: new StaticKeyring({ signers: { federation: federationSigner } }) },
    storage: new MemoryFederationStorage({ namespace: "https://ta.example.org" }),
    metadata: { federation_entity: {
      federation_fetch_endpoint: "https://ta.example.org/federation_fetch",
      federation_list_endpoint: "https://ta.example.org/federation_list",
    } },
  });
  return { authority, handleRequest: (request: Request) => authority.handleRequest(request) };
}
```

A basic keyring is enough for authority signing. Configure `crypto.history` when exposing historical-key features; `historicalKeysFromKeyring` in core converts a rotating keyring's lifecycle records. The host schedules propagation and retirement. See the [key rollover guide](https://oidfed.com/docs/features/9.5.key-rollover).

Federation endpoint `private_key_jwt` authentication uses `AuthorityConfig.clientKeyProvider`
to resolve a caller's public Federation Entity Keys. Omit it to use the default
subordinate-storage lookup, which reads the caller’s subordinate record asynchronously and returns its Federation Entity Keys.
Authenticated federation endpoints require `storage.replay`. Claims are checked and
atomically recorded before the endpoint runs; production processes serving the same
authority must share replay state.

Authorities can publish signed subordinate histories through the optional
[Subordinate Events endpoint](https://oidfed.com/docs/features/13.1.subordinate-events#lifecycle-recording-and-endpoint-responses).

HTTP routes follow the URLs advertised in `metadata.federation_entity`. The
Entity Configuration route is derived from the configured Entity Identifier path,
and fetch/list/optional federation endpoints are served on the advertised
endpoint URL paths.

## Entity Collection

Trust Anchors and Intermediates can serve Draft 01 collections through the shared core service. Refresh snapshots explicitly, then query them with filters, informational claims, language selection, and pagination. See the [Entity Collection guide](https://oidfed.com/docs/features/14.2.collection-operations) for configuration and endpoint integration.

## Documentation

For a detailed API reference, subordinate management APIs, and unified storage adapter setups, see the [authority API reference](https://oidfed.com/docs/api/authority) file.

## License

[Apache-2.0](LICENSE) — see [`NOTICE`](NOTICE) for attribution.
