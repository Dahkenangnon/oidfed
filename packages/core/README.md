# @oidfed/core

<p align="center">
  <a href="https://www.npmjs.com/package/@oidfed/core"><img alt="npm" src="https://img.shields.io/npm/v/@oidfed/core.svg" /></a>
  <a href="https://www.npmjs.com/package/@oidfed/core"><img alt="downloads" src="https://img.shields.io/npm/dm/@oidfed/core.svg" /></a>
  <a href="https://github.com/Dahkenangnon/oidfed/blob/main/packages/core/LICENSE"><img alt="license" src="https://img.shields.io/npm/l/@oidfed/core.svg" /></a>
  <a href="https://packagephobia.com/result?p=@oidfed/core"><img alt="install size" src="https://packagephobia.com/badge?p=@oidfed/core" /></a>
  <a href="https://github.com/Dahkenangnon/oidfed/blob/main/scripts/coverage-check.sh"><img alt="coverage" src="https://img.shields.io/badge/coverage-%E2%89%A590%25-brightgreen" /></a>
</p>

<div align="center">
  <img src="https://raw.githubusercontent.com/Dahkenangnon/oidfed/main/apps/shared/assets/core.png" alt="@oidfed/core banner" width="600" />
</div>

<p align="center">
  <b>@oidfed/core</b> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/authority">@oidfed/authority</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/leaf">@oidfed/leaf</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/oidc">@oidfed/oidc</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/wallet">@oidfed/wallet</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/cli">@oidfed/cli</a>
</p>

Federation primitives for JavaScript — entity statements, trust chain resolution, metadata policy, and cryptographic verification. The foundational layer for OpenID Federation 1.0 deployments.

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
npm install @oidfed/crypto @oidfed/core

# pnpm
pnpm add @oidfed/crypto @oidfed/core

# yarn
yarn add @oidfed/crypto @oidfed/core

# bun
bun add @oidfed/crypto @oidfed/core

# Deno (npm packages)
deno add npm:@oidfed/crypto npm:@oidfed/core
```

## Quick Start

Pass your verification engine in `options.engine`. An incomplete discovery result means the search stopped early.

```ts
import {
  entityId,
  type FederationOptions,
  type JWKSet,
  resolveTrustChains,
  validateTrustChain,
  createTrustAnchorSet,
} from "@oidfed/core";

// Obtain these keys through an independently trusted configuration process.
export async function inspectParticipant(taKeys: JWKSet, options: FederationOptions) {
  const trustAnchors = createTrustAnchorSet([
    { entityId: "https://ta.example.org", jwks: taKeys },
  ]);

  const result = await resolveTrustChains(
    entityId("https://leaf.example.com"),
    trustAnchors,
    options,
  );

  if (result.incomplete) {
    console.warn(result.errors);
    return;
  }

  for (const chain of result.chains) {
    const validated = await validateTrustChain(chain.statements, trustAnchors, {
      ...options,
      entityConfigurations: chain.entityConfigurations,
    });
    if (validated.valid) {
      console.log(validated.chain.resolvedMetadata);
    }
  }
}
```

## Subordinate Events

Core provides event schemas, media types, and a client that verifies signed histories against trusted authority keys. See the [core guide](https://oidfed.com/docs/features/13.1.subordinate-events#retrieve-and-verify-a-history-response) for request and verification options.

## Entity Collection

Core provides the Draft 01 collection service and HTTP client. The service supports explicit snapshot refresh, filters, informational metadata, language selection, and pagination. Independent applications can use it to serve collections. See the [Entity Collection guide](https://oidfed.com/docs/features/14.2.collection-operations) for standalone providers and the HTTP client.

## Documentation

For a detailed API reference, configuration options, and core architectural guides, see the [core API reference](https://oidfed.com/docs/api/core) file.

For mobile app setup, see [React Native compatibility](https://oidfed.com/docs/features/11.10.react-native).

## License

[Apache-2.0](LICENSE) — see [`NOTICE`](NOTICE) for attribution.
