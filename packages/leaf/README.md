# @oidfed/leaf

<p align="center">
  <a href="https://www.npmjs.com/package/@oidfed/leaf"><img alt="npm" src="https://img.shields.io/npm/v/@oidfed/leaf.svg" /></a>
  <a href="https://www.npmjs.com/package/@oidfed/leaf"><img alt="downloads" src="https://img.shields.io/npm/dm/@oidfed/leaf.svg" /></a>
  <a href="https://github.com/Dahkenangnon/oidfed/blob/main/packages/leaf/LICENSE"><img alt="license" src="https://img.shields.io/npm/l/@oidfed/leaf.svg" /></a>
  <a href="https://packagephobia.com/result?p=@oidfed/leaf"><img alt="install size" src="https://packagephobia.com/badge?p=@oidfed/leaf" /></a>
  <a href="https://github.com/Dahkenangnon/oidfed/blob/main/scripts/coverage-check.sh"><img alt="coverage" src="https://img.shields.io/badge/coverage-%E2%89%A590%25-brightgreen" /></a>
</p>

<div align="center">
  <img src="https://raw.githubusercontent.com/Dahkenangnon/oidfed/main/apps/shared/assets/leaf.png" alt="@oidfed/leaf banner" width="600" />
</div>

<p align="center">
  <a href="https://www.npmjs.com/package/@oidfed/core">@oidfed/core</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/authority">@oidfed/authority</a> &nbsp;•&nbsp;
  <b>@oidfed/leaf</b> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/oidc">@oidfed/oidc</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/wallet">@oidfed/wallet</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/cli">@oidfed/cli</a>
</p>

`Leaf` hosts an entity that participates in a federation and publishes its signed Entity Configuration. Attach [OIDC, OAuth, or wallet roles](https://oidfed.com/docs/features/1.1.entity-roles) in `roles` to publish the corresponding protocol metadata under the Leaf's Entity Identifier.

Targets the final [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html) specification and its successor specifications:
* [OpenID Federation 1.1](https://openid.net/specs/openid-federation-1_1-final.html) (protocol-independent layer)
* [OpenID Federation for OpenID Connect 1.1](https://openid.net/specs/openid-federation-connect-1_1-final.html) (protocol-specific layer)

## Install

Choose the command for your preferred JavaScript package manager or runtime:

```bash
# npm
npm install @oidfed/leaf

# pnpm
pnpm add @oidfed/leaf

# yarn
yarn add @oidfed/leaf

# bun
bun add @oidfed/leaf

# Deno (npm packages)
deno add npm:@oidfed/leaf
```

For the OIDC quick start below, also install `@oidfed/oidc` and `@oidfed/crypto`. Configure pinned Trust Anchors on the Leaf before evaluating peers or registering with an OP.

## Quick Start

```ts
import { StaticKeyring, type Signer } from "@oidfed/crypto";
import { createWebCryptoEngine } from "@oidfed/crypto/web";
import { Leaf } from "@oidfed/leaf";
import { OidcRelyingPartyRole } from "@oidfed/oidc";

export async function createRelyingParty(federationSigner: Signer, protocolSigner: Signer) {
  const engine = createWebCryptoEngine(); // The application chooses its backend.
  const keyring = new StaticKeyring({
    signers: { federation: federationSigner, request_object: protocolSigner },
    aliases: { client_assertion: "request_object" },
  });
  const rp = new OidcRelyingPartyRole({
    signing: { requestObject: "request_object", clientAssertion: "client_assertion" },
    metadata: {
      redirect_uris: ["https://rp.example.com/callback"],
      response_types: ["code"],
      client_registration_types: ["automatic", "explicit"],
    },
  });
  const leaf = await Leaf.create({
    entityId: "https://rp.example.com",
    authorityHints: ["https://ta.example.org"],
    crypto: { engine, keyring },
    metadata: { federation_entity: { organization_name: "Example RP" } },
    roles: [rp],
  });
  return { leaf, rp, handleRequest: (request: Request) => leaf.handleRequest(request) };
}
```

The application supplies stable signers and chooses its engine. The host derives managed protocol JWKS from the configured purpose snapshots. `SoftwareSigner` from `@oidfed/crypto/web` is available for software custody; custom signers can retain native or remote key handles. See the [crypto adapter guide](https://oidfed.com/docs/features/11.8.crypto-adapters).

## Entity Collection

> **Warning.** Support for Entity Collection Draft 01 is experimental. Adopting a newer draft may require integration changes and affect interoperability.

Leaves can serve Draft 01 collections through the shared core service. It supports explicit snapshot refresh, filters, informational metadata, language selection, and pagination. See the [Entity Collection guide](https://oidfed.com/docs/features/14.2.collection-operations) for configuration and endpoint integration.

## Documentation

See the [leaf API reference](https://oidfed.com/docs/api/leaf) for public constructors, methods, and configuration contracts.
To publish retired or revoked federation public keys, configure the optional [Historical Keys endpoint](https://oidfed.com/docs/features/7.4.historical-keys).

## License

[Apache-2.0](LICENSE) — see [`NOTICE`](NOTICE) for attribution.
