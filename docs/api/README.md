# API reference

Use the package indexes to find documented public APIs. Reference pages describe callable signatures, configuration contracts, and public class members, with short usage examples where helpful. Shared types, errors, and helpers are imported from `@oidfed/core`. See the [v3 API migration](migration-v3.md).

Authority provides the `TrustAnchor` and `Intermediate` hosts. Leaf provides the `Leaf` host. OIDC and Wallet provide protocol roles that attach to those hosts. See [how to choose a host and compose its roles](../features/1.1.entity-roles.md).

- [Crypto](crypto/README.md): portable crypto engines, signing custody and keyring snapshots.
- [Core](core/README.md): shared federation primitives and services.
- [Authority](authority/README.md): Trust Anchors, Intermediates, and authoritative storage.
- [Leaf](leaf/README.md): participant publication and optional hosted services.
- [OIDC/OAuth](oidc/README.md): protocol roles and federation registration.
- [Wallet](wallet/README.md): federation trust for wallet participants and artifacts.
- [React Native setup for Core and Wallet](react-native.md).

## Reading a result

The API's declared return type matters. `Result<T>` uses `ok` and exposes either `value` or `error`. Trust-chain validation uses `valid` and validation errors. Metadata parsers use `success`. Constructors and assertion-style configuration helpers can throw. Do not treat every API as returning the same error shape.

<!-- oidfed-example -->
```ts
import type { CryptoEngine } from "@oidfed/crypto";
import { entityId, discoverEntity, type TrustAnchorSet } from "@oidfed/core";

export async function findHarbor(engine: CryptoEngine, anchors: TrustAnchorSet) {
  const result = await discoverEntity(entityId("https://harbor.example"), anchors, { engine });
  if (!result.ok) return result;
  // Keep the authenticated discovery result for a subsequent protocol operation.
  return result;
}
```

Signature blocks describe contracts and may refer to neighboring named types; they are not standalone programs. Examples use public package imports. A function parameter in an example is a host-supplied dependency, such as pinned anchor keys or a durable store. Network examples use fictional addresses and need your deployment's URLs and transport configuration.

## From a call to a workflow

The [feature guides](../features/README.md) explain how to select actors, configure trust, connect calls, and maintain the resulting state. A successful schema parse checks shape; a decoded JWT is still unverified; a valid chain alone does not grant application access. Use the operation that establishes the evidence required by your workflow.
