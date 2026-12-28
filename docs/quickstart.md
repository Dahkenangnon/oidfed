# Publish a Leaf and verify its trust chain

Run a Trust Anchor and one participant in a single process. The anchor signs a statement about the Leaf. A verifier checks that statement against the anchor key you supplied and reads the resulting metadata.

## Install and run

Use Node.js 24.23 with pnpm. In an empty directory, install the libraries:

```sh
pnpm add @oidfed/authority @oidfed/leaf @oidfed/core @oidfed/crypto
```

Save this file as `quickstart.mts`. All requests go directly to the two local handlers, so the example needs no DNS or HTTPS server.

<!-- oidfed-example -->
```ts
import { TrustAnchor } from "@oidfed/authority";
import { createTrustAnchorSet, discoverEntity, MemoryFederationStorage, type HttpClient } from "@oidfed/core";
import { StaticKeyring } from "@oidfed/crypto";
import { createWebCryptoEngine, SoftwareSigner } from "@oidfed/crypto/web";
import { Leaf } from "@oidfed/leaf";

const engine = createWebCryptoEngine();
async function hostKeys(kid: string) {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"],
  );
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const signer = new SoftwareSigner({ ...jwk, kty: "EC", alg: "ES256", kid });
  return { engine, keyring: new StaticKeyring({ signers: { federation: signer } }) };
}

const anchorId = "https://anchor.example";
const anchorKeys = await hostKeys("anchor");
const anchor = await TrustAnchor.create({
  entityId: anchorId, crypto: anchorKeys,
  storage: new MemoryFederationStorage({ namespace: anchorId }),
  metadata: { federation_entity: {
    federation_fetch_endpoint: anchorId + "/fetch", federation_list_endpoint: anchorId + "/list",
  } },
});
// We control this anchor. In a deployment, obtain the pin from your trust framework.
const pins = createTrustAnchorSet([{
  entityId: anchor.entityId, jwks: (await anchorKeys.keyring.entry("federation")).publishedJwks,
}]);
const leafKeys = await hostKeys("leaf");
const leaf = await Leaf.create({
  entityId: "https://leaf.example", crypto: leafKeys,
  authorityHints: [anchor.entityId], trustAnchors: pins,
  metadata: { federation_entity: { organization_name: "Example Library" } },
});
await anchor.registerSubordinate({
  entityId: leaf.entityId, jwks: (await leafKeys.keyring.entry("federation")).publishedJwks,
  entityTypes: ["federation_entity"],
});

const httpClient: HttpClient = (input, init) => {
  const request = new Request(input, init);
  const origin = new URL(request.url).origin;
  if (origin === leaf.entityId) return leaf.handleRequest(request);
  if (origin === anchor.entityId) return anchor.handleRequest(request);
  throw new Error("Unexpected destination: " + origin);
};
const result = await discoverEntity(leaf.entityId, pins, { engine, httpClient });
if (!result.ok) throw new Error(result.error.description);
console.log(JSON.stringify({
  metadata: result.value.resolvedMetadata,
  expiresAt: result.value.trustChain.expiresAt,
}));
```

```sh
node quickstart.mts
```

The output includes `metadata.federation_entity.organization_name` set to `"Example Library"` and a future `expiresAt` Unix timestamp. The Leaf publishes the name. The verifier accepts it after validating the path to the pinned anchor.

Each run generates fresh keys and discards its membership records on exit. For a deployed host, configure [key custody](features/11.7.crypto.md), [durable storage](features/11.6.storage-adapters.md), and [HTTPS](features/11.5.http-wiring.md). To try sign-in across processes, follow the [local federation demo](../examples/federation/README.md) for its six scenarios, including certificate and hostname setup.
