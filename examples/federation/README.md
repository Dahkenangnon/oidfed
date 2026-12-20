# Run a federation locally

The single-anchor example runs one Trust Anchor, one OpenID Provider (OP), and two relying parties (RPs). Both RPs sign in as `demo-user`. One registers automatically with a signed authorization request. The other registers explicitly before it redirects the browser to the OP.

## Try both logins

1. Install `mkcert` and use the Node version in [`.node-version`](../../.node-version) and the pnpm version in the root [package manifest](../../package.json). From the monorepo root, run the following commands. On first setup, `setup:e2e` installs the local certificate authority (CA) and creates a TLS certificate for `*.ofed.test`.

   ```sh
   pnpm install --frozen-lockfile
   pnpm build
   pnpm setup:e2e
   ```

2. Point the four participant names at loopback so your browser can reach them. For example, add this line to your hosts file and use a browser that trusts the mkcert CA.

   ```text
   127.0.0.1 ta.ofed.test op.ofed.test rp.ofed.test rp2.ofed.test
   ```

3. Start the example on the default port, 4443. The runner prints each participant’s Entity ID, the login URLs, and the anchor’s public keys. It generates fresh signing keys on every start.

   ```sh
   pnpm --filter @oidfed/federation-examples start -- single-anchor
   ```

4. Open the [automatic login](https://rp.ofed.test:4443/start-login), then the [explicit login](https://rp2.ofed.test:4443/start-login). At the OpenID Provider, choose **Continue as demo-user**, review the requesting RP and scope, then choose **Allow sign-in** or **Cancel**. After approval, the RP shows the issuer, verified subject and registration mode. Clients that request `application/json` at the callback receive the same values as JSON.

## Choose a scenario

Stop the runner and replace `single-anchor` in the start command with a scenario name below. For browser access, map that scenario’s printed hostnames to loopback too.

| Scenario source | What to look for | Matching test |
| --- | --- | --- |
| [single-anchor](src/topologies/single-anchor.ts) | Both logins complete against the same OP using different registration modes. | [OIDC login](../../tests/e2e/scenarios/oidc-login-flow.test.ts) |
| [hierarchical](src/topologies/hierarchical.ts) | The university OP reaches the anchor through the education intermediate. The hospital OP reaches it through the health intermediate. | [Chain resolution](../../tests/e2e/scenarios/trust-chain-resolution.test.ts) |
| [multi-anchor](src/topologies/multi-anchor.ts) | RP1 pins the government anchor for login. RP2 pins the industry anchor. Their callbacks name the validated anchor for the same OP. | [Multiple paths](../../tests/e2e/scenarios/cross-federation.test.ts) |
| [cross-federation](src/topologies/cross-federation.ts) | The bridge belongs to both federations. RP-X and OP-Y still have no common anchor, so registration between them fails. | [Cross-federation registration](../../tests/e2e/scenarios/cross-federation-registration.test.ts) |
| [constrained](src/topologies/constrained.ts) | The direct OP validates. Discovery also finds the deeper OP’s chain, but validation rejects it because the anchor allows zero intermediates. | [Path length constraint](../../tests/e2e/scenarios/constraints.test.ts) |
| [policy-operators](src/topologies/policy-operators.ts) | The anchor’s statement about the intermediate restricts the OP’s three declared scopes to `openid`. Try **Sign in** and **Sign in with profile** on the RP. | [Metadata policy](../../tests/e2e/scenarios/metadata-policy-operators.test.ts) |

The table links to SDK tests using a separate fixture OP. The [hosted browser test](../../apps/federations/test/deployment.test.mjs) exercises the example code.

## Follow the SDK calls

- **Participant setup.** The runner creates the Trust Anchor, intermediates, and leaves, configures the anchor pins, and registers each child at its immediate superior. [runtime.ts](src/runtime.ts)
- **Relying party.** Both RPs discover the OP using the configured anchors. The automatic RP calls `createAuthorizationRequest` with a PKCE challenge. The explicit RP calls `explicitlyRegister`. At the callback, the RP checks the browser transaction, exchanges the code, and verifies the ID token before returning the subject. [relying-party.ts](src/relying-party.ts)
- **OpenID Provider.** The OP passes registration requests to `OidcProviderRole` and saves accepted client metadata in the OIDC provider’s in-memory adapter. At PAR, the SDK authenticates the request. The bridge stores its verified parameters in a short-lived, single-use handle in `oidc-provider` 9.15.1. On an automatic form POST, Express reads the signed request first. The provider can log its parsed-body fallback once per process. [provider.ts](src/provider.ts)
- **Anonymous Resolve.** The authority calls `primeAnonymousResolve` for the known subjects. Anonymous reads use that cache. The demo sets a ten-minute maximum and refreshes after five minutes. The SDK can expire evidence sooner. Failed selectors get one retry per pass. The invalid path in the constrained lesson is excluded from the public cache and the browser suite verifies its rejection. [Runtime](src/runtime.ts) · [Resolve cache](src/resolve-cache.ts)

## Run outside the monorepo

This example uses SDK changes newer than `@oidfed/oidc@3.0.1`. Run it from this checkout, or run `pnpm test:federations` to build and run an independent copy against locally packed SDKs. The [standalone test](../../apps/federations/test/packed.test.mjs) shows how to replace the workspace dependencies with tarballs, compile the copy, and complete both browser logins.
