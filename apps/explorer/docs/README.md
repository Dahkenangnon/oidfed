# @oidfed/explorer

Inspect Entity Configurations, trust chains, metadata policies, trust marks, and subordinate listings in the browser. Enter the HTTPS Entity ID, including its path, in Entity Inspector. Hosted Explorer defaults to **Server-side relay** for eligible public reads. The relay receives the lookup URLs. Select **Browser only** in the topbar before fetching to contact endpoints directly. A mode change, including one made with a retry button, is remembered on this browser across routes and reloads. Explorer verifies the returned statements in the browser. A verified self-signature establishes control of the published keys. Use Trust Chain Explorer with an independently pinned anchor to establish federation trust.

Choose **Federation**, **OpenID Connect**, or **Wallet** in the sidebar. The profile tools use effective metadata from a validated chain to a pinned anchor. A successful directory lookup reports what the directory returned. Inspect a listed entity separately to verify its federation trust. See the [coverage and remaining work](coverage.md).

Before following an advertised endpoint, the relay checks the Entity Configuration’s response media type with Core and verifies its identity, time claims, and self-signature. Health Check reports HTTP status and base media type for each endpoint it probes.

## Try a public entity

Start with the [OidFed reference federation](https://fed.oidfed.com/). To inspect an independent implementation, paste `https://rp1.oidf-pilot.edugain.org` into Entity Inspector. This relying party participates in the eduGAIN OpenID Federation Pilot. Its `authority_hints` claim identifies the intermediate authority you can inspect next. [Shibboleth’s trust-chain walkthrough](https://shibboleth.atlassian.net/wiki/spaces/IDPPLUGINS/pages/5643173896/OIDFEDTrustChainResolution)

## Running locally

Use the Node version in [`.node-version`](../../../.node-version) and run these commands from the repository root.

```bash
# Build Explorer and its workspace dependencies before the first dev run
pnpm exec turbo run build --filter=@oidfed/explorer
# → apps/explorer/dist/ (site and Pages worker)

# Dev server (hot reload)
pnpm --filter @oidfed/explorer dev
# → http://localhost:5173

# Second terminal for server-side relay mode
pnpm --filter @oidfed/explorer dev:relay

# After changing relay source or its shared dependencies, rebuild the watched worker
pnpm --filter @oidfed/explorer build:relay

# Type-check
pnpm exec turbo run typecheck --filter=@oidfed/explorer

# Run Explorer unit tests and the browser discovery regression
pnpm --filter @oidfed/explorer test
pnpm --filter @oidfed/explorer test:browser

# Preview production build locally
pnpm --filter @oidfed/explorer preview
```

To test against the local dev federation, start it first; see [development guide](../../../.github/maintainers/development.md).

## Deploy on Cloudflare Pages

Cloudflare Pages builds Explorer from the repository root on each push to `main`. The [Pages settings](../../../.github/maintainers/development.md#cloudflare-pages) list the build command, output directory, and production branch controls.

The production build includes a Pages worker for `/api/federation/read`. It uses public Internet egress; keep private networks outside its egress policy. The local worker restricts outbound connections to public addresses. Both reject redirects and cap each upstream response at 512 KiB. Each worker instance admits 16 concurrent operations and 90 requests per client per minute. Recognized private hostnames and settings imports use the browser path. Select Browser only before entering private entities with public-looking DNS names. With no saved preference, Explorer checks for the relay with a same-origin HEAD request containing no Entity ID. Static deployments default to Browser only.

## Routes

Open a tool directly, for example `/entity?entity=<encoded Entity ID>`. Old hash bookmarks still open their tool. Both `/topology` and `/subordinates` lead to Browse Entities.

| Path | Tool |
|---|---|
| `/entity`, `/chain` | Inspect an Entity Configuration or resolve its chains |
| `/chain/supplied` | Validate a chain offline with pinned keys and optional intermediate Entity Configurations |
| `/directory`, `/wallet/directory` | Browse immediate subordinates, extended listings or entity collections |
| `/evidence` | Validate an authority and inspect its signed statement or event history for a subject |
| `/oidc`, `/oidc/compare` | Inspect effective role metadata or compare RP and OP trust |
| `/wallet` | Inspect a participant's effective Wallet federation roles |
| `/trust-marks`, `/resolve`, `/policy`, `/diff` | Inspect Trust Marks, query resolvers, simulate metadata policy or compare metadata |
| `/health`, `/expiry`, `/settings` | Probe endpoints, inspect expiry or configure Explorer |

## Configuration

Settings are stored in `localStorage` under `oidfed-explorer-settings`. Most fields are edited at `/settings`; expiry thresholds are edited on the dashboard:

| Setting | Description |
|---------|-------------|
| Trust anchors | List of TA entity IDs + optional JWKS (used by chain resolution and health checks) |
| Federation statement algorithms | Optional ML-DSA variants for Entity Configurations and Subordinate Statements |
| HTTP timeout | Request timeout in milliseconds |
| Max chain depth | Maximum path length for trust chain resolution |
| Theme | `light`, `dark`, or `system` |
| JSON indentation | Number of spaces used in JSON output |
| Expiry thresholds | Critical, warning, and soon thresholds in days; edited in the Expiration Dashboard |

Settings can be exported to JSON and re-imported. Importing a settings file replaces the current settings. The settings URL import preview can add trust anchors without replacing the other fields.

## Testing with the dev federation

Start the dev federation first; see [development guide](../../../.github/maintainers/development.md) for setup.

### Configure trust anchors

Add the anchors you need in Settings → Trust Anchors before using chain-dependent views. Pin each anchor's federation JWKS when you need to verify against a trusted key rather than learn keys from the endpoint.

| Topology | Trust Anchor |
|---|---|
| single-anchor | `https://ta-sa.ofed.test:8443` |
| hierarchical | `https://ta-hi.ofed.test:8443` |
| multi-anchor | `https://ta-gov-ma.ofed.test:8443`, `https://ta-ind-ma.ofed.test:8443` |
| constrained | `https://ta-co.ofed.test:8443` |
| cross-federation | `https://ta-x-xf.ofed.test:8443`, `https://ta-y-xf.ofed.test:8443` |
| policy-operators | `https://ta-po.ofed.test:8443` |

### Try each view

All identifiers below use `https://<host>.ofed.test:8443`.

| View | Input | What to inspect |
|---|---|---|
| Entity Inspector | `ta-sa`, `op-sa`, or `ia-edu-hi` | Advertised federation endpoints, OP protocol keys, or Intermediate metadata |
| Trust Chain Explorer | `op-sa` | Direct chain to `ta-sa` |
| Trust Chain Explorer | `op-uni-hi` | Path through the education Intermediate to `ta-hi` |
| Trust Chain Explorer | `op-ma` | Alternative paths to the government and industry TAs |
| Trust Chain Explorer | `op-deep-co` | Expected constraint failure under `max_path_length=0` |
| Trust Chain Explorer | `op-po` | Changes in the Policy Diff view |
| Query a Resolve Endpoint | Resolver `ta-sa`, subject `op-sa`, anchor `ta-sa` | The authority's signed resolve response |
| Query a Resolve Endpoint | Resolver `ta-gov-ma`, subject `op-ma`, both multi-anchor TAs | Resolution with multiple configured anchors |
| Browse Entities | `ta-sa` | Three immediate subordinates: one OP and two RPs |
| Browse Entities | `ta-hi` or `ia-edu-hi` | The TA's two Intermediates or an Intermediate's immediate subordinates |
| Expiration Dashboard | `ta-hi` | Candidate-chain expiry for its immediate subordinates; this is not a recursive federation scan or a full validation report |
| Health Check | `ta-sa` | Responses from its advertised endpoints; add pinned JWKS in Settings to compare TA keys |
| Health Check, Batch | `ta-hi` | Fetch and probe immediate subordinates |
| Metadata Diff | Entity `op-ma`, anchors `ta-gov-ma` and `ta-ind-ma` | Metadata resolved under each TA |

In Trust Mark Viewer, use issuer `https://ta-sa.ofed.test:8443`, type `https://ta-sa.ofed.test:8443/trust-marks/certified`, and subject `https://op-sa.ofed.test:8443`. The hierarchical topology also issues trust marks.

Policy Simulator accepts local JSON without network access. For an example, use the policy attached to `op-po` in the dev server, which is issued by `ia-po`.

## Trust Mark inspection limits

The inspector shows signature and claims separately from authorization. For each configured anchor it checks that the issuer has a valid path, that the anchor permits this Trust Mark type, and that any required owner delegation verifies on that path. The result identifies pinned and HTTPS-discovered anchors. Use the status action to check the issuer’s current status.

## Troubleshooting

Use **Retry lookup** to repeat discovery. If the chosen transport is unavailable, the orange lookup mode menu in the top bar shows the failed URL and offers a retry using the other mode. A readable HTTP error, an invalid signature, and an unavailable relay each have a separate diagnostic. If a private development endpoint is unreachable, check its DNS name, TLS certificate, and CORS response from the browser running Explorer.

## Protected endpoints

Open **Client credentials** in the top bar, enter the client Entity ID and load a private signing JWK for a registered test identity. The key stays in tab memory. When a verified endpoint advertises `private_key_jwt`, Explorer offers to sign the request. Check the responder, endpoint, parameters and transport before approving. With the relay selected, the relay receives a short-lived assertion and the upstream response. Browser only sends the assertion directly and requires CORS. Forget the credentials or reload the tab to end the session.

## Independent verification

Resolve displays separate checks for the resolver signature, resolver trust and the returned subject path. A configured pin enables local comparison of effective metadata, disclosed Trust Marks and expiry. In Browse Entities, expand a row to verify a superior statement or validate a complete path. A directory capture compares membership of the same query and page.

Export a verification report to retain signed evidence for a particular path. Reports can contain protected response data. Open **Validate a supplied chain** to replay a report at the current time using a matching local pin. Missing supporting evidence can leave a check unavailable.

Wallet participant trust also accepts a signed Wallet Attestation or verifier Request Object for offline verification. Supply local chains and intermediate configurations as needed. For a signed Digital Credentials API request enter the origin supplied by the platform.

### Repeat a Resolve check

Enter entity types separated by spaces, including any deployment-specific types. An empty field requests all types. **Link to these inputs** preserves the subject, resolver, anchors and type selection. Version 2 reports retain all requested types. Replay accepts version 1 reports and applies their original filter.

### Test a protected endpoint from the browser

When a lookup requires authentication, open **Authentication required** in the top bar. Compare the advertised method, responder, exact endpoint and parameters. For a method accepting static credentials, choose **Browser only**, repeat the lookup, then approve the header or POST form fields for that request. For example, an endpoint advertising an API-key method may require `{"X-Api-Key":"…"}`. The endpoint must allow the Explorer origin and headers through CORS. The relay never transports these extension fields. An HTTP challenge alone does not authorize sending credentials.

### Verify Wallet artifacts offline

Open **Wallet participant trust → Verify a signed wallet artifact offline**. Choose an independently pinned anchor. Supply intermediate Entity Configurations and local chains under `configurations` and `chains`, keyed by full Entity ID.

| Artifact | What to provide | What a successful check establishes |
|---|---|---|
| Wallet Attestation | Signed JWT and any required audience | Provider, signature, status when referenced, and evidence expiry |
| Wallet Attestation and instance proof | Captured attestation and proof headers as a JSON object, expected client ID and receiving AS audience | Dedicated PoP or combined DPoP, with tab-local replay protection. For DPoP also supply the actual HTTP method, URI and any expected nonce. The receiving server makes its own authorization decision. |
| Key Attestation | JWT, OpenID4VCI proof type, provider evidence or independently authorized storage signer JWKS | Signer and attested keys. Supply the issuer challenge to compare the nonce. The surrounding issuance proof requires a separate check. |
| SD-JWT VC or JWT VC | Issuer-signed credential with a protected `trust_chain`. For SD-JWT, include the disclosures and trailing `~`. | The technical issuer and actual signing key match the current effective issuer metadata on the validated path. Holder binding, historical keys and presentation acceptance are outside this check. |
| Signed verifier request or DC API request | Compact JWT and outer client ID where applicable. For multisigned DC API input supply the General JWS and the zero-based signature index. | The selected verifier signature and request constraints. For DC API, supply the origin from the platform independently of the request. |

For a Wallet or Verifier Attestation referencing a Status List, include this additional member in the supporting evidence JSON. Supply the provider's local chain and inline protocol keys. Use the actual Unix retrieval time of the capture. Explorer verifies the token, checks the referenced entry, and limits reuse to the signed expiry, signed TTL and a maximum of five minutes after retrieval. Revocation and suspension both reject the attestation.

```json
{"status":{"attester":"https://provider.example","uri":"https://provider.example/status","jwt":"<signed Status List Token>","retrievedAt":1796600000}}
```

## Public demo anchor pins

Use the [public anchor JWKS file](../../federations/anchor-pins.json) at the operator-reviewed Git revision. After cutover, the hosted catalog’s [Public anchor keys](https://fed.oidfed.com/anchor-pins/) page shows the revision and links to that exact file. Localhost displays disposable keys for the current run. In Explorer Settings, choose the exact Entity ID, paste its JWKS, and save the pin. The settings import provides the anchor IDs.
