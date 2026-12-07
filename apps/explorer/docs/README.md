# @oidfed/explorer

Inspect Entity Configurations, trust chains, metadata policies, trust marks, and subordinate listings in the browser. Enter the HTTPS Entity ID, including its path, in Entity Inspector. Hosted Explorer defaults to **Server-side relay** for eligible public reads. The relay receives the lookup URLs. Select **Browser only** in the topbar before fetching to contact endpoints directly. A mode change, including one made with a retry button, is remembered on this browser across routes and reloads. Explorer verifies the returned statements in the browser. A verified self-signature establishes control of the published keys. Use Trust Chain Explorer with an independently pinned anchor to establish federation trust.

The current views cover the base federation workflows. There are no dedicated Extended Listing, Subordinate Events, Entity Collection, or wallet protocol views. Entity Inspector can display their published metadata; this does not run their protocol operations or add them to every health probe.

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

# Optional second terminal for public lookups without CORS
pnpm --filter @oidfed/explorer dev:relay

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

The production build includes a Pages worker for `/api/federation/read`. It uses public Internet egress; do not attach a private network or forward credentials. The local worker restricts outbound connections to public addresses. Both reject redirects and cap each upstream response at 512 KiB. Each worker instance admits 16 concurrent operations and 90 requests per client per minute. Recognized private hostnames, settings imports, and Trust Mark status submissions use the browser path. Select Browser only before entering private entities with public-looking DNS names. With no saved preference, Explorer checks for the relay with a same-origin HEAD request containing no Entity ID. Static deployments default to Browser only.

## Routes

The app uses hash routing. The paths below follow `/#` in a browser URL, for example `https://explore.oidfed.com/#/entity`. Encode an Entity Identifier when placing it in a path segment.

| Path | Page |
|------|------|
| `/` | Home |
| `/entity[/:entityId]` | Entity Inspector |
| `/chain[/:entityId]` | Trust Chain Explorer |
| `/resolve` | Query a Resolve Endpoint |
| `/topology` | Topology Graph |
| `/subordinates` | Subordinate Listing |
| `/expiry` | Expiration Dashboard |
| `/trust-marks` | Trust Mark Viewer |
| `/policy` | Policy Simulator |
| `/health` | Health Check |
| `/diff` | Metadata Diff |
| `/settings` | Settings |

## Configuration

Settings are stored in `localStorage` under `oidfed-explorer-settings`. Most fields are edited at `/#/settings`; expiry thresholds are edited on the dashboard:

| Setting | Description |
|---------|-------------|
| Trust anchors | List of TA entity IDs + optional JWKS (used by chain resolution and health checks) |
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
| Topology Graph | `ta-sa` or `ta-hi` | Four-node or seven-node hierarchy |
| Topology Graph | `ta-x-xf` with `ta-y-xf` as an additional TA | The two federation structures and bridge |
| Subordinate Listing | `ta-sa` | Three immediate subordinates: one OP and two RPs |
| Subordinate Listing | `ta-hi` or `ia-edu-hi` | The TA's two Intermediates or an Intermediate's immediate subordinates |
| Expiration Dashboard | `ta-hi` | Candidate-chain expiry for its immediate subordinates; this is not a recursive federation scan or a full validation report |
| Health Check | `ta-sa` | Responses from its advertised endpoints; add pinned JWKS in Settings to compare TA keys |
| Health Check, Batch | `ta-hi` | Fetch and probe immediate subordinates |
| Metadata Diff | Entity `op-ma`, anchors `ta-gov-ma` and `ta-ind-ma` | Metadata resolved under each TA |

In Trust Mark Viewer, use issuer `https://ta-sa.ofed.test:8443`, type `https://ta-sa.ofed.test:8443/trust-marks/certified`, and subject `https://op-sa.ofed.test:8443`. The hierarchical topology also issues trust marks.

Policy Simulator accepts local JSON without network access. For an example, use the policy attached to `op-po` in the dev server, which is issued by `ia-po`.

## Trust Mark inspection limits

In Entity Inspector, **Verify** checks the displayed mark type and subject. Each configured anchor gets its own result using its issuer list and delegation rules. Without an anchor, the badge reports signature and claims verification only. A mark with a delegation needs the owner's keys from an anchor policy.

The Trust Mark Viewer checks the signature using keys fetched from the issuer's Entity Configuration. Its issuer trust result uses a validated chain and the configured anchor keys, or HTTPS discovery for anchors without a pin. For accreditation decisions, validate the issuer's chain with independently trusted keys and confirm the issuer is authorized for the Trust Mark type. [Trust Mark validation workflow](../../../docs/features/6.4.trust-mark-validation.md)

## Troubleshooting

Use **Retry lookup** to repeat discovery. If the chosen transport is unavailable, the retry notice identifies the URL and offers to switch modes. A readable HTTP error, an invalid signature, and an unavailable relay each have a separate diagnostic. If a private development endpoint is unreachable, check its DNS name, TLS certificate, and CORS response from the browser running Explorer.
