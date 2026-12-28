# OidFed documentation

OidFed is a JavaScript and TypeScript SDK for building OpenID Federation participants and verifying trust chains. Use it to publish a participant’s signed configuration or check whether another participant is trusted under one of your configured Trust Anchors.

Participants publish signed statements about themselves and their subordinates. Your application follows those statements to a Trust Anchor whose keys it already trusts. The validated path determines which metadata it can use and when that decision expires. Your application supplies HTTPS, key custody, and durable storage. It also handles protocol tasks such as issuing tokens, managing sessions, and obtaining consent.

## Try it locally

With Node.js 24.23 and pnpm, install the packages for the single-file Quickstart:

```sh
pnpm add @oidfed/authority @oidfed/leaf @oidfed/core @oidfed/crypto
```

[Run the Quickstart](quickstart.md) to publish a Leaf and see its verified metadata. For other integrations, [choose packages and check runtime and specification support](packages.md).

## Where to start

| I want to… | Open |
|---|---|
| Understand how federation works | [Concepts and terminology](concepts.md) |
| Build my first participant | [Choose a host and compose its role](features/1.1.entity-roles.md) |
| Verify another participant without running a host | [Discover an entity using Core](features/3.1.chain-validation.md#verify-without-running-a-host) |
| Validate supplied statements | [Check a chain offline](features/3.2.offline-evidence.md) |
| Run a Trust Anchor or Intermediate | [Set up authority hosts and enroll participants](features/11.5.http-wiring.md) |
| Register an OpenID Connect client | [Automatic registration](features/15.2.oidc-automatic-registration.md) or [explicit registration](features/15.3.oidc-explicit-registration.md) |
| Verify wallet participants and attestations | [Discover a Wallet Provider](features/16.2.wallet-discovery.md) or [verify an attestation](features/16.5.wallet-attestation-verification.md) |
| Deploy an integration | [HTTP wiring](features/11.5.http-wiring.md), [storage](features/11.6.storage-adapters.md), and [key custody](features/11.7.crypto.md) |

The guides follow an academic sign-in and a driving licence presentation. [Meet the participants](examples/README.md) and [read the result conventions](concepts.md#reading-the-examples).

## Guide topics

### Core

| Guide | What you can do |
|---|---|
| [1. Federation participants](features/1.federation-participants.md) | Choose hosts, configure anchors, and enroll participants. |
| [2. Entity Statements](features/2.entity-statements.md) | Publish Entity Configurations and issue Subordinate Statements. |
| [3. Trust Chains](features/3.trust-chains.md) | Validate chains, supply offline evidence, and use chain headers. |
| [4. Metadata](features/4.metadata.md) | Publish, complete, and validate metadata; resolve protocol keys. |
| [5. Federation policy](features/5.federation-policy.md) | Apply metadata policies and constraints, including custom extensions. |
| [6. Trust Marks](features/6.trust-marks.md) | Issue, delegate, publish, and verify accreditation. |
| [7. Federation endpoints](features/7.federation-endpoints.md) | Serve and call federation endpoints with the required authentication. |
| [8. Discovery and caching](features/8.discovery.md) | Discover participants, select paths, and manage caches. |
| [9. Updates, rollover, and revocation](features/9.updates-and-keys.md) | Update participants, rotate keys, and refresh trust decisions. |
| [10. Publish and display localized metadata](features/10.localized-information.md) | Publish and select information in different languages. |
| [11. Operating a federation application](features/11.operations.md) | Connect HTTP handlers, durable storage, replay protection, and logging. |

### Federation extensions

| Guide | What you can do |
|---|---|
| [12. Extended Subordinate Listing](features/12.extended-listing.md) | Filter and paginate subordinate listings with selected claims. |
| [13. Record and consume Subordinate Events](features/13.subordinate-events.md) | Record and retrieve subordinate lifecycle history. |
| [14. Entity Collection](features/14.entity-collection.md) | Build and query searchable collections of participants. |

### Protocol workflows

| Guide | What you can do |
|---|---|
| [15. OIDC and OAuth workflows](features/15.oidc-and-oauth.md) | Connect OIDC/OAuth roles and client registration to federation trust. |
| [16. Wallet workflows](features/16.wallet.md) | Establish trust for wallet providers, issuers, and verifiers. |

## Tools and help

[API reference](https://oidfed.com/docs/api) · [Migrate to v3](features/11.9.migration-v3.md) · [Explorer](https://explore.oidfed.com) · [CLI](../tools/cli/README.md) · [Demo federations](https://fed.oidfed.com) · [Learn](https://learn.oidfed.com)

[Report an issue](https://github.com/Dahkenangnon/oidfed/issues) · [Report a security issue](../SECURITY.md) · [Discuss your federation integration](mailto:dah.kenangnon@gmail.com)
