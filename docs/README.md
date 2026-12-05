# OidFed overview

OidFed is a set of JavaScript and TypeScript libraries for building OpenID Federation participants and verifying which entities your application can trust.

For example, a relying party can start with the identifier of a university’s OpenID Provider, follow its signed statements to a Trust Anchor it already trusts, and use the provider metadata permitted by that chain. The [trust chains guide](features/3.trust-chains.md) walks through that decision.

## How the pieces fit together

Choose a **host** for each Entity Identifier. A Trust Anchor is the starting point for trust. An Intermediate Authority can vouch for subordinates, and a Leaf publishes its own signed Entity Configuration. Use [Authority](https://oidfed.com/docs/api/authority) for the first two hosts or [Leaf](https://oidfed.com/docs/api/leaf) for the third.

Attach **protocol roles** to give that host a job. One Leaf can act as both an OpenID Connect Relying Party and a Credential Verifier. Each role contributes its own metadata under the same identifier. If you only need to validate trust chains, apply metadata policy, or verify Trust Marks, you can use [Core](https://oidfed.com/docs/api/core) directly.

## Where to start

- [Choose a host and compose roles](features/1.1.entity-roles.md) to build your first federation participant.
- Follow the [OpenID Connect and OAuth guides](features/15.oidc-and-oauth.md) for federated client registration, or the [wallet guides](features/16.wallet.md) for credential and attestation checks.
- Browse the [guide index](features/README.md) by task, or use the [API reference](https://oidfed.com/docs/api) for exact signatures and options.
- Upgrading an existing application? See [Migrate to v3](features/11.9.migration-v3.md).
