# @oidfed/cli

<p align="center">
  <a href="https://www.npmjs.com/package/@oidfed/cli"><img alt="npm" src="https://img.shields.io/npm/v/@oidfed/cli.svg" /></a>
  <a href="https://www.npmjs.com/package/@oidfed/cli"><img alt="downloads" src="https://img.shields.io/npm/dm/@oidfed/cli.svg" /></a>
  <a href="https://github.com/Dahkenangnon/oidfed/blob/main/tools/cli/LICENSE"><img alt="license" src="https://img.shields.io/npm/l/@oidfed/cli.svg" /></a>
  <a href="https://nodejs.org"><img alt="Node" src="https://img.shields.io/node/v/@oidfed/cli" /></a>
</p>

<div align="center">
  <img src="https://raw.githubusercontent.com/Dahkenangnon/oidfed/main/apps/shared/assets/cli.png" alt="@oidfed/cli banner" width="600" />
</div>

<p align="center">
  <a href="https://www.npmjs.com/package/@oidfed/core">@oidfed/core</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/authority">@oidfed/authority</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/leaf">@oidfed/leaf</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/oidc">@oidfed/oidc</a> &nbsp;•&nbsp;
  <a href="https://www.npmjs.com/package/@oidfed/wallet">@oidfed/wallet</a> &nbsp;•&nbsp;
  <b>@oidfed/cli</b>
</p>

Command-line interface for inspecting, validating, and debugging OpenID Federation deployments — resolve trust chains, decode entity statements, verify signatures, and more.

Implements command-line inspection and debugging utilities for [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html), [OpenID Federation 1.1](https://openid.net/specs/openid-federation-1_1-final.html), and [Extended Subordinate Listing 1.0, Draft 03](https://openid.net/specs/openid-federation-extended-listing-1_0-03.html).

The CLI also retrieves [Subordinate Events](https://openid.net/specs/openid-federation-subordinate-events-1_0-01.html) (Draft 01) and [Entity Collections](https://openid.net/specs/openid-federation-entity-collection-1_0-01.html) (Draft 01). See the [command reference](https://github.com/Dahkenangnon/oidfed/blob/main/tools/cli/docs/readme.md) for their parameters and verification requirements.

> **Warning.** Support for these draft extensions is experimental. Adopting a newer draft may require integration changes and affect interoperability.

## Install

Requires Node.js `>=22.12.0`. The CLI is tested on Node.js. The runtime coverage for the federation libraries does not extend to the CLI.

Install with a package manager:

```bash
# npm (global install)
npm install -g @oidfed/cli

# pnpm (global install)
pnpm add -g @oidfed/cli

# yarn (global install)
yarn global add @oidfed/cli
```

Alternatively, run commands directly without installation:

```bash
# npx
npx @oidfed/cli --help
```

Installs two equivalent binaries: `oidfed` and `openidfed`.

## Usage

`oidfed validate` reports chain validity in `valid` and individual Trust Mark outcomes in `trust_marks`, for both entity-ID and JWT input. Each outcome is `verified`, `invalid`, or `unevaluated`. A valid chain can contain an expired or unverifiable mark; application accreditation requirements are a separate decision. The [core guide](../../docs/features/6.4.trust-mark-validation.md#trust-marks-in-a-validated-chain) describes the checks.

Try these commands against the [live demo](https://fed.oidfed.com/). To resolve a chain, expand a topology and copy the complete command under **Try with the CLI**. To choose a different entity in that topology, prefix its hostname from **Entities** with `https://` and select the corresponding full URL under **Trust anchors**.

```bash
# Fetch an entity configuration
oidfed entity https://ta.single.fed.oidfed.com

# Resolve and validate a trust chain
oidfed chain <entity-id> --trust-anchor <trust-anchor-entity-id>

# Verify a JWT signature
oidfed verify eyJ... --entity-id https://rp1.single.fed.oidfed.com

# Check trust mark status
oidfed trust-mark-status https://ta.single.fed.oidfed.com --trust-mark eyJ...

# Machine-readable output (decode the JWT first so `jq` sees the payload)
oidfed entity https://ta.single.fed.oidfed.com --decode --json | jq '.metadata'

# Generate a signing key
oidfed keygen --algorithm ES256

# Health check
oidfed health https://ta.single.fed.oidfed.com

# Page through a large federation with extended listing
oidfed list-extended https://ta.single.fed.oidfed.com \
  --limit 50 --audit-timestamps \
  --claims subordinate_statement --claims trust_marks
```

## Documentation

For a complete CLI command reference, configuration parameters, global flags, and debugging workflows, see the [CLI documentation](https://github.com/Dahkenangnon/oidfed/blob/main/tools/cli/docs/readme.md) file.

## License

[Apache-2.0](LICENSE) — see [`NOTICE`](NOTICE) for attribution.
