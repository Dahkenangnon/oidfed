# Changelog

All notable changes to `@oidfed/cli` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.1.0] - 2026-12-05

### Features

- Generate ML-DSA keys and sign and verify statements on runtimes with native support for the selected algorithm.
- Use `verify --algorithm` to require a signing algorithm for the target JWT. Use `--configuration-algorithm` to set a separate requirement for the discovered Entity Configuration, including during mixed-algorithm key rotation.

### Fixes

- Validate the identity and self-signature of a discovered Entity Configuration before using its keys, including when no algorithm flag is supplied.

## [3.0.0] - 2026-11-26

### Breaking Changes

* unify storage and federation host contracts ([2882619](https://github.com/Dahkenangnon/oidfed/commit/28826192c47f6eb898a0d1f590c87aa12b3a3d5d))
* require host-provided crypto ([d748f11](https://github.com/Dahkenangnon/oidfed/commit/d748f1168d8819ea5943433400b858e26f7030fb))
* bind verification to caller context ([c138e09](https://github.com/Dahkenangnon/oidfed/commit/c138e09808827d95c83e0b4ea3cc90c5fce47ee4))
* separate Trust Mark results from chain validity ([921bd96](https://github.com/Dahkenangnon/oidfed/commit/921bd96a0b0391590b9c54ead9d0473f6065c6df))

### Bug Fixes

* correct metadata, theming, links and docs scrolling ([c6053e4](https://github.com/Dahkenangnon/oidfed/commit/c6053e47549cfa8bce16d99105de940c7c810dd3))
* require authority fetch and list endpoints ([485c343](https://github.com/Dahkenangnon/oidfed/commit/485c34381b5ef5e646407cbf392012c3d8c92bd3))
* support explicit false listing filters ([6f62861](https://github.com/Dahkenangnon/oidfed/commit/6f62861a0e3e90a0faba109f2bbb3b45610ac0d9))
* align extended listing claims ([f6c5bc4](https://github.com/Dahkenangnon/oidfed/commit/f6c5bc465716b80959ebf65d004f8956b09d3378))
* accept custom entity_type values in list filters ([32664f8](https://github.com/Dahkenangnon/oidfed/commit/32664f8b04cbd7bac4b32f49fbc350dad00fbfd3))


## [2.0.0] - 2026-10-26

### Breaking changes

- `list-extended --from` now takes the opaque `next` cursor from a Draft 03 response. Returned JSON uses `next` instead of `next_entity_id`; legacy cursor names are unsupported. ([6c1c8a6](https://github.com/Dahkenangnon/oidfed/commit/6c1c8a60c234574109aedc062ead11094e99f82a))

### Added

- `subordinate-events` retrieves and verifies signed authority histories using the required `--jwks-file` pinned keys. Optional client assertions select authenticated POST. ([4c6398c](https://github.com/Dahkenangnon/oidfed/commit/4c6398cc568149ebeb01377e1df9cdee022ba44c))
- `collection` retrieves unsigned Entity Collection Draft 01 results, with filters, claim selection, locales, opaque cursors, and optional authenticated POST. Validate selected entities separately before trusting them. ([3d69d77](https://github.com/Dahkenangnon/oidfed/commit/3d69d778bd4ea074826e89872467f65e6b2073ab))

### Fixed

- Accept repeated Trust Mark type filters and finite NumericDate time filters in `list-extended`, and preserve explicit empty claim selections. ([6c1c8a6](https://github.com/Dahkenangnon/oidfed/commit/6c1c8a60c234574109aedc062ead11094e99f82a))
- Clarify the CLI's Node.js requirement and the scope of library runtime coverage. ([f51d9c6](https://github.com/Dahkenangnon/oidfed/commit/f51d9c64859a099d1720ee66675cd442554aedde))
- Keep bundled TypeScript declaration generation working with TypeScript 6. ([a473ebb](https://github.com/Dahkenangnon/oidfed/commit/a473ebbb93d166ebcd69f9c8c52d376e48ff29fc))
- Update command-line and schema-validation dependencies. ([d83b296](https://github.com/Dahkenangnon/oidfed/commit/d83b296634b86ae059cd71aa79b2a77d6fd05b89))

## [1.0.0] - 2026-07-13

### Bug Fixes

* enforce provider-owned federation key rollover ([776d123](https://github.com/Dahkenangnon/oidfed/commit/776d1236092366b007ed8a7d9882bd570a35f004))


## [0.8.0] - 2026-06-25

_No user-visible changes — released as part of the coordinated wave._


## [0.7.0] - 2026-06-24

_No user-visible changes — released as part of the coordinated wave._


## [0.6.1] - 2026-06-24

_No user-visible changes — released as part of the coordinated wave._


## [0.6.0] - 2026-06-24

### Features

* separate federation and OIDC signing keys ([0664c90](https://github.com/Dahkenangnon/oidfed/commit/0664c90641288f41b561588d954badd7f6ae5a4e))
* enhance the npm published keyworks ([a0e38c4](https://github.com/Dahkenangnon/oidfed/commit/a0e38c46c7fcafd75341a3aa306350e8f0f1df8d))


## [0.5.2] - 2026-05-28

### Bug Fixes

* load version dynamically from package json ([2ac3e14](https://github.com/Dahkenangnon/oidfed/commit/2ac3e14d38a3e5d84c7d56dde4dc74163d3786bc))


## [0.5.1] - 2026-05-28

### Fixed

- Hardcoded `oidfed --version` literal in `src/index.ts` now matches the published `package.json` version (was drifting; bumped manually as part of this release).

### Changed

- Package README and reference doc updated to match the actual installed command surface.

## [0.5.0] - 2026-05-23

### Changed

- `@oidfed/core` dependency uses `workspace:^` (rewritten to `^<core-version>` on publish) so npm/pnpm/yarn can dedupe `@oidfed/core` across the install tree.

## [0.4.0] - 2026-05-18

### Added

- New `list-extended <authority-id>` command targeting the Extended Subordinate Listing endpoint with auto-discovery of `federation_extended_list_endpoint`. Flags: `--from`, `--limit`, `--updated-after`, `--updated-before`, `--audit-timestamps`, `--claims` (repeatable), `--entity-type`, `--trust-marked`, `--trust-mark-type`, `--intermediate`, `--extended-list-endpoint` (discovery override). Numeric option values are validated.

## [0.3.0] - 2026-05-12

### Changed

- Align with OpenID Federation 1.1 Final and OpenID Connect for OpenID Federation 1.1 Final (published 2026-05-11).

## [0.2.0] - 2026-04-28

### Changed

- Relicensed from MIT to Apache License 2.0. Includes `NOTICE` file.

## [0.1.0] - 2026-04-21

Initial release.
