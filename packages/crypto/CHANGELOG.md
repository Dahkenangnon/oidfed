# Changelog

## [Unreleased]

## [1.1.0] - 2026-12-05

### Features

- Enable ML-DSA-44, ML-DSA-65, and ML-DSA-87 explicitly for JWS verification with the Web Crypto or JOSE adapter and for signing with a Web Crypto software signer. Both adapters require native support for the selected algorithm. [Runtime support and deployment limits](https://oidfed.com/docs/features/11.7.crypto#post-quantum-signatures).
- Support RFC 9964 algorithm-bound public keys (`kty: "AKP"`) and their JWK thumbprints. [#161](https://github.com/Dahkenangnon/oidfed/pull/161).

## [1.0.0] - 2026-11-18

- Add portable engine, signer and keyring contracts with independent Web Crypto and optional JOSE entrypoints.
- Add bounded inspection and strict parsing for compact JSON JWS, plus JWK, base64url and ECDSA representation utilities.
- Use portable UTF-8 and detached JWK copies without host encoding or cloning globals.
- Make signing-input and signature bytes authoritative across verification backends.
- Add immutable signing snapshots and in-memory key publication, activation, retirement and revocation history, including recorded publication times.
