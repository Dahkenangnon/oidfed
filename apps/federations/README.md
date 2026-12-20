# Deploy fed.oidfed.com

The static host serves the catalog. A Node service behind the HTTPS proxy serves 34 participant Entity IDs and two aliases for the single Trust Anchor. Both aliases return the canonical anchor’s Entity ID. CI packages the catalog and service from the same commit. You can deploy them independently of an npm release.

## Rehearse locally

Install `mkcert` and use the repository’s pinned Node and pnpm versions. Run the checks from the monorepo root.

```sh
pnpm install --frozen-lockfile
pnpm build
pnpm setup:e2e
pnpm test:e2e
pnpm exec playwright install chromium
pnpm test:federations
```

The browser test routes the public hostnames to loopback and uses disposable keys. It checks the advertised login entry points across six scenarios, imports the catalog settings into Explorer, and validates a chain against a pin. The standalone test runs both single-anchor logins against packed SDKs after compiling a standalone copy.

To rehearse rollback, build the previous release from its own lockfile in a separate directory. Supply both built entry points below. The test starts the previous release, switches its local proxy to the candidate, then switches back. It compares the public inventory after each switch and checks that the previous custody file stayed byte-for-byte identical.

```sh
DEMO_PREVIOUS_ENTRY=/path/to/previous/dist/index.js \
DEMO_CANDIDATE_ENTRY=/path/to/unpacked/service/dist/server.js \
node --test apps/federations/test/rehearse-rollback.mjs
```

## Prepare the candidate

1. Download the `fed-oidfed-com-<SHA>` artifact from a passing push to `main`. CI retains it for 90 days. Check that `REVISION` matches the intended commit and run `sha256sum -c SHA256SUMS` in the artifact directory. Unpack `service.tgz` and `catalog.tgz` into separate, empty directories. The service archive includes its production dependencies.

2. With DNS still pointing to the current release, run the following command from the unpacked service directory. Keep the resulting file for comparison. It records public Entity IDs, relationships, roles, endpoint URLs, key IDs, and RFC 7638 thumbprints. The capture also checks both anchor aliases.

   ```sh
   node dist/capture.js > before.json
   ```

3. In the protected custody directory, keep the original version-one snapshot `keys.json` for rollback. Prepare the candidate once. The command creates `keys-v2.json` exclusively, retains every federation key and each OP’s dedicated RSA key, and generates an ES256 protocol key for each RP and an additional ES256 token key for each OP. Authorities receive only federation keys. It prints only the expected public inventory.

   ```sh
   node dist/prepare-candidate.js /path/to/custody before.json > expected.json
   diff -u before.json expected.json
   ```

   Review every changed protocol fingerprint, the registration endpoint removals on automatic-only OPs, and the eight anchor JWKS against independent custody records. Approve [anchor-pins.json](anchor-pins.json) against the custodian’s records. Record the exact Git commit and check the catalog links to that revision. The initial file is a capture of the eight public anchors for that review. Approve `expected.json` separately as the candidate inventory. Mount custody read-only in the service. Start the candidate alongside the current release.

   ```sh
   FED_OIDFED_KEYS_DIR=/path/to/custody \
   FED_OIDFED_PUBLIC_INVENTORY=/path/to/approved-inventory.json \
   PORT=3001 node dist/server.js
   ```

   The service checks the federation and protocol keys before listening on loopback. If a key is missing or differs from the approved inventory, stop and resolve the discrepancy with the operator. Retry with the existing v2 snapshot. If a pre-release candidate contains unused protocol keys on authorities, prepare a fresh candidate in a separate protected directory from the original v1 snapshot and approve its new public inventory.

## Test the candidate before switching traffic

Use isolated DNS and proxy routes for the test browser, the capture command, and the candidate’s outbound requests. Keep the canonical HTTPS names and callbacks. The proxy must terminate TLS, preserve the participant’s Host header, and overwrite both the forwarded protocol and `X-Real-IP`. PM2 enables trust in that client address only on loopback. Serve the candidate catalog on the isolated static route.

1. From the unpacked service directory, run `node dist/capture.js /path/to/approved-inventory.json`. This checks the declared federation and OIDC endpoints and prints the matching inventory. A difference exits with an error. To inspect a difference, run `node dist/capture.js > candidate.json` separately and compare the two files.
2. Open each of the six scenario pages. Follow every **Start login** link. Each callback should return `demo-user` and the stated registration mode. In the constrained scenario, verify that the direct OP validates and the deeper OP fails the path-length check.
3. Open the catalog’s **Import demo settings** link in a fresh Explorer profile. Confirm that it imports eight anchor IDs. In Settings, paste the JWKS for the exact Entity ID from [the public anchor file](anchor-pins.json) at its operator-reviewed commit, and validate a participant under its anchor. The static host must serve each scenario’s directory index and allow cross-origin reads of `/explorer-settings.json`. The catalog includes a Pages-compatible `_headers` file.
4. Restore the previous service and catalog on the isolated routes. Repeat the inventory and browser checks before requesting approval for the live switch.

## Switch traffic or roll back

Schedule a short maintenance window. Stop new logins and let previously published protocol metadata and JWKS age out or explicitly refresh controlled caches. Tell visitors to restart interrupted logins. After the operator approves the switch, publish the verified catalog on the existing static host and point the production proxy at the verified service. Configure PM2 to start the new release with the approved custody and inventory paths. The [PM2 configuration](ecosystem.config.cjs) runs one instance on port 3000 in production. After cutover, open **Explorer → Import demo settings** from the public catalog in a fresh browser profile. Verify that Explorer can read `https://fed.oidfed.com/explorer-settings.json` cross-origin, confirm the import, and reload Explorer Settings to check that all eight anchor IDs persist. Once that passes, switch the import links on the Explorer home page and in `examples/README.md` from raw GitHub to the catalog URL. Preserve the old URL for existing bookmarks.

From the unpacked service directory, supply both read-only paths in the PM2 process environment:

```sh
FED_OIDFED_KEYS_DIR=/path/to/custody \
FED_OIDFED_PUBLIC_INVENTORY=/path/to/approved-inventory.json \
pm2 startOrReload ecosystem.config.cjs --env production --update-env
```

Production enables the loopback proxy setting. Overwrite incoming client IP headers at the proxy and rate-limit new authorization and login requests there. The demo groups native IPv6 clients by /64 and counts mapped IPv4 clients with IPv4. Visitors behind one IPv4 address or in one IPv6 /64 share the limits. Each RP allows 20 starts per five minutes and 10 pending logins per address group. Each OP counts authorization and PAR requests together toward its 20 requests per five minutes per group. A client limit returns 429. Global exhaustion returns 503. Existing interactions and callbacks can finish.

Repeat the inventory and browser checks on the public URLs. Keep the v1 snapshot throughout the window. On rollback, account for clients that have cached the candidate protocol keys. If any check fails, restore the previous proxy upstream and catalog, restore the previous PM2 startup configuration, and repeat the checks. Anyone partway through login must start again after a service switch because sessions and grants live in memory.

Record the release SHA, inventory comparison, rollback rehearsal, and results for all six public scenarios before closing [issue #185](https://github.com/Dahkenangnon/oidfed/issues/185).
