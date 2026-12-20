# Federation examples

To run a federation locally, start with the single-anchor example. It shows how a relying party signs in through an OpenID Provider using automatic or explicit registration. Five more scenarios cover intermediates, multiple anchors, cross-federation registration, path constraints, and metadata policy. [Run the examples](federation/README.md)

## Explore the public demo

Choose a participant at [fed.oidfed.com](https://fed.oidfed.com). To inspect its trust chain in Explorer, import the demo settings. Use the [public anchor JWKS file](../apps/federations/anchor-pins.json) at the operator-reviewed Git revision. After cutover, the hosted catalog’s [Public anchor keys](https://fed.oidfed.com/anchor-pins/) page shows the revision and links to that exact file. Localhost displays disposable keys for the current run. In Explorer Settings, choose the exact Entity ID, paste its JWKS, and save the pin. The settings import provides the anchor IDs. [Open the demo settings in Explorer](https://explore.oidfed.com/settings?import=https%3A%2F%2Fraw.githubusercontent.com%2FDahkenangnon%2Ffed-oidfed-com%2Fmain%2Fpages%2Fexplorer-settings.json)

From a terminal, fetch the single anchor’s Entity Configuration, list its immediate subordinates, and inspect the chain for its first relying party.

```sh
npm install -g @oidfed/cli

oidfed entity https://ta.single.fed.oidfed.com
oidfed list https://ta.single.fed.oidfed.com
oidfed chain https://rp1.single.fed.oidfed.com \
  --trust-anchor https://ta.single.fed.oidfed.com
```

The CLI uses the anchor’s configured public JWKS when available. With only an Entity ID, it fetches the keys from the anchor over HTTPS. [CLI configuration](../tools/cli/README.md)

The hosted service and the local examples use the same topology definitions. [Deployment and rollback](../apps/federations/README.md)
