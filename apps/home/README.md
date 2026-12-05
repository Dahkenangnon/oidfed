# OidFed Home

The home site for the OidFed OpenID Federation SDK, including the documentation, ecosystem, and Trust Journal.

Run `pnpm --filter @oidfed/home dev` from the repository root. TypeDoc generates every page under `/docs/api` from the public package entry points. Edit TypeScript declarations and docstrings to change the reference. Write workflows in `docs/features/`. The site prerenders both, keeps older topic bookmarks reachable, and links source files to GitHub.

Deploy `apps/home/build/client` as a static site. Serve the prerendered directory indexes and `.data` files alongside the assets and the SPA fallback.
