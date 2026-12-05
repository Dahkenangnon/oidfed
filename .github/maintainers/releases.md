# Releasing packages

Use the supported Node and pinned pnpm versions. Prepare one package per pull request.

## Prepare and publish

```sh
git fetch origin --tags
pnpm release wallet minor --dry-run
pnpm release wallet minor --prepare
```

Review the package manifest and changelog. Use the title printed by the script,
such as `chore(release): publish wallet v3.1.0`, and squash-merge the PR into
`main`. GitHub's trailing PR number is accepted.

If the package requires a new version of an internal dependency, release that
dependency first. The workflow waits for CI and security checks on the merged
commit and checks the packed dependency ranges against npm. It saves the verified
archives for 30 days, publishes the selected package, and creates the scoped tag
and GitHub Release after npm confirms the version and its integrity.

## Trusted publishing

In GitHub, allow `main` in the `npm` environment.

For each package, configure npm to trust `Dahkenangnon/oidfed`,
`release.yml`, and the `npm` environment. Enable direct publication with
`npm publish`.

If npm rejects an upload, check the publish job’s **Diagnose npm authentication**
step. It reports whether npm obtained a GitHub identity, exchanged it for a
registry token, or failed before the exchange. To inspect the package-specific
publisher record, run `npm trust list @oidfed/<package>` in an authenticated
maintainer session.

## Recover a release

Check the workflow summary. If npm accepted the upload and confirmation is
pending, wait for the version to appear before resuming. Sign in to [GitHub CLI](https://cli.github.com/)
with permission to run the Release workflow, then use the saved run ID.

```sh
pnpm release --resume 123456789
```

Recovery reuses the saved bundle and skips versions whose npm integrity
matches. If the bundle expired or npm reports a mismatch, investigate before
preparing another release.
