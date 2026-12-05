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

Publish within two days of creating a trusted publisher. The first successful
publish validates that connection. If an unused connection expires, replace it
and resume the saved release within the new window. [npm trusted publisher expiry](https://docs.npmjs.com/trusted-publishers/#trusted-publisher-configuration-expiry)

If npm rejects an upload, check the publish job’s **Diagnose npm authentication**
step. It reports whether npm obtained a GitHub identity, exchanged it for a
registry token, or failed before the exchange. To inspect the package-specific
publisher record, run `npm trust list @oidfed/<package>` in an authenticated
maintainer session.

## Recover a release

Check the workflow summary. After npm accepts an upload, the workflow allows
ten minutes for the version to appear. If confirmation is still pending, wait for
the version to appear before resuming. Sign in to [GitHub CLI](https://cli.github.com/)
with permission to run the Release workflow, then use the saved run ID.

```sh
pnpm release --resume 123456789
```

Recovery reuses the saved bundle and skips versions whose npm integrity
matches. If the bundle expired or npm reports a mismatch, investigate before
preparing another release.

During a release, defer changes to `.github/workflows/` until its tag and
GitHub Release are published. Other merges can proceed. If a workflow change
already landed and GitHub rejects tag or draft creation, verify the saved
source SHA and npm integrity. A maintainer with the required permissions can
create the missing scoped tag and draft at that SHA, then resume the original
run to verify the tag, attach the checksum and publish the release.
