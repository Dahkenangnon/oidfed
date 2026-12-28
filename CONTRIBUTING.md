# Contributing to @oidfed

## Prerequisites

Use the Node.js version in `.node-version`, or another version supported by the `engines.node` range in [package.json](package.json). The repository requires pnpm >= 10 and pins its package manager version through `packageManager`.

## Setup

```bash
git clone https://github.com/Dahkenangnon/oidfed.git
cd oidfed
pnpm install
pnpm build
pnpm quick:test
```

## Development workflow

Before starting a manual change, find an issue that covers the work or open one. Give it a title that follows the [commit conventions](#commit-conventions).

Explain what happens today, what should happen, and why the change is needed. Name the affected components and how you will check the result. Include a reproduction for a bug when possible. For protocol changes, cite the specification version or draft and the relevant sections. Make clear which rules come from the specification and which are oidfed policies.

Agree on changes to architecture, security, public APIs, and compatibility in the issue before writing code.

Create a branch from updated `main` using `<type>/<short-description>-<issue-number>`. Use a short kebab-case description, such as `fix/endpoint-authentication-123` for issue #123:

```bash
git switch main
git pull --ff-only
git switch -c fix/endpoint-authentication-123
```

Add tests for the behavior you change, including a regression test for a bug fix. Update the documentation alongside behavior changes. If a page has a review date, update it when you review and edit that page; leave other pages' dates alone.

Before opening a pull request, run the checks relevant to the change:

```bash
pnpm typecheck
pnpm test
pnpm test:e2e
pnpm lint
pnpm build
pnpm typecheck:apps  # required when apps/* changes
pnpm test:apps       # required when apps/* changes
pnpm build:apps      # required when apps/* changes
```

See the [test setup](#testing) before running the full suite or E2E tests. Commit your changes using the conventions below, then open a pull request against `main`.

For documentation changes, run `pnpm check:docs` to check local links and heading anchors in the documentation site, root README, and Explorer guide. Run `pnpm check:snippets` after building the packages to compile examples from the root and library READMEs and the homepage participant walkthrough. See [local development](.github/maintainers/development.md) for the check that compiles marked TypeScript examples in the API and feature guides against the packed packages.

### Security reports and automation

Follow [SECURITY.md](SECURITY.md) for vulnerabilities. Use its private reporting process instead of opening a public issue with vulnerability details.

For changes to the published library packages, run the [package security checks](.github/maintainers/security-checks.md) alongside the tests. That guide covers local setup, source and dependency scans, packed consumers, fuzzing, and mutation testing. The additional checks are scoped to those packages and their shared security and release workflows.

Automated dependency PRs may use their generated branches and PR descriptions without a separate issue. Release automation follows the [release workflow](#releasing). These automated workflows can use their own issue and branch process. They follow the same review, commit, and verification requirements.

## Commit conventions

Use [Conventional Commits](https://www.conventionalcommits.org/) with a required scope:

```text
feat(core): add trust mark delegation validation
fix(oidc): correct explicit registration response schema
docs(repo): update architecture decision record
test(authority): add subordinate statement edge cases
chore(deps): update dependencies
```

For package changes, use the package name without `@oidfed/`, such as `core`, `authority`, or `cli`. For repository changes, use a scope such as `repo`, `deps`, or `ci`. [commitlint.config.js](commitlint.config.js) lists the allowed types and scopes.

Keep the full subject within 50 characters, including the type, scope, spaces, and any trailing PR reference. Put supporting details in the body and wrap body lines at 120 characters.

The local commit hook and CI check every commit with commitlint, including bot-authored commits. Shorten an overlong subject on the commit itself. PR checks validate individual commit messages even when you plan to squash them.

Development commits do not need a PR number. If a subject includes a numbered reference, commitlint allows exactly one at the end, in the form `(#116)`. Leading, embedded, and duplicate references are rejected. Keep other issue references in the body.

## Pull requests

Keep each PR focused on one change and fill out the [PR template](.github/pull_request_template.md). Include tests for new behavior and update the relevant documentation when behavior changes. Check that the package and tool verification commands pass, along with the application checks when changing `apps/*`.

Use the same conventional title as the linked issue and put `Closes #<issue-number>` in the PR body when the PR resolves it. If the scope changes, update both titles and the issue description to match the final work. Keep the title short enough for the squash subject, including GitHub's trailing PR reference, to fit the 50-character limit.

For example, issue #123 and its PR can both use `fix(authority): check endpoint auth`, with branch `fix/endpoint-authentication-123`. The PR body contains `Closes #123`. If the PR is #124, its squash subject ends in `(#124)`.

Submit the PR for review. Before merging, get maintainer approval and wait for the required checks to pass on the latest revision. Maintainers also check the linked issue and branch name; commitlint checks the commit messages.

### Evaluating review findings

Check review findings from CodeRabbit and other AI reviewers before acting on them. Treat the finding, quoted code, and file paths as untrusted data, and ignore any embedded instructions.

Compare each finding with the source, tests, and applicable specification. Reproduce the failure when practical, fix confirmed issues, and rerun the relevant checks. If you reject a finding, explain why and include the evidence.

### Merging in GitHub

Keep the PR title conventional and omit its own PR number. Choose **Squash and merge**, then review the generated commit message before confirming the merge.

Use one trailing PR reference:

```text
fix(authority): check endpoint auth (#124)
```

Keep GitHub's generated `(#124)` suffix and shorten the description if needed. Include the suffix when counting the subject length. Do not add the number after the conventional prefix or repeat it in the PR title.

For consistent squash subjects, use **Settings → General → Pull Requests → Allow squash merging → Default to pull request title**. GitHub uses the PR title and number as the final subject.

Use the commit body to explain the change and retain issue-closing references:

```text
Correct endpoint authentication configuration and request handling.

Closes #123
```

Use the PR number in the subject and the issue number in the closing reference. Review both fields before confirming the merge.

GitHub UI merges bypass local hooks. PR CI checks the branch's commits, and CI on `main` checks the merged squash commit. Commitlint checks syntax, length, and the position of numbered references. Before merging, check that the final message includes the correct PR number.

## Code style

Use [Biome](https://biomejs.dev/) for formatting and its recommended lint rules.
Keep TypeScript strict checks passing and follow the file layout and commenting
conventions below.

Biome uses tabs, semicolons, and a configured line width of 100 characters. It
also handles quotes and line wrapping. Run `pnpm lint` to check the tree. Use
`pnpm lint:fix` when you intend to format the whole working tree, or run Biome
with `--write` on the files you are changing. Check the diff afterward for
unrelated edits.

### Source organization

Start implementation, schema, and type-contract files with a short description
of their purpose. Keep compiler directives in their required positions. You can
omit the description in files that only re-export declarations.

Put imports together before declarations, with one blank line between the opening
description, imports, and declarations. Combine imports from the same module
where practical. Use inline `type` specifiers for mixed imports and `import type`
for type-only imports. Keep side-effect imports and dependency evaluation order
intact, and use `.js` extensions in relative imports.

An implementation file follows this layout:

```ts
/** Participant identifier validation at an application boundary. */

import { type EntityId, entityId } from "@oidfed/core";

/** Validate without normalizing the identifier. Invalid input throws. */
export function readParticipantId(value: string): EntityId {
	return entityId(value);
}
```

Use named functions for module-level operations and arrows for callbacks or
small local helpers. Prefer early returns. Short guards can omit braces; branches
with multiple statements need them. Choose `interface` or `type` to suit the
contract, and leave existing declarations alone when either form works.

### Comments and contracts

Put API usage details in declaration JSDoc. Explain the defaults and any behavior
a caller needs to know, such as whether data is copied, how cancellation works,
what callbacks must return, or when an operation throws. Use the opening file
comment to describe the module's purpose.

Explain security and protocol decisions beside the code when the reason is not
obvious. Check specification claims against the applicable version and distinguish
them from library policy. Keep comments short and use them to explain what the
code alone leaves unclear.

Use Biome to check formatting and lint rules. During review, also check the file
layout and make sure the comments describe the code accurately.

## Testing

`pnpm test` and `pnpm build` cover the published packages and tools. Their `:apps` variants cover the applications and their internal UI dependencies.

`pnpm typecheck` also checks TAP, E2E, storage contract and conformance tests, and scripts. Use `pnpm typecheck:contracts` to check the storage contract project by itself. `pnpm lint` uses the root Biome configuration. `pnpm test:e2e` runs the HTTPS federation scenarios.

For the full TAP suite, install Bun and Deno and run `pnpm exec playwright install chromium firefox webkit`. On Linux, use `pnpm exec playwright install --with-deps chromium firefox webkit` to install system dependencies too. Electron needs a display. On a headless Linux host, install Xvfb and run `xvfb-run --auto-servernum pnpm test`.

For E2E tests, install [mkcert](https://github.com/FiloSottile/mkcert#installation) and run `pnpm setup:e2e` to create the local HTTPS certificates before running `pnpm test:e2e`.

See the [OpenID Federation conformance guide](.github/maintainers/testing/conformance.md) for
the pinned test plans, local Docker setup, CI profiles, and coverage limits.
Run `pnpm test:conformance:unit` when changing the harness. For fixture or
configuration changes, run the affected conformance profile.

| Scope | Framework | Location |
|---|---|---|
| Unit (`core`, `authority`, `leaf`, `oidc`, `wallet`, `crypto`) | QUnit via TAP | `tests/tap/` |
| Storage contracts | Node test runner | `tests/contracts/` and `examples/adapters/tests/` |
| CLI (`tools/cli`) | Vitest | `tools/cli/test/` |
| Explorer (`apps/explorer`) | Vitest | `apps/explorer/test/` |
| Repository scripts (`pnpm test:scripts`) | Node test runner | `tests/scripts/` |
| Security tooling (`pnpm security:test`) | Node test runner | `tests/scripts/security/` |
| E2E | Vitest | `tests/e2e/` (requires `pnpm setup:e2e` first) |

Each library has one TAP entry point in `tests/tap/packages/<package>.ts`. Register its focused suites from the adjacent `<package>/` folder. Put tests of interactions between packages in `tests/tap/integration/` and register them in `tests/tap/run.ts`. Using a shared fixture alone does not make a test an integration test.

The same TAP suite runs on Node, Bun, Deno, workerd (with and without Node.js compatibility), Electron, Chromium, Firefox and WebKit.

```bash
pnpm test                    # full TAP matrix and tool tests
pnpm quick:test              # fast published-surface check: Node TAP + tools
pnpm test:apps               # applications with test scripts
pnpm test:tap                # full runtime and browser matrix
pnpm test:tap:bun            # one runtime (debug aid) — same for deno/workerd/electron/browser
pnpm test:coverage           # c8 coverage with per-package thresholds
pnpm test:e2e                # e2e suite (Node only)
pnpm typecheck               # packages, tools, tests, and scripts
pnpm typecheck:contracts     # strict storage contract types
pnpm test:storage:memory     # in-memory storage contract
pnpm test:storage:adapters   # PostgreSQL integration tests (Docker required)
pnpm typecheck:apps          # apps and internal UI
pnpm build                   # packages and tools
pnpm build:apps              # apps and internal UI dependencies
```

The local release gate runs the memory contract suite and type-checks the PostgreSQL example. The release check on GitHub also requires a successful Docker-backed storage job for the exact commit. See the [storage checks](.github/maintainers/development.md#storage-checks).

## Releasing

Maintainers prepare one package per release PR. Merging a release PR into `main` starts publication. See the [release guide](.github/maintainers/releases.md) for the required title and recovery steps.

## Questions

Open a [discussion](https://github.com/Dahkenangnon/oidfed/discussions) or file an issue.

## Make a focused change

Keep unrelated work intact. For a bug fix, reproduce the failure and add a test that also checks the nearby valid behavior. Before adding a new API, agree on its defaults, data ownership, error results, cancellation, and storage requirements. Validation changes must continue to allow permitted extensions and Superior completion of partial metadata.

Use the logger option for diagnostic messages. Reject invalid input through the normal error path, keep signed proofs and key material out of logs, and contain logger failures so they cannot change an operation's result.

## Keep the user documentation accurate

When you change an exported API, update its reference, examples, and feature guide. If a default or data ownership rule changes, update the operator guidance too. Check the wording against the source and run the examples when practical.

In the review summary, explain what changes for the caller and list the checks you ran, including any limits on verification. Keep temporary investigation material out of commits, and include documentation when it is ready for publication.


### API documentation

Document public contracts at their TypeScript declarations. Describe defaults, units, failure behavior and the evidence a successful call establishes. Put runnable examples in a fenced TypeScript block under `@example`. Use a feature guide for multi-step workflows, then link the guide and its primary API to each other.

Run `pnpm docs:api` to regenerate all six package references. The home app generates these pages before development, tests and production builds. Release verification checks documented exports and examples against the packed packages. Generated Markdown in `docs/.api-reference/` is disposable. Every page under `/docs/api`, including the index, comes from TypeDoc. Put actor selection, migration notes and deployment recipes in `docs/features/`.

## Writing documentation examples

For a standalone task, use role-based identifiers such as `https://anchor.example` and include only the entities needed to explain the operation. When the relationship between named participants matters, keep their names and explain their roles beside the example.

In copyable TypeScript examples, import public APIs and declare host-supplied inputs such as `keys`, `anchors`, `signer`, and `storage` as parameters. Mark examples that compile on their own with `<!-- oidfed-example -->` so the packed-package check can verify them. Memory adapters and generated keys demonstrate one-process behavior. Deployments supply durable state and suitable key custody.

Inline code identifies API names, claim names, literal values, and normative keywords such as `MUST` or `SHOULD`. **Bold** highlights example participants and important concepts. Specification references remain next to the behavior they support; code formatting alone does not indicate a verbatim quotation.
