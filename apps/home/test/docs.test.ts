import assert from "node:assert/strict";
import { existsSync, readdirSync } from "node:fs";
import { bookmarkTargets, movedFragments, movedPages } from "../app/lib/api-bookmarks.server";
import { test } from "node:test";
import {
	documentation,
	guideCatalog,
	documentationSearchIndex,
	packagePages,
	renderDocumentation,
	renderMarkdown,
} from "../app/lib/docs.server";
import { searchDocs } from "../app/lib/docs-search";

test("the documentation routes cover all package indexes and TypeScript helpers", () => {
	const retired = new URL("../../../docs/api/", import.meta.url);
	assert.deepEqual(existsSync(retired) ? readdirSync(retired, { recursive: true }).filter(file => String(file).endsWith(".md")) : [], []);
	assert.equal(documentation.get("/docs/api"), ".api-reference/README.md");
	for (const [path, source] of documentation) {
		if (path === "/docs/api" || path.startsWith("/docs/api/")) assert.ok(source.startsWith(".api-reference/"), path);
	}
	for (const name of ["authority", "core", "crypto", "leaf", "oidc", "wallet"]) {
		assert.equal(documentation.get(`/docs/api/${name}`), `.api-reference/@oidfed/${name}/README.md`);
		assert.ok(renderDocumentation(`/docs/api/${name}`)?.title);
	}
	assert.match(
		renderDocumentation("/docs/examples/software-crypto")?.html ?? "",
		/class="language-ts"/,
	);
	assert.equal(renderDocumentation("/docs/../package"), undefined);
});

test("older bookmarks resolve to a current export or workflow", () => {
	const path = "/docs/api/wallet/wallet";
	const targets = bookmarkTargets(path, documentation, "../../docs");
	assert.equal(targets.walletproviderrole, "/docs/api/wallet/reference/classes/WalletProviderRole");
	assert.equal(targets["choose-your-actor"], "/docs/features/16.1.wallet-roles#choose-your-actor");
	for (const path of [...movedPages.keys(), ...documentation.keys()]) {
		for (const value of Object.values(movedFragments(path))) {
			const [route, id] = value.split("#");
			const page = renderDocumentation(route!);
			assert.ok(page, value);
			if (id) assert.ok(page.headings.some(item => item.id === id), value);
		}
	}
});

test("markdown generates local routes, stable anchors, and GitHub links for other source files", () => {
	const page = renderMarkdown(
		"features/1.federation-participants.md",
		[
			"# Core",
			"",
			"## `createTrustAnchorSet()`",
			"",
			"## `createTrustAnchorSet()`",
			"",
			"[Storage](11.1.storage.md#record-validation) and [contributing](../../CONTRIBUTING.md).",
		].join("\n"),
	);
	assert.deepEqual(
		page.headings.map(({ id }) => id),
		["createtrustanchorset", "createtrustanchorset-1"],
	);
	assert.match(page.html, /href="\/docs\/features\/11\.1\.storage#record-validation"/);
	assert.match(
		page.html,
		/href="https:\/\/github.com\/Dahkenangnon\/oidfed\/blob\/main\/CONTRIBUTING.md"/,
	);
});

test("only plain details and summary tags survive markdown HTML rendering", () => {
	const page = renderMarkdown(
		"README.md",
		[
			"# Docs",
			"",
			"<details>",
			"<summary>Example</summary>",
			"",
			"**Rendered Markdown** with <aside>escaped HTML</aside>.",
			"",
			"</details>",
			"",
			'<details title="custom">Unsupported attributes</details>',
		].join("\n"),
	);
	assert.match(page.html, /<details><summary>Example<\/summary>/);
	assert.match(page.html, /<strong>Rendered Markdown<\/strong>/);
	assert.match(page.html, /&lt;aside&gt;escaped HTML&lt;\/aside&gt;/);
	assert.doesNotMatch(page.html, /<details title=/);
});

test("the sidebar includes every numbered feature guide in numeric order", () => {
	const links = guideCatalog.flatMap(({ path, guides }) => [
		path,
		...guides.map((guide) => guide.path),
	]);
	assert.deepEqual(
		links.sort(),
		[...documentation.keys()].filter((path) => path.startsWith("/docs/features/")).sort(),
	);
	const marks = guideCatalog.find(({ path }) => path === "/docs/features/6.trust-marks");
	assert.ok(marks);
	assert.match(marks.guides[1]?.path ?? "", /\/6\.2\./);
	assert.match(marks.guides[8]?.path ?? "", /\/6\.10\./);
});

test("the sidebar groups generated API pages by package and public subpath", () => {
	assert.ok(packagePages.some(({ path }) => path === "/docs/api/crypto/reference/web"));
	assert.ok(packagePages.some(({ path }) => path === "/docs/api/wallet"));
	assert.ok(packagePages.length < 20);
});

test("wallet actors expose inherited operations, status defaults and working source links", () => {
	const wallet = renderDocumentation("/docs/api/wallet/reference/classes/WalletInstance");
	assert.ok(wallet);
	assert.ok(wallet.headings.some(({ id }) => id === "verifyfederatedcredential"));
	assert.match(wallet.html, /same wallet instance/);
	assert.match(wallet.html, /Defined in: .*?packages\/wallet\/src\/instances\.ts/);
	if (wallet.edit) assert.match(wallet.edit, /\/blob\/[a-f0-9]{40}\/packages\/wallet\/src\/instances\.ts#L\d+$/);
	assert.match(renderDocumentation("/docs/api/wallet/reference/type-aliases/AttestationStatusPolicy")?.html ?? "", /Defaults to false/);
	assert.match(renderDocumentation("/docs/features/16.1.wallet-roles")?.html ?? "", /id="choose-your-actor"/);
});

test("generated TypeScript signatures have theme colors and retain links to the referenced types", () => {
	const page = renderDocumentation("/docs/api/core/reference/functions/resolveEntityKeys");
	const signature = page?.html.match(/<pre[^>]*aria-label="TypeScript declaration"[^>]*>.*?<\/pre>/s)?.[0];
	assert.ok(signature);
	assert.match(signature, /<span style="--shiki-light:#[^;]+;--shiki-dark:#[^"]+">resolveEntityKeys<\/span>/);
	assert.match(signature, /<a href="\/docs\/api\/core\/reference\/type-aliases\/Result"><span[^>]*>Result<\/span><\/a>/);
	assert.match(renderMarkdown(".api-reference/index.md", "> **Note:** Read the guide.").html, /<blockquote>/);
	assert.match(renderMarkdown("features/example.md", "> **example**(): void").html, /<blockquote>/);
});

test("known fences receive light and dark tokens and unknown fences remain escaped text", () => {
	const page = renderMarkdown(
		"README.md",
		[
			"# Docs",
			"",
			"```typescript signature",
			'const name = "<tag>";',
			"```",
			"",
			"```unrecognized",
			"<tag>",
			"```",
		].join("\n"),
	);
	assert.match(page.html, /<pre class="shiki /);
	assert.match(page.html, /<code class="language-typescript"/);
	assert.match(page.html, /--shiki-light:#[^";]+;--shiki-dark:#[^";]+/);
	assert.match(page.html, /<pre><code class="language-unrecognized">&lt;tag&gt;/);
	assert.doesNotMatch(page.html, /<tag>/);
});

test("Mermaid diagrams provide escaped source before the browser renderer loads", () => {
	for (const path of ["/docs/features/11.7.crypto", "/docs/features/6.trust-marks"]) {
		const page = renderDocumentation(path);
		assert.ok(page);
		assert.match(
			page.html,
			/<figure class="docs-diagram" data-mermaid><div data-diagram-output><\/div>/,
		);
		assert.match(page.html, /<details open><summary>Diagram source<\/summary>/);
		assert.match(page.html, /<code class="language-mermaid"/);
	}
	const page = renderMarkdown("README.md", '```mermaid\nflowchart LR\nA["A < B & C"] --> D\n```');
	assert.match(page.html, /&(?:lt|#60|#x3c);/i);
	assert.match(page.html, /&(?:amp|#38|#x26);/i);
	assert.doesNotMatch(page.html, /A < B/);
});

test("the introduction links directly to first-run tasks and supporting references", () => {
	const page = renderDocumentation("/docs");
	assert.ok(page);
	assert.ok(page.headings.some(({ id }) => id === "where-to-start"));
	assert.ok(page.description.length >= 70 && page.description.length <= 160, page.description);
	for (const href of [
		"/docs/quickstart",
		"/docs/concepts",
		"/docs/packages",
		"/docs/features/3.1.chain-validation#verify-without-running-a-host",
		"/docs/features/15.2.oidc-automatic-registration",
		"/docs/features/16.5.wallet-attestation-verification",
		"/docs/examples",
		"/docs/api",
		"/docs/features/11.9.migration-v3",
	]) {
		assert.match(page.html, new RegExp(`href="${href}"`));
	}
});

test("feature index bookmarks lead to the introduction or the original example section", () => {
	const path = "/docs/features";
	assert.equal(movedPages.get(path), "/docs");
	assert.ok(!documentation.has(path));
	const targets = bookmarkTargets(path, documentation, "../../docs");
	assert.equal(targets["choose-a-topic"], "/docs#guide-topics");
	for (const id of ["shared-scenarios", "example-entity-identifiers", "using-the-examples"]) {
		assert.equal(targets[id], `/docs/examples#${id}`);
	}
	assert.ok(renderDocumentation("/docs/features/16.wallet")?.html.includes('href="/docs/examples#shared-scenarios"'));
});

test("a retired guide opens its new section and keeps shared heading names in context", () => {
	const oldPath = "/docs/features/9.2.subordinate-revocation";
	const newPath = "/docs/features/9.1.subordinate-updates";
	assert.equal(movedPages.get(oldPath), newPath);
	assert.equal(documentation.has(oldPath), false);
	const fragments = movedFragments(oldPath);
	assert.equal(fragments[""], newPath + "#withdraw-the-registration");
	assert.equal(fragments["what-your-application-owns"], newPath + "#handle-outstanding-statements");
	assert.equal(movedFragments("/docs/features/1.1.entity-roles")["full-academic-federation-example"],
		"/docs/features/11.5.http-wiring#full-academic-federation-example");
});

test("search prioritizes API symbols and links to rendered guide sections", () => {
	const entries = documentationSearchIndex();
	const [symbol] = searchDocs(entries, "discoverEntity");
	assert.equal(symbol?.path, "/docs/api/core/reference/functions/discoverEntity");
	const [section] = searchDocs(entries, "verify without running a host");
	assert.equal(section?.path, "/docs/features/3.1.chain-validation#verify-without-running-a-host");
	assert.ok(searchDocs(entries, "public key").length > 0);
	assert.deepEqual(searchDocs(entries, "xyz-no-such-guide"), []);
	assert.deepEqual(searchDocs(entries, "  "), []);
});

test("rendered HTTPS links open a new tab only for external destinations", () => {
	const page = renderMarkdown("README.md", [
		"[Spec](https://openid.net/specs/), [Explorer](https://explore.oidfed.com), [source](../CONTRIBUTING.md).",
		"[Guide](https://oidfed.com/docs/concepts), [section](#overview), [home](https://oidfed.com/), [email](mailto:docs@example.com).",
	].join("\n\n"));
	const links = [...page.html.matchAll(/<a\b[^>]*>/g)].map(([link]) => link);
	assert.equal(links.length, 7);
	for (const link of links.slice(0, 3)) {
		assert.match(link, /target="_blank"/);
		assert.match(link, /rel="noopener noreferrer"/);
	}
	for (const link of links.slice(3)) assert.doesNotMatch(link, /target=/);
});
