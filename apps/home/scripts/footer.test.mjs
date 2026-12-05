import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

async function footer(path) {
	const page = new URL(`../build/client/${path}index.html`, import.meta.url);
	const html = await readFile(page, "utf8");
	const match = html.match(/<footer\b[^>]*>([\s\S]*?)<\/footer>/);
	assert.ok(match, page.pathname);
	return match[1];
}

test("documentation pages prerender a single copyright row", async () => {
	for (const path of ["docs/", "docs/api/wallet/", "docs/features/16.wallet/"]) {
		const content = await footer(path);
		assert.match(content.replace(/<[^>]+>/g, "").trim(), /^© \d{4} Yamonwan Justin Dah-kenangnon$/);
		assert.doesNotMatch(content, /<(?:a|nav|button)\b/);
	}
});

test("public pages retain footer navigation and licenses", async () => {
	for (const path of ["", "about/", "ecosystem/", "trust-journal/"]) {
		const content = await footer(path);
		assert.match(content, /<nav\b/);
		assert.match(content, /Libraries: Apache-2\.0/);
		assert.match(content, /This site: MIT/);
	}
});
