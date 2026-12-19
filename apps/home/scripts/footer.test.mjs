import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

async function footer(path) {
	const page = new URL(`../build/client/${path}index.html`, import.meta.url);
	const html = await readFile(page, "utf8");
	const match = html.match(/<footer\b[^>]*>([\s\S]*?)<\/footer>/);
	assert.ok(match, page.pathname);
	if (path) {
		assert.match(html, /<header class="site-header reader-nav"/);
		assert.match(match[0], /<footer class="reader-footer\b/);
		if (!path.startsWith("docs/")) {
			assert.match(html, /class="docs-layout resource-layout /);
			assert.match(html, /aria-label="Project resources"/);
			assert.match(html, /<header class="resource-hero [^"]*"><div class="site-hero-shapes" aria-hidden="true"/);
		} else {
			assert.doesNotMatch(html, /class="site-hero-shapes"/);
		}
	}
	const content = match[1];
	assert.match(content, /© (?:<!-- -->)?\d{4}(?:<!-- -->)? Yamonwan Justin Dah-kenangnon/);
	assert.equal(content.match(/href="mailto:dah\.kenangnon@gmail\.com"/g)?.length, 1);
	return content;
}

test("all secondary pages share the compact globe footer", async () => {
	for (const path of ["docs/", "docs/api/wallet/", "docs/features/16.wallet/", "about/", "ecosystem/"]) {
		const content = await footer(path);
		assert.equal(content.match(/<a\b/g)?.length, 1);
		assert.doesNotMatch(content, /<(?:nav|button)\b/);
	}
});

test("the home footer starts with the wordmark and offers eight navigation links plus the integration contact", async () => {
	const content = await footer("");
	assert.match(content, /^\s*<div\b[^>]*>\s*<img\b[^>]*alt="OidFed"/);
	const nav = content.match(/<nav\b[^>]*>([\s\S]*?)<\/nav>/)?.[1];
	assert.ok(nav);
	const destinations = Array.from(nav.matchAll(/<a\b[^>]*\bhref="([^"]+)"/g), (match) => match[1]);
	assert.deepEqual(destinations, [
		"/docs/api",
		"https://learn.oidfed.com",
		"https://explore.oidfed.com",
		"https://fed.oidfed.com",
		"https://openid.net/specs/openid-federation-1_1-final.html",
		"https://openid.net/specs/openid-federation-connect-1_1-final.html",
		"/about",
		"https://openid.net/specs/openid-federation-wallet-1_0-06.html",
	]);
});

test("the public footer loads a compact wordmark on demand", async () => {
	const html = await footer("");
	const image = html.match(/<img\b[^>]*footer-dark[^>]*>/)?.[0];
	assert.ok(image);
	assert.match(image, /loading="lazy"/);
	const path = image.match(/src="([^"]+)"/)?.[1];
	assert.ok(path?.startsWith("/assets/"));
	const bytes = await readFile(new URL("../build/client"+path,import.meta.url));
	assert.equal(bytes.toString("ascii",8,12),"WEBP");
	assert.ok(bytes.length < 100 * 1024);
});
