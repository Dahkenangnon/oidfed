import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

test("the walkthrough is the canonical homepage and the former preview redirects", async () => {
	const site = new URL("../build/client/", import.meta.url);
	const [home, preview, sitemap] = await Promise.all(
		["index.html", "home2/index.html", "sitemap.xml"].map((path) =>
			readFile(new URL(path, site), "utf8"),
		),
	);
	assert.doesNotMatch(home, /name="robots" content="noindex/);
	assert.ok(home.includes('rel="canonical" href="https://oidfed.com"'));
	assert.ok(home.includes('property="og:url" content="https://oidfed.com"'));
	assert.equal([...home.matchAll(/type="application\/ld\+json"/g)].length, 3);
	assert.match(preview, /Continue to the homepage/);
	assert.doesNotMatch(preview, /class="walkthrough"/);
	const redirects = await readFile(new URL("_redirects", site), "utf8");
	for (const path of ["/home2", "/home2/"]) assert.ok(redirects.split("\n").includes(path + " / 301"));
	assert.equal([...sitemap.matchAll(/<loc>https:\/\/oidfed\.com\/<\/loc>/g)].length, 1);
	assert.match(home, /<select[^>]*>[^<]*<option[^>]*value="oidc"[^>]*>OpenID Connect<\/option><option value="wallet">Wallet \(Draft 06\)<\/option>/);
	assert.equal([...home.matchAll(/<select\b/g)].length, 3);
	assert.match(home, /<header class="site-header walk-home-nav">/);
	assert.doesNotMatch(sitemap, /<loc>[^<]*\/home2/);
	assert.doesNotMatch(
		home,
		/participant\.mjs|127\.0\.0\.1|data:text\/javascript|\/home2\/examples\/|npm install|curl -/,
	);
});

test("the default participant goes from role selection through publication to rollover", async () => {
	const page = await readFile(new URL("../build/client/index.html", import.meta.url), "utf8");
	assert.deepEqual(
		[...page.matchAll(/<section id="([^"]+)"[^>]*class="walk-step"/g)].map(([, id]) => id),
		[
			"quickstart",
			"hierarchy",
			"framework",
			"custody",
			"publish",
			"enroll",
			"exchange",
			"operate",
			"rollover",
		],
	);
	const firstStep = page.slice(page.indexOf('<section id="quickstart"'), page.indexOf('<section id="hierarchy"'));
	assert.match(firstStep, /Suppose a group of universities[\s\S]*?<select[\s\S]*?Your campus portal/);
	assert.ok(page.includes('href="/docs/quickstart"'));
	const monitoring = page.slice(page.indexOf('<section id="monitor"'));
	assert.ok(page.indexOf('<section id="monitor"') > page.indexOf('<section id="rollover"'));
	assert.match(monitoring, /href="https:\/\/explore\.oidfed\.com\/chain"/);
	assert.match(monitoring, /href="https:\/\/github\.com\/Dahkenangnon\/oidfed\/blob\/main\/tools\/cli\/docs\/readme\.md"/);
	assert.match(page, /Trust Anchor signs directly for Campus portal/);
	const globe = page.match(/<figure class="walk-atlas">([\s\S]*?)<\/figure>/)?.[1];
	assert.ok(globe, "the globe is available before hydration");
	assert.match(globe, /<svg[^>]*role="img"/);
	assert.match(globe, /<path d="M/);
	assert.match(globe, /<q>an agreement between parties that trust each other<\/q>/);
	assert.ok(globe.includes('href="https://openid.net/specs/openid-federation-1_0.html#abstract"'));
	assert.match(globe, /aria-label="Pause globe rotation"/);
	const examples = [...page.matchAll(/<pre\b[^>]*>[\s\S]*?<\/pre>/g)];
	assert.equal(examples.length, 8);
	for (const [example] of examples) {
		assert.match(example, /class="language-typescript"/);
		assert.match(example, /--shiki-dark/);
	}
});
