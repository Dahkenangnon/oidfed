import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

const site = new URL("../build/client/", import.meta.url);
const html = await readFile(new URL("ecosystem/index.html", site), "utf8");

test("all five publication tables are prerendered and each publication has one primary row", () => {
	const tables = [...html.matchAll(/<table class="ecosystem-catalogue">([\s\S]*?)<\/table>/g)];
	assert.deepEqual(tables.map(([, table]) => table.match(/<caption>(.*?)<\/caption>/)[1]), [
		"Final specifications",
		"OpenID Foundation and IETF working-group drafts",
		"Individual Internet-Drafts",
		"National and regional profiles",
		"Community and sector profiles",
	]);
	const links = [];
	for (const [, table] of tables) {
		assert.equal([...table.matchAll(/<th scope="col">/g)].length, 3);
		const rows = [...table.matchAll(/<th scope="row"><a[^>]+href="([^"]+)"/g)];
		assert.ok(rows.length > 0);
		links.push(...rows.map(([, url]) => url));
	}
	assert.equal(new Set(links).size, links.length);
	const text = tables[1][1].replace(/<!--[\s\S]*?-->|<[^>]*>/g, " ");
	assert.match(text, /Entity Collection Endpoint 1.0[^]*?Draft 02[^]*?OidFed implements\s+Draft 01/);
	assert.match(text, /ACME with OpenID Federation 1.0[^]*?Active WG draft/);
	const dates = [...html.matchAll(/<time[^>]*dateTime="([^"]+)"/gi)].map(([, date]) => date);
	assert.ok(dates.length >= 5);
	assert.deepEqual(dates, dates.toSorted().reverse());
});

test("old Journal bookmarks lead to the canonical directory and their original sections", async () => {
	const [legacy, rules, sitemap] = await Promise.all(
		["trust-journal/index.html", "_redirects", "sitemap.xml"].map((path) => readFile(new URL(path, site), "utf8")),
	);
	assert.ok(legacy.includes('href="/ecosystem">Continue to the ecosystem directory'));
	assert.match(legacy, /name="robots" content="noindex/);
	assert.match(rules, /^\/trust-journal \/ecosystem 301$/m);
	assert.match(rules, /^\/trust-journal\/ \/ecosystem 301$/m);
	assert.match(html, /rel="canonical" href="https:\/\/oidfed.com\/ecosystem"/);
	assert.doesNotMatch(html, /href="\/trust-journal/);
	assert.ok(sitemap.includes("https://oidfed.com/ecosystem</loc>"));
	assert.ok(!sitemap.includes("/trust-journal"));
	for (const id of ["specifications", "standards", "deployments", "guides", "related"]) {
		assert.ok(html.includes('href="#' + id + '"'));
		assert.equal(html.split('id="' + id + '"').length, 2);
	}
});
