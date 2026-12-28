import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

const site = new URL("../build/client/", import.meta.url);
const html = await readFile(new URL("ecosystem/index.html", site), "utf8");

function section(id) {
	const start = html.indexOf(`<section id="${id}"`);
	assert.notEqual(start, -1, `Missing section: ${id}`);
	return html.slice(start, html.indexOf("</section>", start));
}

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
	const rows = tables.flatMap(([, table]) => table.split("</tr>").map((row) =>
		row.replace(/<!--[\s\S]*?-->|<[^>]*>/g, " ").replace(/\s+/g, " "),
	));
	assert.ok(rows.some((row) => /Entity Collection Endpoint 1\.0.*Draft 02 · under review.*OidFed implements Draft 01/.test(row)));
	assert.ok(rows.some((row) => /Wallet Architectures 1\.0.*Draft 06 · under review.*OidFed implements Draft 06 \(experimental\)/.test(row)));
	assert.ok(rows.some((row) => /OAuth Trust Framework for JWT Authorization Grants.*Active individual draft · 01.*editor’s draft/.test(row)));
	assert.ok(rows.some((row) => /ACME with OpenID Federation 1\.0.*Active WG draft/.test(row)));
});

test("standards updates link to the announcements in reverse chronological order", () => {
	const timeline = section("standards");
	assert.ok(timeline.includes("/notice-of-vote-for-proposed-implementers-draft-of-openid-federation-entity-collection-endpoint/"));
	assert.ok(timeline.includes("/public-review-period-for-proposed-implementers-draft-of-openid-federation-for-wallet-architectures/"));
	assert.ok(timeline.includes("/draft-mcguinness-oauth-id-assertion-framework/01/"));
	const dates = [...timeline.matchAll(/<time[^>]*dateTime="([^"]+)"/gi)].map(([, date]) => date);
	assert.ok(dates.length >= 5);
	assert.deepEqual(dates, dates.toSorted().reverse());
});

test("deployment sources, conformance tests and the scheduled workshop appear in their sections", () => {
	const deployments = section("deployments");
	for (const href of [
		"https://sandbox.swedenconnect.se/home/oidc",
		"https://ws26.garr.it/en/documents/983-ws26-04-11-vaghetti/file#page=9",
		"https://credentialengine.org/iir-governance-framework/",
		"https://openid.net/specs/aauth-protocol-1_0-00.html#section-11.2",
	]) {
		assert.ok(deployments.includes(`href="${href}"`), href);
	}
	const guides = section("guides");
	assert.ok(guides.includes('href="https://openid.net/certification/federation_testing/"'));
	const [recaps, upcoming] = guides.split("Upcoming workshop");
	assert.ok(recaps.includes("Read the recap"));
	assert.ok(upcoming.includes('href="https://indico.kit.edu/event/5756/">TIIME OpenID Federation Workshop</a>'));
	assert.match(upcoming, /<time dateTime="2027-03-05">5 March 2027<\/time>/i);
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
