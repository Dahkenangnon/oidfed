import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

const site = new URL("../build/client/", import.meta.url);
const actor = "docs/api/wallet/reference/classes/WalletInstance";

test("a Wallet actor and its operations are reachable on the prerendered site", async () => {
	const landing = await readFile(new URL("docs/api/wallet/index.html", site), "utf8");
	assert.ok(landing.includes(`href="/${actor}"`));
	const page = await readFile(new URL(actor + "/index.html", site), "utf8");
	assert.ok(page.includes('id="verifyfederatedcredential"'));
	assert.match(page, /packages\/wallet\/src\/instances\.ts/);
});

test("both documentation sidebars include getting started, topic groups and API links", async () => {
	const route = "docs/features/11.10.react-native";
	const page = await readFile(new URL(route + "/index.html", site), "utf8");
	const sidebars = [...page.matchAll(/<nav aria-label="Documentation"[^>]*>(.*?)<\/nav>/gs)];
	assert.equal(sidebars.length, 2);
	for (const [, nav] of sidebars) {
		assert.match(nav, /href="\/docs"[^>]*>Introduction<\/a>/);
		assert.doesNotMatch(nav, /href="\/docs\/features"/);
		const topics = nav.match(/<section aria-label="Core">(.*?)<\/section>/s)?.[1];
		assert.ok(topics);
		assert.match(topics, /<ul><li[^>]*><a[^>]*href="\/docs\/features\/1\.federation-participants"/);
		assert.ok(topics.includes(`href="/${route}"`));
		assert.equal(nav.split(`href="/${route}"`).length - 1, 1);
		const links = [...nav.matchAll(/href="([^"]+)"/g)].map((match) => match[1]);
		for (const href of ["/docs/quickstart", "/docs/packages", "/docs/concepts", "/docs/examples", "/docs/features/11.9.migration-v3"]) {
			assert.ok(nav.match(/<section aria-label="Getting started">(.*?)<\/section>/s)?.[1].includes(`href="${href}"`));
		}
		assert.match(nav, /aria-label="Federation extensions"/);
		assert.match(nav, /aria-label="Protocol workflows"/);
		assert.equal(new Set(links).size, links.length);
	}
});

test("existing bookmarks keep their fragments and the sitemap lists current references", async () => {
	const legacy = await readFile(new URL("docs/api/wallet/wallet/index.html", site), "utf8");
	assert.match(legacy, /Continue to the current documentation/);
	const roles = await readFile(new URL("docs/features/16.1.wallet-roles/index.html", site), "utf8");
	assert.ok(roles.includes('id="choose-your-actor"'));
	assert.ok(roles.includes('href="/' + actor + '"'));
	const sitemap = await readFile(new URL("sitemap.xml", site), "utf8");
	const guideIndex = await readFile(new URL("docs/features/index.html", site), "utf8");
	assert.match(guideIndex, /rel="canonical" href="https:\/\/oidfed.com\/docs"/);
	assert.ok(guideIndex.includes('href="/docs">Continue to the current documentation'));
	assert.ok(sitemap.includes("/docs/examples</loc>"));
	assert.ok(!sitemap.includes("/docs/features</loc>"));
	assert.ok(sitemap.includes(`/${actor}</loc>`));
	assert.ok(!sitemap.includes("/docs/api/wallet/wallet</loc>"));
});
