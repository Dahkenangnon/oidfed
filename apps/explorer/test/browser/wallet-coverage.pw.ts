/** Verify the production browser bundle can check a credential without sending it to a federation or relay. */
import { expect, test } from "@playwright/test";
import { SigningEntryFixture } from "../../../../tests/tap/fixtures/software-crypto";
import { walletFederation } from "../../../../tests/tap/fixtures/wallet";

test("checks a signed SD-JWT VC with a local anchor and makes no outbound lookup", async ({
	page,
}) => {
	const f = await walletFederation();
	const signer = new SigningEntryFixture(f.protocol.issuer.privateKey);
	const jwt = await signer.signJwt(
		new TextEncoder().encode(
			JSON.stringify({
				iss: f.ids.issuer,
				iat: 1490,
				exp: 1800,
				vct: "https://issuer.example/type",
			}),
		),
		{ typ: "dc+sd-jwt", alg: "ES256", trust_chain: f.chains.get(f.ids.issuer) },
	);
	const unexpected: string[] = [];
	await page.route(/https:\/\/.*\.example\/|\/api\/federation\/read/, (route) => {
		unexpected.push(route.request().url());
		return route.abort();
	});
	await page.addInitScript(
		(pin) => {
			localStorage.setItem("oidfed-explorer-settings", JSON.stringify({ trustAnchors: [pin] }));
			localStorage.setItem("oidfed-explorer-lookup-mode", "browser");
		},
		{ entityId: f.ids.anchor, jwks: { keys: [f.keys.anchor.publicKey] } },
	);
	await page.clock.setFixedTime(new Date(1500000));
	await page.goto("/wallet");
	await page.getByText("Verify a signed wallet artifact offline").click();
	await page.locator('details[open] select[name="kind"]').selectOption("sd");
	await page.getByLabel("Serialized SD-JWT VC").fill(jwt + "~");
	await page.getByRole("button", { name: "Verify offline" }).click();
	await expect(page.getByText("Credential issuer binding verified")).toBeVisible();
	await expect(page.getByRole("definition").filter({ hasText: f.ids.issuer })).toBeVisible();
	expect(unexpected).toEqual([]);
});

test("preserves repeated Resolve types in shareable inputs", async ({ page }) => {
	const query = new URLSearchParams({
		entity: "https://resolver.example",
		subject: "https://subject.example",
		anchor: "https://anchor.example",
	});
	query.append("entity_type", "federation_entity");
	query.append("entity_type", "custom_role");
	await page.goto("/resolve?" + query);
	await expect(
		page.getByRole("textbox", { name: "Entity types (space-separated, optional)", exact: true }),
	).toHaveValue("federation_entity custom_role");
	const href = await page.getByRole("link", { name: "Link to these inputs" }).getAttribute("href");
	expect(
		new URL(href ?? "", "https://explorer.example").searchParams.getAll("entity_type"),
	).toEqual(["federation_entity", "custom_role"]);
});

test("keeps an unsuccessful authenticated lookup on the approved browser transport", async ({
	page,
	browserName,
}) => {
	const f = await walletFederation(),
		id = f.ids.anchor,
		endpoint = id + "/list";
	const now = Math.floor(Date.now() / 1000);
	const signer = new SigningEntryFixture(f.keys.anchor.privateKey);
	const ec = await signer.signJwt(
		new TextEncoder().encode(
			JSON.stringify({
				iss: id,
				sub: id,
				iat: now,
				exp: now + 900,
				jwks: { keys: [f.keys.anchor.publicKey] },
				metadata: {
					federation_entity: {
						federation_list_endpoint: endpoint,
						federation_list_endpoint_auth_methods: ["api_key"],
					},
				},
			}),
		),
		{ typ: "entity-statement+jwt", alg: "ES256", kid: f.keys.anchor.publicKey.kid },
	);
	const cors = {
		"access-control-allow-origin": "*",
		"access-control-allow-headers": "X-Api-Key,Content-Type",
		"access-control-allow-methods": "GET,POST,OPTIONS",
	};
	const escaped: string[] = [];
	let posts = 0;
	await page.addInitScript(() => localStorage.setItem("oidfed-explorer-lookup-mode", "browser"));
	await page.route("**/api/federation/read", (route) => {
		escaped.push("relay");
		return route.abort();
	});
	await page.route("https://other.example/**", (route) => {
		escaped.push("redirect");
		return route.abort();
	});
	await page.route(id + "/.well-known/openid-federation", (route) =>
		route.fulfill({ headers: cors, contentType: "application/entity-statement+jwt", body: ec }),
	);
	await page.route(endpoint, async (route) => {
		if (route.request().method() === "OPTIONS")
			return route.fulfill({ status: 204, headers: cors });
		expect(route.request().method()).toBe("POST");
		expect(route.request().headers()["x-api-key"]).toBe("test-credential");
		posts++;
		// Playwright WebKit cannot synthesize a 3xx response. Exercise the same transport-failure path there.
		if (browserName === "webkit") return route.abort("failed");
		await route.fulfill({
			status: 307,
			headers: { ...cors, location: "https://other.example/list" },
		});
	});
	await page.goto("/directory?entity=" + encodeURIComponent(id));
	await page.getByRole("button", { name: "Authentication required" }).click();
	const dialog = page.getByRole("dialog", { name: "Client credentials" });
	await dialog.getByLabel("Authenticated caller Entity ID").fill("https://caller.example");
	await dialog.getByLabel("Credential fields (JSON)").fill('{"X-Api-Key":"test-credential"}');
	await dialog.getByRole("button", { name: "Approve browser request" }).click();
	await expect.poll(() => posts).toBe(1);
	await expect(
		page.getByText(/browser could not read the authenticated response/i).first(),
	).toBeVisible();
	expect(escaped).toEqual([]);
	expect(
		await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage })),
	).not.toContain("test-credential");
});
