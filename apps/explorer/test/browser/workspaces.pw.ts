/** Check transport isolation, directory pagination and public tool metadata in real browsers. */
import { generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { expect, test } from "@playwright/test";

const anchor = "https://authority.example",
	endpoint = "https://directory.example/collection";

test("browse an independent collection across pages and inspect a Wallet participant", async ({
	page,
}) => {
	await page.addInitScript(() => localStorage.setItem("oidfed-explorer-lookup-mode", "relay"));
	let relayCalls = 0;
	await page.route("**/api/federation/read", (route) => {
		relayCalls++;
		return route.abort();
	});
	const pages: string[] = [];
	await page.route(`${endpoint}**`, (route) => {
		const url = new URL(route.request().url());
		pages.push(url.searchParams.get("from") || "");
		expect(url.searchParams.get("trust_anchor")).toBe(anchor);
		expect(url.searchParams.get("entity_type")).toBe("openid_wallet_provider");
		expect(url.searchParams.has("limit")).toBe(false);
		const result =
			pages.length === 1
				? {
						entities: [{ entity_id: "https://first.example" }],
						last_updated: 1000,
						next: "opaque/+ token",
					}
				: { last_updated: 1001, entities: [{ entity_id: "https://second.example" }] };
		return route.fulfill({ json: result, headers: { "Access-Control-Allow-Origin": "*" } });
	});
	await page.goto("/wallet/directory?source=independent");
	await page.getByLabel("Collection URL").fill(endpoint);
	await page.getByLabel("Trust Anchor Entity ID").fill(anchor);
	await page.getByLabel("Entity type", { exact: true }).fill("openid_wallet_provider");
	await page.getByRole("button", { name: "List participants" }).click();
	await expect(page.getByRole("link", { name: "https://first.example" })).toBeVisible();
	await page.getByRole("button", { name: "Next page" }).click();
	await expect(page.getByText(/collection changed between pages/)).toBeVisible();
	await page.getByRole("link", { name: "https://second.example" }).click();
	await expect(page.getByRole("heading", { name: "Inspect participant trust" })).toBeVisible();
	await expect(page.getByLabel("Entity ID", { exact: true })).toHaveValue("https://second.example");
	expect(pages).toEqual(["", "opaque/+ token"]);
	expect(relayCalls).toBe(0);
});

test("serve route metadata to crawlers without including lookup inputs", async ({ request }) => {
	for (const path of ["/wallet", "/wallet/directory", "/chain/supplied", "/oidc/compare"]) {
		const response = await request.get(`${path}?entity=private-value`);
		const html = await response.text();
		expect(html).toContain(`rel="canonical" href="https://explore.oidfed.com${path}"`);
		expect(html).not.toContain("private-value");
		const image = `/social/${path.slice(1).replaceAll("/", "-")}.png`;
		expect(html).toContain(`property="og:image" content="https://explore.oidfed.com${image}"`);
		expect((await request.get(image)).headers()["content-type"]).toContain("image/png");
	}
});

test("validate a supplied chain locally and reject a different pinned key", async ({ page }) => {
	const leaf = "https://wallet.example";
	const now = Math.floor(Date.now() / 1000);
	const authorityKeys = generateKeyPairSync("ec", { namedCurve: "P-256" });
	const leafKeys = generateKeyPairSync("ec", { namedCurve: "P-256" });
	const publicKeys = (key: KeyObject) => ({
		keys: [{ ...key.export({ format: "jwk" }), kid: "fixture", alg: "ES256" }],
	});
	const jwt = (payload: object, key: KeyObject) => {
		const parts = [
			{ alg: "ES256", kid: "fixture", typ: "entity-statement+jwt" },
			{ iat: now, exp: now + 600, ...payload },
		]
			.map((value) => Buffer.from(JSON.stringify(value)).toString("base64url"))
			.join(".");
		return `${parts}.${sign("sha256", Buffer.from(parts), { key, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
	};
	const chain = [
		jwt(
			{
				iss: leaf,
				sub: leaf,
				authority_hints: [anchor],
				jwks: publicKeys(leafKeys.publicKey),
				metadata: { openid_wallet_provider: { vp_formats_supported: { "dc+sd-jwt": {} } } },
			},
			leafKeys.privateKey,
		),
		jwt({ iss: anchor, sub: leaf, jwks: publicKeys(leafKeys.publicKey) }, authorityKeys.privateKey),
		jwt(
			{
				iss: anchor,
				sub: anchor,
				jwks: publicKeys(authorityKeys.publicKey),
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${anchor}/fetch`,
						federation_list_endpoint: `${anchor}/list`,
					},
				},
			},
			authorityKeys.privateKey,
		),
	];
	let networkReads = 0;
	await page.route(/https:\/\/.*\.example\/|\/api\/federation\/read/, (route) => {
		networkReads++;
		return route.abort();
	});
	await page.addInitScript(() => localStorage.setItem("oidfed-explorer-lookup-mode", "browser"));
	for (const [key, valid] of [
		[authorityKeys.publicKey, true],
		[leafKeys.publicKey, false],
	] as const) {
		await page.goto("/");
		await page.evaluate(
			(settings) => localStorage.setItem("oidfed-explorer-settings", JSON.stringify(settings)),
			{ trustAnchors: [{ entityId: anchor, jwks: publicKeys(key) }] },
		);
		await page.goto(`/chain/supplied?entity=${encodeURIComponent(leaf)}`);
		await expect(page.getByRole("button", { name: "Validate evidence" })).toBeDisabled();
		await page.getByLabel("Trust chain", { exact: true }).fill(JSON.stringify(chain));
		await page.getByRole("button", { name: "Validate evidence" }).click();
		if (valid)
			await expect(page.getByRole("heading", { name: "Supplied chain validated" })).toBeVisible();
		else await expect(page.getByRole("alert")).toBeVisible();
	}
	expect(networkReads).toBe(0);
});

test("keep both scan results after submitting the authority and reloading", async ({ page }) => {
	const keys = generateKeyPairSync("ec", { namedCurve: "P-256" });
	const publicKey = { ...keys.publicKey.export({ format: "jwk" }), alg: "ES256", kid: "scan" };
	const now = Math.floor(Date.now() / 1000),
		list = `${anchor}/list`;
	const body = [
		{ typ: "entity-statement+jwt", alg: "ES256", kid: "scan" },
		{
			iss: anchor,
			sub: anchor,
			iat: now,
			exp: now + 600,
			jwks: { keys: [publicKey] },
			metadata: {
				federation_entity: {
					federation_fetch_endpoint: `${anchor}/fetch`,
					federation_list_endpoint: list,
				},
			},
		},
	]
		.map((v) => Buffer.from(JSON.stringify(v)).toString("base64url"))
		.join(".");
	const signature = sign("sha256", Buffer.from(body), {
		key: keys.privateKey,
		dsaEncoding: "ieee-p1363",
	}).toString("base64url");
	await page.addInitScript(
		({ anchor, publicKey }) => {
			localStorage.setItem("oidfed-explorer-lookup-mode", "browser");
			localStorage.setItem(
				"oidfed-explorer-settings",
				JSON.stringify({ trustAnchors: [{ entityId: anchor, jwks: { keys: [publicKey] } }] }),
			);
		},
		{ anchor, publicKey },
	);
	const headers = { "access-control-allow-origin": "*" };
	await page.route(`${anchor}/.well-known/openid-federation`, (route) =>
		route.fulfill({
			body: `${body}.${signature}`,
			contentType: "application/entity-statement+jwt",
			headers,
		}),
	);
	await page.route(list, (route) => route.fulfill({ json: [], headers }));
	for (const [path, button, result] of [
		["/health", "Run Health Check", "Inconclusive"],
		["/expiry", "Scan", "The authority listed no immediate subordinates."],
	] as const) {
		await page.goto(path);
		await page.locator("main input[type=url]").first().fill(anchor);
		await page.getByRole("button", { name: button, exact: true }).click();
		await expect(page.getByText(result, { exact: true }).first()).toBeVisible();
		expect(new URL(page.url()).searchParams.get("entity")).toBe(anchor);
		if (path === "/health")
			await expect(page.getByRole("link", { name: "Open tool" }).first()).toHaveAttribute(
				"href",
				"/evidence?entity=" + encodeURIComponent(anchor),
			);
		await page.reload();
		await expect(page.getByText(result, { exact: true }).first()).toBeVisible();
	}
});

test("save an independently supplied anchor pin and open the Wallet tool on mobile", async ({
	page,
}) => {
	const pin = {
		keys: [
			{
				...generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" }),
				kid: "public",
				alg: "ES256",
			},
		],
	};
	await page.setViewportSize({ width: 390, height: 844 });
	await page.goto("/settings");
	await page.getByText("Pin public Federation Entity Keys").click();
	await page.getByLabel("Public JWKS").fill(JSON.stringify(pin));
	await page.getByLabel("Trust Anchor Entity ID", { exact: true }).fill(anchor);
	await page.getByRole("button", { name: "Add", exact: true }).focus();
	page.once("dialog", (dialog) => dialog.accept());
	await page.keyboard.press("Enter");
	await expect(page.getByText("Pinned", { exact: true })).toBeVisible();
	await page.goto("/wallet");
	await expect(page.getByLabel("Pinned Trust Anchor")).toHaveValue(anchor);
	expect(
		await page
			.locator("main")
			.last()
			.evaluate((e) => e.scrollWidth <= e.clientWidth),
	).toBe(true);
});

test("approve a protected listing in place and forget the test signer", async ({ page }) => {
	const authority = generateKeyPairSync("ec", { namedCurve: "P-256" });
	const client = generateKeyPairSync("ec", { namedCurve: "P-256" });
	const jwk = { ...authority.publicKey.export({ format: "jwk" }), kid: "authority", alg: "ES256" };
	const secret = { ...client.privateKey.export({ format: "jwk" }), kid: "client", alg: "ES256" };
	const ec = [
		{ alg: "ES256", kid: "authority", typ: "entity-statement+jwt" },
		{
			iss: anchor,
			sub: anchor,
			iat: Math.floor(Date.now() / 1000),
			exp: Math.floor(Date.now() / 1000) + 900,
			jwks: { keys: [jwk] },
			metadata: {
				federation_entity: {
					federation_list_endpoint: anchor + "/list",
					federation_fetch_endpoint: anchor + "/fetch",
					federation_list_endpoint_auth_methods: ["private_key_jwt"],
				},
			},
		},
	]
		.map((v) => Buffer.from(JSON.stringify(v)).toString("base64url"))
		.join(".");
	const jwt =
		ec +
		"." +
		sign("sha256", Buffer.from(ec), {
			key: authority.privateKey,
			dsaEncoding: "ieee-p1363",
		}).toString("base64url");
	await page.addInitScript(() => localStorage.setItem("oidfed-explorer-lookup-mode", "relay"));
	let signed = 0;
	await page.route("**/api/federation/read", async (route) => {
		const envelope = route.request().postDataJSON();
		expect(route.request().postData()).not.toContain(secret.d);
		if (envelope.operation === "configuration")
			return route.fulfill({
				json: { status: 200, contentType: "application/entity-statement+jwt", body: jwt },
			});
		expect(envelope).toMatchObject({
			operation: "list",
			entityId: anchor,
			assertion: expect.any(String),
		});
		signed++;
		return route.fulfill({ json: { status: 200, contentType: "application/json", body: "[]" } });
	});
	await page.goto("/directory?source=list&entity=" + encodeURIComponent(anchor));
	await page.getByRole("button", { name: "Authentication required" }).click();
	const dialog = page.getByRole("dialog", { name: "Client credentials" });
	await dialog.getByLabel("Client Entity ID").fill("https://caller.example");
	await dialog.getByLabel("Or paste private JWK").fill(JSON.stringify(secret));
	await dialog.getByRole("button", { name: "Load credentials" }).click();
	await expect(dialog.getByRole("button", { name: "Run authenticated lookup" })).toBeEnabled();
	expect(signed).toBe(0);
	await dialog.getByRole("button", { name: "Run authenticated lookup" }).click();
	await expect.poll(() => signed).toBe(1);
	await page.getByRole("button", { name: "Client credentials" }).click();
	await dialog.getByRole("button", { name: "Forget credentials" }).click();
	await expect(dialog.getByLabel("Or paste private JWK")).toHaveValue("");
	expect(
		await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage })),
	).not.toContain(secret.d);
});

test("the mobile drawer shows the full brand after collapsing the desktop sidebar", async ({
	page,
}) => {
	await page.setViewportSize({ width: 1280, height: 800 });
	await page.goto("/");
	await expect(page.getByRole("link", { name: "OidFed Explorer", exact: true })).toBeVisible();
	await page.getByRole("button", { name: "Collapse sidebar" }).click();
	await expect(page.locator('[data-state="collapsed"] img[alt^="OidFed"]').first()).toBeVisible();
	await page.setViewportSize({ width: 390, height: 844 });
	await page.locator('[data-slot="sidebar-trigger"]:visible').click();
	await expect(page.locator('[data-mobile="true"] .oidfed-wordmark')).toBeVisible();
});

test("collapsed workspaces and secondary tools stay reachable with current route and context", async ({
	page,
}) => {
	await page.goto("/entity/https%3A%2F%2Fexample.test?anchor=https%3A%2F%2Fanchor.test");
	await expect(page.getByRole("link", { name: "Entity Inspector", exact: true })).toHaveAttribute(
		"aria-current",
		"page",
	);
	await page.getByRole("button", { name: "Collapse sidebar" }).click();
	const switcher = page.getByRole("button", { name: /Switch tools/ });
	await switcher.focus();
	await page.keyboard.press("Enter");
	await page.getByRole("menuitem", { name: "OpenID Connect", exact: true }).click();
	await expect(page).toHaveURL(
		/\/oidc\?entity=https%3A%2F%2Fexample.test&anchor=https%3A%2F%2Fanchor.test/,
	);
	await switcher.click();
	await page.getByRole("menuitem", { name: "Wallet", exact: true }).click();
	await expect(switcher).toHaveAccessibleName("Switch tools · Wallet");
	await page.goBack();
	await expect(switcher).toHaveAccessibleName("Switch tools · OpenID Connect");
	await switcher.click();
	await page.getByRole("menuitem", { name: "Federation", exact: true }).click();
	const more = page.getByRole("button", { name: "More tools" });
	for (const [name, path] of [
		["Validate supplied chain", "/chain/supplied"],
		["Subordinate evidence", "/evidence"],
		["Query resolver", "/resolve"],
		["Compare metadata", "/diff"],
		["Endpoint health", "/health"],
		["Scan expiry", "/expiry"],
		["Policy Simulator", "/policy"],
	]) {
		await more.click();
		await page.getByRole("menuitem", { name, exact: true }).click();
		await expect(page).toHaveURL((url) => url.pathname === path);
		await expect(more).toHaveAttribute("data-active", "true");
	}
	await page.reload();
	await expect(page.getByRole("button", { name: "Expand sidebar" })).toBeVisible();
	await more.click();
	await expect(page.getByRole("menuitem", { name: "Policy Simulator" })).toHaveAttribute(
		"aria-current",
		"page",
	);
	await page.keyboard.press("Escape");
	await page.getByRole("button", { name: "Expand sidebar" }).click();
	await expect(page.getByRole("link", { name: "Policy Simulator" })).toHaveAttribute(
		"aria-current",
		"page",
	);
	await page.goto("/chain/https%3A%2F%2Fexample.test");
	await expect(page.getByRole("link", { name: "Trust Chain", exact: true })).toHaveAttribute(
		"aria-current",
		"page",
	);
});

test("mobile drawer returns focus on dismissal and closes when a tool is selected", async ({
	page,
}) => {
	await page.setViewportSize({ width: 390, height: 844 });
	await page.goto("/wallet");
	const trigger = page.getByRole("button", { name: "Open navigation" });
	await trigger.focus();
	await page.keyboard.press("Enter");
	await page.getByRole("button", { name: "Close navigation" }).click();
	await expect(trigger).toBeFocused();
	await trigger.click();
	await page.keyboard.press("Escape");
	await expect(trigger).toBeFocused();
	await trigger.click();
	await page.getByRole("link", { name: "Discover participants", exact: true }).click();
	await expect(page.getByRole("dialog")).toHaveCount(0);
	await expect(page).toHaveURL(/\/wallet\/directory$/);
});

test("history restores the linked subject and explicit comparison inputs", async ({ page }) => {
	await page.addInitScript(() =>
		localStorage.setItem(
			"oidfed-explorer-trust-mark-fetch-sub",
			JSON.stringify("https://old.example"),
		),
	);
	await page.goto("/trust-marks?mode=fetch&subject=https://first.example");
	const subject = page.getByLabel("Subject Entity ID", { exact: true });
	await expect(subject).toHaveValue("https://first.example");
	await page.goto("/trust-marks?mode=fetch&subject=https://second.example");
	await expect(subject).toHaveValue("https://second.example");
	await page.goto("/diff?anchor=https://anchor.example");
	await expect(page.getByLabel("Trust Anchor A", { exact: true })).toHaveValue(
		"https://anchor.example",
	);
	await expect(page.getByLabel("Entity ID", { exact: true })).toHaveValue("");
	await page.goBack();
	await expect(subject).toHaveValue("https://second.example");
	await page.goForward();
	await expect(page.getByLabel("Trust Anchor B", { exact: true })).toHaveValue("");
});

test("Trust Mark tabs and settings actions fit a narrow viewport", async ({ page }) => {
	await page.setViewportSize({ width: 320, height: 720 });
	await page.goto("/trust-marks");
	const paste = page.getByRole("tab", { name: "Paste JWT" });
	await paste.focus();
	await page.keyboard.press("ArrowRight");
	await page.keyboard.press("ArrowRight");
	const last = page.getByRole("tab", { name: "List Issued" });
	await expect(last).toBeFocused();
	// WebKit rounds the scrolled tab edge to a fractional CSS pixel.
	await expect(last).toBeInViewport({ ratio: 0.999 });
	expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
	await page.goto("/settings");
	const button = page.getByRole("button", { name: "Import Settings" });
	await button.scrollIntoViewIfNeeded();
	await expect(button).toBeInViewport({ ratio: 1 });
	expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});
