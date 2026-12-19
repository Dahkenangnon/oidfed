/** Verify Explorer tool layout and the distinction between prerequisites and empty results. */
import { expect, type Locator, test } from "@playwright/test";
import pages from "../../src/lib/pages.json" with { type: "json" };

// Measure both edges against the main pane so a width cap on any ancestor fails.
async function expectFullWidth(control: Locator) {
	await expect(control).toBeVisible();
	const offsets = await control.evaluate((el) => {
		const main = el.closest("main");
		if (!main) throw new Error("Expected a tool within the workspace");
		const style = getComputedStyle(main);
		const left = main.getBoundingClientRect().left + main.clientLeft;
		const box = el.getBoundingClientRect();
		return [
			box.left - left - parseFloat(style.paddingLeft),
			left + main.clientWidth - parseFloat(style.paddingRight) - box.right,
		];
	});
	for (const offset of offsets) expect(Math.abs(offset)).toBeLessThanOrEqual(1);
}

for (const [width, collapsed] of [
	[320, false],
	[390, false],
	[1536, false],
	[1920, true],
] as const) {
	test(`tool content fills the workspace at ${width}px`, async ({ page, context, baseURL }) => {
		await page.setViewportSize({ width, height: 850 });
		if (collapsed && baseURL) {
			await context.addCookies([{ name: "sidebar_state", value: "false", url: baseURL }]);
		}
		for (const [path, [title]] of Object.entries(pages)) {
			await page.goto(path);
			const main = page.getByRole("main");
			if (path === "/") {
				const hero = main.locator("section").first();
				await expect(hero).toBeVisible();
				expect(await hero.evaluate((el) => Math.round(el.getBoundingClientRect().width))).toBe(
					await main.evaluate((el) => el.clientWidth),
				);
				continue;
			}
			await expect(page.getByRole("heading", { name: title, exact: true })).toBeVisible();
			await expect(page).toHaveTitle(`${title} — OidFed Explorer`);
			const form = main.locator("form").first();
			const primary =
				path === "/policy"
					? main.locator("header + div").first()
					: path === "/settings"
						? main.locator('[data-slot="card"]').first()
						: form;
			await expectFullWidth(primary);
			if (path === "/chain/supplied") {
				await expectFullWidth(page.getByLabel("Trust chain", { exact: true }));
				await expectFullWidth(
					main
						.locator("details")
						.filter({ hasText: "Replay a verification report offline" })
						.first(),
				);
			}
			expect(await main.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
			if (width < 640 && path === "/diff") {
				const a = await page.getByLabel("Trust Anchor A").boundingBox();
				const b = await page.getByLabel("Trust Anchor B").boundingBox();
				if (!a || !b) throw new Error("Both anchor fields should be visible.");
				expect(b.y).toBeGreaterThan(a.y + a.height);
			}
			if (width < 640 && ["/entity", "/directory", "/chain", "/expiry"].includes(path)) {
				const input = await form.getByRole("textbox").first().boundingBox();
				const action = await form.getByRole("button").last().boundingBox();
				if (!input || !action) throw new Error("The lookup field and action should be visible.");
				expect(action.y).toBeGreaterThan(input.y + input.height);
			}
		}
	});
}

test("directory modes keep the input column and distinguish a completed empty collection", async ({
	page,
}) => {
	await page.route("https://collection.example/**", (route) =>
		route.fulfill({
			json: { entities: [], last_updated: 1000 },
			headers: { "Access-Control-Allow-Origin": "*" },
		}),
	);
	await page.goto("/directory");
	const source = page.getByLabel("Directory source");
	const width = await source.evaluate((el) => el.getBoundingClientRect().width);
	for (const mode of ["list", "extended", "collection", "independent"]) {
		await source.selectOption(mode);
		const form = page.locator("main form").first();
		await expect(source).toHaveValue(mode);
		await expect.poll(async () => (await form.boundingBox())?.width).toBe(width);
	}
	const empty = page.getByText("No participants match these filters.");
	await expect(empty).toHaveCount(0);
	await page.getByLabel("Collection URL").fill("https://collection.example/search");
	await page.getByRole("button", { name: "List participants" }).click();
	await expect(empty).toBeVisible();
});

test("prefilled subordinate evidence still requires a configured pin", async ({ page }) => {
	await page.addInitScript(() =>
		localStorage.setItem("oidfed-explorer-settings", JSON.stringify({ trustAnchors: [] })),
	);
	await page.goto("/evidence?entity=https://authority.example&subject=https://leaf.example");
	await expect(page.getByRole("button", { name: "Validate evidence" })).toBeDisabled();
	await expect(page.getByRole("link", { name: "Configure Trust Anchors" })).toBeVisible();
});

test("secondary tool tabs and wallet evidence use the available width", async ({ page }) => {
	await page.setViewportSize({ width: 1920, height: 990 });
	for (const [path, tab] of [
		["/trust-marks", "Fetch from Issuer"],
		["/trust-marks", "List Issued"],
		["/health", "Batch from Authority"],
	]) {
		await page.goto(path);
		await page.getByRole("tab", { name: tab, exact: true }).click();
		await expectFullWidth(
			page.getByRole("tabpanel", { name: tab, exact: true }).locator("form").first(),
		);
	}
	await page.goto("/wallet");
	const summary = page.getByText("Verify a signed wallet artifact offline", { exact: true });
	await summary.click();
	const disclosure = page.locator("details").filter({ has: summary });
	await expectFullWidth(disclosure);
	const innerWidth = await disclosure.evaluate(
		(el) =>
			el.clientWidth -
			parseFloat(getComputedStyle(el).paddingLeft) -
			parseFloat(getComputedStyle(el).paddingRight),
	);
	expect((await disclosure.locator("form").boundingBox())?.width).toBe(innerWidth);
});
