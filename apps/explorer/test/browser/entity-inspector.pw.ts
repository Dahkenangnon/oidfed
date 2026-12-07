/** Exercise the Inspector's verification outcomes and evidence navigation with signed fixtures. */

import { generateKeyPairSync, sign } from "node:crypto";
import { expect, type Page, test } from "@playwright/test";

const large = "https://registry.example";
const small = "https://anchor.example";
const keys = generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = { ...keys.publicKey.export({ format: "jwk" }), kid: "test", alg: "ES256" };

function configuration(entityId: string, duplicate = false) {
	const now = Math.floor(Date.now() / 1000);
	const statement = [
		{ typ: "entity-statement+jwt", alg: "ES256", kid: "test" },
		{
			iss: entityId,
			sub: entityId,
			iat: now,
			exp: now + 3600,
			jwks: { keys: duplicate ? [jwk, jwk] : [jwk] },
			metadata: {
				federation_entity: {
					organization_name: entityId === large ? "Registry" : "Demo anchor",
					federation_list_endpoint: `${entityId}/list`,
				},
			},
			...(entityId === large && {
				trust_mark_issuers: Object.fromEntries(
					Array.from({ length: 8 }, (_, i) => [`${entityId}/type/${i}`, [small]]),
				),
			}),
		},
	]
		.map((part) => Buffer.from(JSON.stringify(part)).toString("base64url"))
		.join(".");
	return (
		statement +
		"." +
		sign("sha256", Buffer.from(statement), {
			key: keys.privateKey,
			dsaEncoding: "ieee-p1363",
		}).toString("base64url")
	);
}

async function relay(page: Page, body: (id: string) => string) {
	await page.route("**/api/federation/read", (route) => {
		if (route.request().method() === "HEAD")
			return route.fulfill({ status: 204, headers: { "X-OidFed-Relay": "1" } });
		const { operation, entityId } = route.request().postDataJSON();
		expect(operation).toBe("configuration");
		return route.fulfill({
			json: { status: 200, contentType: "application/entity-statement+jwt", body: body(entityId) },
		});
	});
}

test("keep identity, actions and evidence in scope on a phone", async ({ page }) => {
	await page.setViewportSize({ width: 390, height: 844 });
	await relay(page, configuration);
	await page.addInitScript(
		(id) =>
			localStorage.setItem(
				"oidfed-explorer-recent",
				JSON.stringify([{ entityId: id, timestamp: Date.now() }]),
			),
		small,
	);
	await page.goto(
		`/entity?entity=${encodeURIComponent(large)}&anchor=${encodeURIComponent(small)}`,
	);
	await expect(
		page.getByText("Identity and self-signature verified", { exact: true }),
	).toBeInViewport();
	const next = page.getByRole("link", { name: "Resolve trust chain" });
	await expect(next).toBeInViewport();
	await expect(next).toHaveAttribute("href", /anchor=https%3A%2F%2Fanchor.example/);
	await expect(page.getByRole("link", { name: "List subordinates" })).toHaveAttribute(
		"href",
		/source=list/,
	);
	const policy = page
		.locator("details")
		.filter({ has: page.getByText(/Trust Mark policy/) })
		.first();
	await expect(policy).not.toHaveAttribute("open", "");
	await policy.locator("summary").first().click();
	await expect(policy.locator("details")).toHaveCount(8);
	await policy.locator("details summary").first().click();
	await expect(policy.getByRole("link", { name: small })).toBeVisible();
	const evidence = page.getByRole("tablist", { name: "Inspection evidence" });
	const top = await evidence
		.getByRole("tab")
		.evaluateAll((nodes) => nodes.map((n) => n.getBoundingClientRect().top));
	expect(new Set(top).size).toBe(1);
	expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
	await page.getByRole("button", { name: "View checks" }).click();
	await expect(evidence.getByRole("tab", { name: "Validation" })).toBeFocused();
	await page.keyboard.press("ArrowRight");
	await page.keyboard.press("Enter");
	await expect(evidence.getByRole("tab", { name: "Metadata" })).toHaveAttribute(
		"aria-selected",
		"true",
	);

	const input = page.getByRole("textbox", { name: "Entity ID" });
	await input.fill("https://edited.example");
	await expect(page.getByRole("heading", { name: "Registry", exact: true })).toBeVisible();
	await expect(page.getByRole("button", { name: "Inspect", exact: true })).toBeVisible();
	await input.press("Tab");
	await expect(page.getByRole("button", { name: "Clear Entity ID" })).toBeFocused();
	await page.keyboard.press("Tab");
	await page.keyboard.press("Tab");
	await expect(page.getByRole("button", { name: small, exact: true })).toBeFocused();
	await page.keyboard.press("Enter");
	await expect(page.getByRole("heading", { name: "Demo anchor" })).toBeVisible();
	await expect(evidence.getByRole("tab", { name: "Overview" })).toHaveAttribute(
		"aria-selected",
		"true",
	);
	await expect(page.getByText(/Trust Mark policy/)).toHaveCount(0);
});

for (const condition of [
	"pin matches",
	"pin differs",
	"duplicate key",
	"unreadable JWT",
] as const) {
	test(`report inspection evidence when ${condition}`, async ({ page }) => {
		if (condition.startsWith("pin")) {
			const key =
				condition === "pin matches"
					? jwk
					: {
							...jwk,
							...generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({
								format: "jwk",
							}),
						};
			await page.addInitScript(
				(anchor) =>
					localStorage.setItem(
						"oidfed-explorer-settings",
						JSON.stringify({ trustAnchors: [anchor] }),
					),
				{ entityId: small, jwks: { keys: [key] } },
			);
		}
		await relay(page, (id) =>
			condition === "unreadable JWT"
				? "bad.payload.signature"
				: configuration(id, condition === "duplicate key"),
		);
		await page.goto(`/entity?entity=${encodeURIComponent(small)}`);
		if (condition === "pin matches") {
			await expect(page.getByText(/verified against the configured pin/)).toBeVisible();
			await expect(page.getByText("Trust chain not evaluated")).toBeVisible();
		} else if (condition === "unreadable JWT") {
			await expect(page.getByRole("alert")).toContainText("Configuration could not be decoded");
			await page.getByText("Received JWT", { exact: true }).click();
			await expect(page.getByText("bad.payload.signature", { exact: true })).toBeVisible();
		} else {
			await expect(page.getByRole("tab", { name: "Validation", exact: true })).toHaveAttribute(
				"aria-selected",
				"true",
			);
			await expect(
				page.getByRole("status").filter({ hasText: "Configuration verification failed" }),
			).toContainText(
				condition === "pin differs" ? /does not match the configured pin/ : /jwks.keys.+unique/,
			);
			if (condition === "duplicate key")
				await expect(page.getByText("Self-signature not evaluated", { exact: true })).toBeVisible();
			await page.getByRole("tab", { name: "Overview", exact: true }).click();
			await expect(page.getByRole("link", { name: "List subordinates" })).toHaveCount(0);
			await page.getByRole("tab", { name: "JWT", exact: true }).click();
			await expect(page.getByRole("tab", { name: "Raw JWT", exact: true })).toBeVisible();
		}
	});
}
