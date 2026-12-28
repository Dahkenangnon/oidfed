/** Exercise real cross-origin discovery and user-directed retry in each browser engine. */

import { execFileSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "@playwright/test";

let server: Server;
const origin = "https://federation.example";
let fixtureOrigin: string;
let directory: string;
const fixtures = new Map<string, string>();

test.beforeAll(async () => {
	directory = mkdtempSync(join(tmpdir(), "explorer-browser-"));
	const key = join(directory, "key.pem");
	const cert = join(directory, "cert.pem");
	execFileSync(
		"openssl",
		[
			"req",
			"-x509",
			"-newkey",
			"rsa:2048",
			"-nodes",
			"-keyout",
			key,
			"-out",
			cert,
			"-subj",
			"/CN=localhost",
			"-days",
			"1",
		],
		{ stdio: "ignore" },
	);
	server = createServer({ key: readFileSync(key), cert: readFileSync(cert) }, (req, res) => {
		if (req.url?.startsWith("/direct/")) res.setHeader("Access-Control-Allow-Origin", "*");
		if (req.url?.endsWith("/list")) {
			res.writeHead(200, { "Content-Type": "application/json" }).end("[]");
			return;
		}
		const jwt = fixtures.get(req.url ?? "");
		if (!jwt) {
			res.writeHead(404).end();
			return;
		}
		res
			.writeHead(200, { "Content-Type": "application/entity-statement+jwt;charset=UTF-8" })
			.end(jwt);
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	fixtureOrigin = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
	const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
	const jwk = { ...pair.publicKey.export({ format: "jwk" }), kid: "fixture", alg: "ES256" };
	for (const path of ["/direct/an%2Fchor/", "/blocked/anchor"]) {
		const id = origin + path;
		const now = Math.floor(Date.now() / 1000);
		const parts = [
			{ typ: "entity-statement+jwt", kid: jwk.kid, alg: jwk.alg },
			{
				iss: id,
				sub: id,
				iat: now,
				exp: now + 3600,
				jwks: { keys: [jwk] },
				metadata: {
					federation_entity: {
						organization_name: "Fixture",
						federation_list_endpoint: `${id.replace(/\/$/, "")}/list`,
					},
				},
			},
		]
			.map((part) => Buffer.from(JSON.stringify(part)).toString("base64url"))
			.join(".");
		const signature = sign("sha256", Buffer.from(parts), {
			key: pair.privateKey,
			dsaEncoding: "ieee-p1363",
		}).toString("base64url");
		fixtures.set(
			`${path.replace(/\/$/, "")}/.well-known/openid-federation`,
			`${parts}.${signature}`,
		);
	}
});
test.afterAll(async () => {
	if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
	if (directory) rmSync(directory, { recursive: true, force: true });
});

test("Entity Inspector provides browser access help in the topbar only", async ({ page }) => {
	await page.setViewportSize({ width: 375, height: 812 });
	// A static host may rewrite an unknown API path to its HTML entry point.
	await page.route("**/api/federation/read", (route) => {
		expect(route.request().method()).toBe("HEAD");
		return route.fulfill({ contentType: "text/html", body: "" });
	});
	await page.goto("/");
	await page.getByRole("button", { name: "Open Entity Inspector" }).click();
	await expect(page.getByRole("heading", { name: "Entity Inspector", exact: true })).toBeVisible();
	const footer = page.getByRole("contentinfo");
	const privacy = footer.getByRole("button", { name: "privacy details" });
	await privacy.focus();
	await page.keyboard.press("Enter");
	await expect(page.getByRole("dialog")).toContainText("Your private key stays in this tab");
	await page.keyboard.press("Escape");
	await expect(privacy).toBeFocused();
	await expect(
		footer.getByRole("link", { name: "Discuss your federation integration" }),
	).toHaveAttribute("href", "mailto:dah.kenangnon@gmail.com");
	await expect(page.getByRole("link", { name: "OidFed on GitHub" })).toHaveAttribute(
		"href",
		"https://github.com/Dahkenangnon/oidfed",
	);
	await expect(page.getByText("Browser access and CORS", { exact: true })).toHaveCount(0);
	const help = page.locator("header").getByRole("button", { name: "Lookup mode: Browser only" });
	await help.click();
	await expect(page.getByRole("dialog")).toContainText(
		`Access-Control-Allow-Origin: ${new URL(page.url()).origin}`,
	);
	await page.keyboard.press("Escape");
	await expect(help).toBeFocused();
});

for (const mode of ["direct", "blocked", "timeout", "relay", "unavailable"]) {
	test(`inspect a path-based entity (${mode})`, async ({ page }) => {
		const path =
			mode === "direct" || mode === "unavailable" ? "/direct/an%2Fchor/" : "/blocked/anchor";
		const id = origin + path;
		if (mode === "timeout") {
			await page.addInitScript(() =>
				localStorage.setItem("oidfed-explorer-settings", JSON.stringify({ httpTimeoutMs: 1000 })),
			);
		}
		let relayCalls = 0;
		let browserCalls = 0;
		let listCalls = 0;
		let probes = 0;
		// Route the test hostname to the fixture. The browser enforces CORS on its final response.
		await page.route(`${origin}/**`, async (route) => {
			browserCalls++;
			if (new URL(route.request().url()).pathname.endsWith("/list")) listCalls++;
			if (mode === "timeout") return; // Leave the direct request pending until Core cancels it.
			await route.continue({ url: fixtureOrigin + new URL(route.request().url()).pathname });
		});
		// Local addresses are deliberately unreachable from the public relay. Supply its HTTP
		// envelope at the browser boundary while exercising actual TLS, CORS and JWT verification.
		await page.route("**/api/federation/read", async (route) => {
			if (route.request().method() === "HEAD") {
				probes++;
				await route.fulfill({ status: 204, headers: { "X-OidFed-Relay": "1" } });
				return;
			}
			relayCalls++;
			if (mode === "unavailable") {
				await route.fulfill({ status: 503, json: { error: "Relay temporarily unavailable" } });
				return;
			}
			if (route.request().postDataJSON().operation === "list") {
				expect(route.request().postDataJSON()).toMatchObject({
					entityId: id,
					expectedEndpoint: `${id.replace(/\/$/, "")}/list`,
				});
				listCalls++;
				await route.fulfill({ json: { status: 200, contentType: "application/json", body: "[]" } });
				return;
			}
			expect(route.request().postDataJSON()).toMatchObject({
				operation: "configuration",
				entityId: id,
			});
			await route.fulfill({
				json: {
					status: 200,
					contentType: "application/entity-statement+jwt;charset=UTF-8",
					body: fixtures.get(`${path.replace(/\/$/, "")}/.well-known/openid-federation`),
				},
			});
		});
		await page.goto("/#/entity");
		const header = page.locator("header");
		const selector = header.getByRole("button", { name: /^Lookup mode:/ });
		await expect(selector).toHaveAccessibleName("Lookup mode: Server-side relay");
		const startsDirect = ["direct", "blocked", "timeout"].includes(mode);
		if (startsDirect) {
			await selector.click();
			await page.getByRole("radio", { name: "Browser only" }).check();
			await page.keyboard.press("Escape");
		}
		await page.getByLabel("Entity ID", { exact: true }).fill(id);
		await page.getByRole("button", { name: "Inspect", exact: true }).click();
		const switches = ["blocked", "timeout", "unavailable"].includes(mode);
		if (switches) {
			await page.setViewportSize({ width: 375, height: 812 });
			const name = startsDirect ? "Retry with server-side relay" : "Try in browser";
			await expect(page.getByRole("alert")).toContainText("lookup mode menu");
			await expect(page.getByRole("button", { name, exact: true })).toHaveCount(0);
			await expect(selector).toHaveAccessibleName(/retry available/);
			await selector.click();
			const menu = page.getByRole("dialog");
			await expect(menu.getByRole("radio")).toHaveCount(2);
			const retry = menu.getByRole("button", { name, exact: true });
			expect(startsDirect ? relayCalls : browserCalls).toBe(0);
			await retry.click();
		}
		const verified = page.getByText(/Identity and self-signature verified/);
		await expect(verified).toBeVisible();
		const endsDirect = mode === "direct" || mode === "unavailable";
		await expect(selector).toHaveAccessibleName(
			`Lookup mode: ${endsDirect ? "Browser only" : "Server-side relay"}`,
		);
		await page.getByText("Request details", { exact: true }).click();
		await expect(
			page.locator("details").filter({ has: page.getByText("Request details", { exact: true }) }),
		).toContainText(endsDirect ? "Direct browser fetch" : "Server-side relay");
		const otherCalls = endsDirect ? relayCalls : browserCalls;
		await page.getByRole("button", { name: "Refresh", exact: true }).click();
		await expect.poll(() => (endsDirect ? browserCalls : relayCalls)).toBeGreaterThan(1);
		await expect(verified).toBeVisible();
		await page.reload();
		await expect(verified).toBeVisible();
		await page.evaluate((entity) => {
			location.hash = `/subordinates?entity=${encodeURIComponent(entity)}`;
		}, id);
		await expect(page.getByRole("heading", { name: "Browse Entities" })).toBeVisible();
		await expect(page.getByText(`${id.replace(/\/$/, "")}/list`, { exact: true })).toBeVisible();
		expect(listCalls).toBeGreaterThan(0);
		expect(endsDirect ? relayCalls : browserCalls).toBe(otherCalls);
		expect(probes).toBe(mode === "relay" ? 2 : 1);
	});
}
