/** Verify browser interactions on the generated federation catalog. */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import https from "node:https";
import { test } from "node:test";
import { virtualHosts } from "@oidfed/federation-examples/http";
import { chromium } from "@playwright/test";
import express from "express";
import { deployment } from "../dist/deployment.js";

test("federation catalog", async (t) => {
	const hosts = new Map();
	const root = express();
	root.use((req, _res, next) => {
		req.headers["x-forwarded-proto"] = "https";
		next();
	});
	root.use(virtualHosts(hosts));
	const tls = https.createServer(
		{
			key: await readFile(new URL("../../../.certs/ofed-key.pem", import.meta.url)),
			cert: await readFile(new URL("../../../.certs/ofed.pem", import.meta.url)),
		},
		root,
	);
	await new Promise((done) => tls.listen(0, "127.0.0.1", done));
	t.after(() => tls.close());
	const browser = await chromium.launch({
		args: [
			"--no-proxy-server",
			`--host-resolver-rules=MAP *.fed.oidfed.com 127.0.0.1:${tls.address().port}, MAP fed.oidfed.com 127.0.0.1:${tls.address().port}, MAP explore.oidfed.com 127.0.0.1:${tls.address().port}`,
		],
	});
	t.after(() => browser.close());
	const catalog = express();
	catalog.use("/explorer-settings.json", (_req, res, next) => {
		res.setHeader("Access-Control-Allow-Origin", "*");
		next();
	});
	catalog.use(express.static(new URL("../public/", import.meta.url).pathname));
	hosts.set("fed.oidfed.com", catalog);
	await t.test("copy each displayed command independently on every scenario page", async () => {
		const page = await browser.newPage({
			ignoreHTTPSErrors: true,
			permissions: ["clipboard-read", "clipboard-write"],
		});
		try {
			for (const { name } of deployment) {
				await page.goto(`https://fed.oidfed.com/${name}/`);
				for (const label of ["Copy pnpm command", "Copy CLI command"]) {
					const button = page.getByRole("button", { name: label });
					const block = page.locator(".command-block").filter({ has: button });
					const expected = await block.locator("code").textContent();
					await button.click();
					await block.locator(".copied-icon").waitFor({ state: "visible" });
					assert.equal(await block.getByRole("status").textContent(), "Command copied.");
					assert.equal(await page.evaluate(() => navigator.clipboard.readText()), expected);
				}
			}
			await page.evaluate(() =>
				Object.defineProperty(navigator, "clipboard", { value: undefined }),
			);
			await page.getByRole("button", { name: "Copy CLI command" }).click();
			await page.getByText("Use your browser’s Copy action to copy the command.").waitFor();
			assert.equal(
				await page.evaluate(() => window.getSelection().toString()),
				await page
					.locator(".command-block")
					.filter({ has: page.getByRole("button", { name: "Copy CLI command" }) })
					.locator("code")
					.textContent(),
			);
		} finally {
			await page.close();
		}
	});
});
