/** Run the single-anchor lesson outside the workspace using the actual SDK release tarballs. */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { cp, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import { test } from "node:test";
import { chromium } from "@playwright/test";

const root = path.resolve(import.meta.dirname, "../../..");

test("single-anchor example consumes packed public SDKs as a standalone application", {
	timeout: 120000,
}, async (t) => {
	const dir = await mkdtemp(path.join(tmpdir(), "oidfed-packed-example-"));
	t.after(() => rm(dir, { recursive: true, force: true }));
	const example = path.join(root, "examples/federation");
	const manifest = JSON.parse(await readFile(path.join(example, "package.json"), "utf8"));
	const overrides = {};
	for (const name of Object.keys(manifest.dependencies)) {
		if (name.startsWith("@oidfed/")) {
			execFileSync("pnpm", ["pack", "--pack-destination", dir], {
				cwd: path.join(root, "packages", name.slice(8)),
				stdio: "pipe",
			});
			const prefix = `${name.replace("@", "").replace("/", "-")}-`;
			const tar = (await readdir(dir)).find(
				(file) => file.startsWith(prefix) && file.endsWith(".tgz"),
			);
			assert.ok(tar, name);
			overrides[name] = `file:${tar}`;
			manifest.dependencies[name] = overrides[name];
		} else {
			// Use the versions already selected by this checkout's lockfile.
			manifest.dependencies[name] = JSON.parse(
				await readFile(path.join(example, "node_modules", name, "package.json"), "utf8"),
			).version;
		}
	}
	for (const name of Object.keys(manifest.devDependencies))
		manifest.devDependencies[name] = JSON.parse(
			await readFile(path.join(example, "node_modules", name, "package.json"), "utf8"),
		).version;
	await writeFile(
		path.join(dir, "package.json"),
		JSON.stringify({
			packageManager: JSON.parse(await readFile(path.join(root, "package.json"), "utf8"))
				.packageManager,
			private: true,
			type: "module",
			dependencies: manifest.dependencies,
			devDependencies: manifest.devDependencies,
			pnpm: { overrides },
		}),
	);
	await cp(path.join(example, "src"), path.join(dir, "src"), { recursive: true });
	await cp(path.join(example, "tsconfig.json"), path.join(dir, "tsconfig.json"));
	execFileSync(
		"pnpm",
		["install", "--prefer-offline", "--ignore-scripts", "--no-frozen-lockfile"],
		{ cwd: dir, stdio: "pipe", timeout: 75000 },
	);
	execFileSync("pnpm", ["exec", "tsc", "--noEmit"], { cwd: dir });
	execFileSync("pnpm", ["exec", "tsc"], { cwd: dir });
	const reservation = net.createServer();
	reservation.listen(0, "127.0.0.1");
	await once(reservation, "listening");
	const port = reservation.address().port;
	await new Promise((done) => reservation.close(done));
	const certs = path.join(root, ".certs");
	const caPath = (await readFile(path.join(certs, "ca-path.txt"), "utf8")).trim();
	const ca = await readFile(path.join(caPath, "rootCA.pem"));
	const child = spawn(process.execPath, ["dist/local.js", "single-anchor"], {
		cwd: dir,
		env: { ...process.env, DEMO_TLS_DIR: certs, PORT: String(port) },
		stdio: ["ignore", "pipe", "inherit"],
	});
	const exited = once(child, "exit");
	t.after(async () => {
		if (child.exitCode === null && !child.signalCode) child.kill();
		await exited;
	});
	const output = createInterface({ input: child.stdout });
	const ready = Promise.withResolvers();
	output.on("line", (line) => {
		if (line.startsWith("Disposable local anchor pins")) ready.resolve();
	});
	await Promise.race([
		ready.promise,
		exited.then(() => {
			throw new Error("Packed example exited before it was ready");
		}),
		new Promise((_, reject) =>
			setTimeout(() => reject(new Error("Packed example startup timed out")), 10000).unref(),
		),
	]);
	const token = await new Promise((resolve, reject) => {
		https
			.get(
				{
					host: "127.0.0.1",
					port,
					servername: "ta.ofed.test",
					headers: { host: `ta.ofed.test:${port}` },
					ca,
					path: "/.well-known/openid-federation",
					timeout: 5000,
				},
				(res) => {
					const chunks = [];
					res.on("data", (chunk) => chunks.push(chunk));
					res.on("end", () => resolve(Buffer.concat(chunks).toString()));
				},
			)
			.on("error", reject);
	});
	const claims = JSON.parse(Buffer.from(token.split(".")[1], "base64url"));
	assert.equal(claims.iss, `https://ta.ofed.test:${port}`);
	assert.equal(claims.sub, claims.iss);
	const browser = await chromium.launch({
		args: ["--no-proxy-server", "--host-resolver-rules=MAP *.ofed.test 127.0.0.1"],
	});
	t.after(() => browser.close());
	for (const [label, mode] of [
		["rp", "automatic"],
		["rp2", "explicit"],
	]) {
		const page = await browser.newPage({ ignoreHTTPSErrors: true });
		try {
			// Chromium generates fresh navigation headers for each redirect. Apply the API
			// client's Accept header on the final hop while preserving the RP session cookie.
			const devtools = await page.context().newCDPSession(page);
			await devtools.send("Fetch.enable", { patterns: [{ urlPattern: "*/callback?*" }] });
			devtools.on("Fetch.requestPaused", ({ requestId, request }) =>
				devtools.send("Fetch.continueRequest", {
					requestId,
					headers: [
						...Object.entries(request.headers)
							.filter(([name]) => name.toLowerCase() !== "accept")
							.map(([name, value]) => ({ name, value })),
						{ name: "Accept", value: "application/json" },
					],
				}),
			);
			await page.goto(`https://${label}.ofed.test:${port}/start-login`);
			await page.getByRole("button", { name: "Continue as demo-user" }).click();
			const response = page.waitForResponse((r) => new URL(r.url()).pathname === "/callback", {
				timeout: 10000,
			});
			await Promise.all([response, page.getByRole("button", { name: "Allow sign-in" }).click()]);
			assert.equal((await response).status(), 200);
			assert.deepEqual(await (await response).json(), {
				issuer: `https://op.ofed.test:${port}`,
				registration: mode,
				subject: "demo-user",
			});
		} finally {
			await page.close();
		}
	}
});
