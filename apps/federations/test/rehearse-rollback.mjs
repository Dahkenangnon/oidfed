/** Rehearse the previous release, candidate, and rollback with a new disposable custody directory. */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { deploymentKeys, migrateDeploymentKeys } from "@oidfed/federation-examples/keys";
import { aliases, deployment } from "../dist/deployment.js";
import {
	captureInventory,
	probeDeploymentEndpoints,
	transitionInventory,
} from "../dist/inventory.js";

test("switch from the previous built release to the candidate and restore the former upstream", {
	timeout: 45000,
}, async (t) => {
	const previous = process.env.DEMO_PREVIOUS_ENTRY;
	if (!previous)
		throw new Error("Set DEMO_PREVIOUS_ENTRY to the previous release's built Node entry point");
	const directory = await mkdtemp(path.join(tmpdir(), "oidfed-deployment-rehearsal-"));
	t.after(() => rm(directory, { recursive: true, force: true }));
	const approved = path.join(directory, "approved.json");
	const allowed = new Set([
		...deployment.flatMap((s) => s.topology.entities.map((e) => new URL(e.id).host)),
		...aliases,
	]);
	async function start(entry) {
		const reservation = http.createServer();
		reservation.listen(0, "127.0.0.1");
		await once(reservation, "listening");
		const port = reservation.address().port;
		await new Promise((done) => reservation.close(done));
		const child = spawn(process.execPath, [entry], {
			cwd: path.dirname(entry),
			env: {
				...process.env,
				HOST: "127.0.0.1",
				PORT: String(port),
				FED_OIDFED_KEYS_DIR: directory,
				FED_OIDFED_PUBLIC_INVENTORY: approved,
			},
			stdio: "ignore",
		});
		const ended = once(child, "exit");
		t.after(async () => {
			if (child.exitCode === null && !child.signalCode) child.kill();
			await ended;
		});
		for (let i = 0; i < 120; i++) {
			if (child.exitCode !== null) throw new Error(`Release exited during startup: ${entry}`);
			try {
				await fetch(`http://127.0.0.1:${port}`, { signal: AbortSignal.timeout(250) });
				return port;
			} catch {
				await delay(100);
			}
		}
		throw new Error(`Release failed to start: ${entry}`);
	}
	let upstream = await start(path.resolve(previous));
	const old = upstream;
	const proxy = http.createServer((req, res) => {
		if (!allowed.has(req.headers.host)) {
			res.writeHead(404);
			res.end();
			return;
		}
		const outgoing = http.request(
			{
				hostname: "127.0.0.1",
				port: upstream,
				path: req.url,
				method: req.method,
				headers: { ...req.headers, host: req.headers.host, "x-forwarded-proto": "https" },
			},
			(response) => {
				res.writeHead(response.statusCode, response.headers);
				response.pipe(res);
			},
		);
		outgoing.on("error", () => {
			res.writeHead(502);
			res.end();
		});
		req.pipe(outgoing);
	});
	proxy.listen(0, "127.0.0.1");
	await once(proxy, "listening");
	t.after(() => {
		proxy.closeAllConnections();
		return new Promise((done) => proxy.close(done));
	});
	const read = async (url, options = {}) => {
		const target = new URL(url);
		assert.ok(allowed.has(target.host));
		return new Promise((done, fail) => {
			http
				.request(
					{
						hostname: "127.0.0.1",
						port: proxy.address().port,
						method: options.method ?? "GET",
						path: target.pathname + target.search,
						headers: { ...options.headers, host: target.host },
					},
					(res) => {
						const chunks = [];
						res.on("data", (c) => chunks.push(c));
						res.on("end", () =>
							done(
								new Response(Buffer.concat(chunks), {
									status: res.statusCode,
									headers: res.headers,
								}),
							),
						);
					},
				)
				.on("error", fail)
				.end(options.body);
		});
	};
	const baseline = await captureInventory(read);
	const entities = deployment.flatMap((s) => s.topology.entities);
	const next = path.join(directory, "keys-v2.json");
	await migrateDeploymentKeys(path.join(directory, "keys.json"), next, entities);
	const candidate = await transitionInventory(baseline, await deploymentKeys(next, entities));
	await writeFile(approved, JSON.stringify(candidate));
	const before = await readFile(path.join(directory, "keys.json"));
	upstream = await start(
		process.env.DEMO_CANDIDATE_ENTRY ?? new URL("../dist/server.js", import.meta.url).pathname,
	);
	assert.deepEqual(await captureInventory(read), candidate);
	await probeDeploymentEndpoints(read);
	upstream = old;
	assert.deepEqual(await captureInventory(read), baseline);
	assert.ok(
		before.equals(await readFile(path.join(directory, "keys.json"))),
		"Original custody snapshot changed",
	);
});
