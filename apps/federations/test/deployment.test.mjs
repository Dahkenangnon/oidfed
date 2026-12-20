/** Rehearse the six hosted scenarios using real SDK participants, public hostnames and disposable keys. */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
	createClientAssertion,
	entityId,
	InternalErrorCode,
	resolveTrustChains,
	signApplicationJwt,
	signEntityStatement,
	validateTrustChain,
} from "@oidfed/core";
import { StaticKeyring } from "@oidfed/crypto";
import { createWebCryptoEngine, SoftwareSigner } from "@oidfed/crypto/web";
import { lessons } from "@oidfed/federation-examples";
import { virtualHosts } from "@oidfed/federation-examples/http";
import {
	deploymentKeys,
	disposableKeys,
	migrateDeploymentKeys,
} from "@oidfed/federation-examples/keys";
import { assemble } from "@oidfed/federation-examples/runtime";
import { chromium } from "@playwright/test";
import express from "express";
import { demoAdapter } from "../../../examples/federation/dist/adapter.js";
import { addressBucket, admissionSlots } from "../../../examples/federation/dist/admission.js";
import { loginApp } from "../../../examples/federation/dist/relying-party.js";
import { warmResolve } from "../../../examples/federation/dist/resolve-cache.js";
import { aliases, deployment } from "../dist/deployment.js";
import {
	captureInventory,
	probeDeploymentEndpoints,
	verifyPublicBindings,
} from "../dist/inventory.js";

test("login reservations leave capacity for a second visitor and release on expiry or completion", () => {
	assert.equal(addressBucket("::ffff:192.0.2.1"), addressBucket("192.0.2.1"));
	assert.equal(addressBucket("2001:db8:1::abc"), addressBucket("2001:0db8:1:0:ffff::2"));
	const slots = admissionSlots(2, 1);
	assert.equal(slots.reserve("a", "first", 0, 10), 200);
	assert.equal(slots.reserve("b", "first", 1, 10), 429);
	assert.equal(slots.reserve("c", "second", 1, 10), 200);
	assert.equal(slots.reserve("d", "third", 2, 10), 503);
	slots.release("c");
	assert.equal(slots.reserve("d", "third", 2, 10), 200);
	assert.equal(slots.reserve("e", "first", 11, 20), 200);
});

test("refresh retries only failed selectors, and expired records release capacity", async (t) => {
	const seen = [];
	const lessons = ["flaky", "healthy"].map((subject) => ({
		resolver: "authority",
		selector: { subject },
		prime: async () => {
			seen.push(subject);
			if (seen.length === 1) throw new Error("unavailable");
		},
	}));
	t.mock.method(console, "error", () => {});
	const retry = await warmResolve(lessons);
	assert.equal(retry.length, 1);
	assert.deepEqual(await warmResolve(retry), []);
	assert.deepEqual(seen, ["flaky", "healthy", "flaky"]);
	t.mock.timers.enable({ apis: ["Date"], now: 1000 });
	const store = demoAdapter(1)("Interaction");
	await store.upsert("live", { uid: "first" }, 1);
	await assert.rejects(store.upsert("next", { uid: "second" }, 1), { statusCode: 503 });
	assert.equal((await store.find("live")).uid, "first");
	t.mock.timers.tick(1000);
	await store.upsert("next", { uid: "second" }, 1);
	assert.equal(await store.find("live"), undefined);
});

test("all public deployments retain their identities and complete their advertised flows", async (t) => {
	const hosts = new Map();
	const root = express();
	root.use((req, _res, next) => {
		req.headers["x-forwarded-proto"] = "https";
		next();
	});
	root.use(virtualHosts(hosts));
	const plain = http.createServer(root);
	const tls = https.createServer(
		{
			key: await readFile(new URL("../../../.certs/ofed-key.pem", import.meta.url)),
			cert: await readFile(new URL("../../../.certs/ofed.pem", import.meta.url)),
		},
		root,
	);
	for (const server of [plain, tls]) {
		await new Promise((done) => server.listen(0, "127.0.0.1", done));
		t.after(() => {
			server.closeAllConnections();
			return new Promise((done) => server.close(done));
		});
	}
	// Route only the synthetic release's hosts to loopback. No request reaches the live installation.
	const read = async (input, options) => {
		const request = new Request(input, options),
			url = new URL(request.url);
		assert.ok(hosts.has(url.hostname), url.hostname);
		const headers = Object.fromEntries(request.headers);
		headers.host = url.host;
		const body = request.body ? Buffer.from(await request.arrayBuffer()) : undefined;
		return new Promise((done, fail) => {
			const outgoing = http.request(
				{
					host: "127.0.0.1",
					port: plain.address().port,
					path: url.pathname + url.search,
					method: request.method,
					headers,
				},
				(incoming) => {
					const chunks = [];
					incoming.on("data", (chunk) => chunks.push(chunk));
					incoming.on("end", () =>
						done(
							new Response(incoming.statusCode === 204 ? null : Buffer.concat(chunks), {
								status: incoming.statusCode,
								headers: incoming.headers,
							}),
						),
					);
				},
			);
			outgoing.on("error", fail);
			outgoing.end(body);
		});
	};
	const options = { verboseErrors: true, engine: createWebCryptoEngine(), httpClient: read };
	const entities = deployment.flatMap((s) => s.topology.entities);
	const snapshot = { version: 1, entities: {} };
	for (const e of entities) {
		const k = await disposableKeys(e.protocolRole);
		snapshot.entities[e.id] = {
			signing: k.federation,
			public: new SoftwareSigner(k.federation).publicJwk,
			...(e.protocolRole === "op"
				? { oidcSigning: k.protocol, oidcPublic: new SoftwareSigner(k.protocol).publicJwk }
				: {}),
		};
	}
	const dir = await mkdtemp(join(tmpdir(), "oidfed-demo-rehearsal-"));
	t.after(() => rm(dir, { recursive: true, force: true }));
	const legacy = join(dir, "keys.json");
	const path = join(dir, "keys-v2.json");
	await writeFile(legacy, JSON.stringify(snapshot), { mode: 0o600 });
	await migrateDeploymentKeys(legacy, path, entities);
	await assert.rejects(migrateDeploymentKeys(legacy, path, entities), { code: "EEXIST" });
	const keys = await deploymentKeys(path, entities);
	const migrated = JSON.parse(await readFile(path, "utf8"));
	for (const entity of entities.filter((e) => !e.protocolRole)) {
		assert.equal(keys.get(entity.id).protocol, undefined);
		assert.deepEqual(Object.keys(migrated.entities[entity.id]).sort(), ["public", "signing"]);
	}
	async function entryFor(id, purpose) {
		return new StaticKeyring({
			signers: { federation: new SoftwareSigner(keys.get(id)[purpose]) },
		}).entry("federation");
	}
	function parParams(id) {
		return {
			client_id: id,
			response_type: "code",
			scope: "openid",
			redirect_uri: `${id}/callback`,
			nonce: "demo-nonce",
			code_challenge: "Z".repeat(43),
			code_challenge_method: "S256",
			client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
		};
	}
	function postForm(url, params) {
		return read(url, {
			method: "POST",
			headers: { "content-type": "application/x-www-form-urlencoded" },
			body: new URLSearchParams(params),
		});
	}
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
	const settings = await (await read("https://fed.oidfed.com/explorer-settings.json")).json();
	assert.equal(settings.trustAnchors.length, 8);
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
	for (const { name, topology, logins } of deployment) {
		await t.test(name, async () => {
			const instance = await assemble(topology, keys, logins, read);
			t.after(instance.close);
			for (const [host, app] of instance.hosts) hosts.set(host, app);
			for (const e of topology.entities.filter((e) => e.role === "leaf")) {
				const resolved = await resolveTrustChains(entityId(e.id), instance.anchors, options);
				assert.ok(resolved.chains.length, e.id);
				for (const c of resolved.chains) {
					const checked = await validateTrustChain([...c.statements], instance.anchors, options);
					if (e.id === "https://op-deep.constr.fed.oidfed.com") {
						assert.equal(checked.valid, false);
						assert.ok(
							checked.errors.some((err) => err.code === InternalErrorCode.ConstraintViolation),
						);
					} else assert.ok(checked.valid, `${e.id} ${JSON.stringify(checked.errors)}`);
				}
			}
			if (name === "constrained") {
				const anchor = topology.entities.find((e) => e.role === "trust-anchor").id;
				const direct = topology.entities.find(
					(e) => e.protocolRole === "op" && !e.expectInvalidPath,
				).id;
				const resolve = new URL("/federation_resolve", anchor);
				resolve.search = new URLSearchParams({ sub: direct, trust_anchor: anchor });
				assert.equal((await read(resolve)).status, 200);
				t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
				try {
					t.mock.timers.tick(601_000);
					assert.equal((await read(resolve)).status, 404);
				} finally {
					t.mock.timers.reset();
				}
			}
			if (name === "policy-operators") {
				const [rp] = logins.keys();
				const refused = await read(`${rp}/start-login/profile`);
				assert.equal(refused.status, 403);
				assert.equal(refused.headers.get("location"), null);
				assert.equal(refused.headers.get("set-cookie"), null);
				assert.deepEqual((await refused.json()).effectiveScopes, ["openid"]);
			}
			if (name === "cross-federation") {
				const [rp] = [...logins.keys()];
				assert.equal((await read(`${rp}/check-cross-federation`)).status, 403);
				const op = topology.entities.find(
					(e) => e.protocolRole === "op" && e.id !== logins.get(rp),
				).id;
				const assertion = await createClientAssertion(
					rp,
					op,
					await entryFor(rp, "protocol"),
					options,
				);
				const denied = await postForm(`${op}/request`, {
					...parParams(rp),
					client_assertion: assertion,
				});
				assert.equal(denied.status, 400);
			}
			if (name === "single-anchor") {
				const [rp, op] = [...logins][0];
				const anchor = topology.entities[0].id;
				const signer = await entryFor(rp, "protocol");
				const assertion = await createClientAssertion(rp, op, signer, options);
				const accepted = await postForm(`${op}/request`, {
					...parParams(rp),
					client_assertion: assertion,
				});
				assert.equal(accepted.status, 201, await accepted.clone().text());
				const handle = await accepted.json();
				assert.ok(handle.expires_in > 0 && handle.expires_in <= 60);
				assert.ok(handle.request_uri.startsWith("urn:ietf:params:oauth:request_uri:"));
				const replay = await postForm(`${op}/request`, {
					...parParams(rp),
					client_assertion: assertion,
				});
				assert.equal(replay.status, 400);
				const authorize = new URL(`${op}/auth`);
				authorize.search = new URLSearchParams({ client_id: rp, request_uri: handle.request_uri });
				async function finishAuthorization() {
					const page = await browser.newPage({ ignoreHTTPSErrors: true });
					try {
						await page.goto(authorize.href);
						await page.getByRole("button", { name: "Continue as demo-user" }).click();
						await page.getByRole("button", { name: "Allow sign-in" }).click();
						const callback = new URL(page.url());
						assert.equal(callback.origin, rp);
						assert.equal(callback.pathname, "/callback");
						assert.ok(callback.searchParams.get("code"));
					} finally {
						await page.close();
					}
				}
				await finishAuthorization();
				const consumed = await read(authorize);
				assert.ok(
					consumed.status === 400 ||
						new URL(consumed.headers.get("location"), op).searchParams.has("error"),
				);
				const issuedAt = Math.floor(Date.now() / 1000);
				const { client_assertion_type: _, ...claims } = parParams(rp);
				const requestObject = await signApplicationJwt(
					{
						...claims,
						iss: rp,
						aud: op,
						iat: issuedAt,
						exp: issuedAt + 60,
						jti: crypto.randomUUID(),
					},
					"oauth-authz-req+jwt",
					signer,
					options,
				);
				assert.ok(requestObject.ok);
				const pushed = await postForm(`${op}/request`, {
					client_id: rp,
					request: requestObject.value,
				});
				assert.equal(pushed.status, 201, await pushed.clone().text());
				authorize.search = new URLSearchParams({
					client_id: rp,
					request_uri: (await pushed.json()).request_uri,
				});
				await finishAuthorization();
				const shortAssertion = await createClientAssertion(rp, op, signer, {
					...options,
					expiresInSeconds: 5,
				});
				const short = await postForm(`${op}/request`, {
					...parParams(rp),
					client_assertion: shortAssertion,
				});
				assert.equal(short.status, 201);
				const expiring = await short.json();
				authorize.search = new URLSearchParams({
					client_id: rp,
					request_uri: expiring.request_uri,
				});
				t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
				try {
					t.mock.timers.tick((expiring.expires_in + 1) * 1000);
					const expired = await read(authorize);
					if (expired.status === 303 || expired.status === 302) {
						const destination = new URL(expired.headers.get("location"), op);
						assert.equal(destination.origin, rp);
						assert.equal(destination.searchParams.get("error"), "invalid_request_uri");
					} else assert.equal(expired.status, 400);
				} finally {
					t.mock.timers.reset();
				}
				const explicit = [...logins.keys()][1];
				const jwt = async (url) => (await read(url)).text();
				const ec = await jwt(`${explicit}/.well-known/openid-federation`);
				const payload = JSON.parse(Buffer.from(ec.split(".")[1], "base64url"));
				const request = await signEntityStatement(
					{ ...payload, aud: op },
					await entryFor(explicit, "federation"),
				);
				const chain = [
					request,
					await jwt(`${anchor}/federation_fetch?sub=${encodeURIComponent(explicit)}`),
					await jwt(`${anchor}/.well-known/openid-federation`),
				];
				const response = await read(`${op}/federation_registration`, {
					method: "POST",
					headers: { "content-type": "application/trust-chain+json" },
					body: JSON.stringify(chain),
				});
				assert.equal(response.status, 200, await response.clone().text());
				const malformed = await read(`${op}/federation_registration`, {
					method: "POST",
					headers: { "content-type": "application/trust-chain+json" },
					body: "[]",
				});
				assert.equal(malformed.status, 400);
			}
			if (name === "single-anchor") {
				const [[rp, op]] = logins;
				const assigned = "demo-issued-client-id";
				const routeHost = "assigned-id.fixture.test";
				let token;
				const transport = async (url, options) => {
					if (String(url) !== `${op}/token`) return read(url, options);
					token = new URLSearchParams(options.body);
					return Response.json({ error: "invalid_grant" }, { status: 400 });
				};
				const expiresAt = Math.floor(Date.now() / 1000) + 60;
				hosts.set(
					routeHost,
					loginApp(
						rp,
						op,
						"explicit",
						{
							createClientAssertion: async (aud, { clientId }) =>
								createClientAssertion(clientId, aud, await entryFor(rp, "protocol"), options),
							explicitlyRegister: async () => ({
								ok: true,
								value: { clientId: assigned, expiresAt, trustChainExpiresAt: expiresAt + 60 },
							}),
						},
						options,
						instance.anchors,
						transport,
					),
				);
				const start = await read(`https://${routeHost}/start-login`);
				assert.equal(start.status, 302);
				const location = new URL(start.headers.get("location"));
				assert.equal(location.searchParams.get("client_id"), assigned);
				const cookie = start.headers.get("set-cookie").split(";")[0];
				const callback = await read(
					"https://" +
						routeHost +
						"/callback?" +
						new URLSearchParams({
							state: location.searchParams.get("state"),
							code: "example-code",
							iss: op,
						}),
					{ headers: { cookie } },
				);
				assert.equal(callback.status, 400);
				assert.equal((await callback.json()).error, "authorization_grant_rejected");
				assert.equal(token.get("client_id"), assigned);
				const assertion = JSON.parse(
					Buffer.from(token.get("client_assertion").split(".")[1], "base64url"),
				);
				assert.equal(assertion.iss, assigned);
				assert.equal(assertion.sub, assigned);
				hosts.delete(routeHost);
			}
			for (const [rp, op] of logins) {
				const page = await browser.newPage({ ignoreHTTPSErrors: true });
				try {
					await page.goto(`${rp}/start-login`);
					await page.getByRole("button", { name: "Continue as demo-user" }).waitFor();
					assert.equal(new URL(page.url()).origin, op);
					await page.getByRole("button", { name: "Continue as demo-user" }).click();
					await page.getByRole("heading", { name: "Allow this sign-in?" }).waitFor();
					assert.ok(await page.getByText(rp, { exact: true }).isVisible());
					await page.getByRole("button", { name: "Allow sign-in" }).click();
					await page.getByRole("heading", { name: "Sign-in complete" }).waitFor();
					assert.equal(new URL(page.url()).origin, rp);
					for (const value of [op, "demo-user", rp.includes("//rp2.") ? "explicit" : "automatic"])
						assert.ok(await page.getByText(value, { exact: true }).isVisible());
					if (name === "multi-anchor")
						assert.ok(
							await page
								.getByText(topology.entities.find((e) => e.id === rp).loginAnchor, { exact: true })
								.isVisible(),
						);
					if (name === "single-anchor") {
						await page.getByRole("link", { name: "Sign in again" }).click();
						await page.getByRole("button", { name: "Continue as demo-user" }).waitFor();
						const rejected = await read(page.url(), {
							method: "POST",
							headers: { origin: rp, "content-type": "application/x-www-form-urlencoded" },
							body: new URLSearchParams({ prompt: "login", decision: "continue" }),
						});
						assert.equal(rejected.status, 403);
						await page.getByRole("button", { name: "Cancel" }).click();
						await page.getByRole("heading", { name: "Sign-in cancelled" }).waitFor();
					}
				} finally {
					await page.close();
				}
			}
		});
	}
	for (const alias of aliases) hosts.set(alias, hosts.get("ta.single.fed.oidfed.com"));
	await t.test(
		"catalog settings, independently pinned anchor, and validated Explorer chain",
		async () => {
			const explorer = express();
			const dist = new URL("../../explorer/dist/", import.meta.url).pathname;
			explorer.use(express.static(dist, { extensions: ["html"] }));
			explorer.get(/.*/, (_req, res) => res.sendFile("index.html", { root: dist }));
			hosts.set("explore.oidfed.com", explorer);
			const page = await browser.newPage({ ignoreHTTPSErrors: true });
			try {
				await page.goto("https://fed.oidfed.com/anchor-pins/");
				const inventory = JSON.parse(
					await readFile(new URL("../anchor-pins.json", import.meta.url), "utf8"),
				);
				const rows = page.locator("#anchor-rows tr");
				assert.equal(await rows.count(), inventory.length);
				for (const { entityId, jwks } of inventory) {
					const row = rows.filter({ has: page.getByText(entityId, { exact: true }) });
					await row.locator("summary").click();
					assert.deepEqual(JSON.parse(await row.locator("pre").textContent()), jwks);
				}
				await page.getByRole("link", { name: "Read the demo guide" }).click();
				await page.getByRole("heading", { name: "Run a federation locally" }).waitFor();
				const checkout = new URL("../../../", import.meta.url);
				const git = (args) => execFileSync("git", args, { cwd: checkout, encoding: "utf8" }).trim();
				const sha = git(["rev-parse", "HEAD"]);
				const committed = new Set(git(["ls-tree", "-r", "--name-only", sha]).split("\n"));
				for (const { name } of deployment) {
					const paths = [
						`examples/federation/src/topologies/${name}.ts`,
						`tests/e2e/scenarios/${lessons[name].test}.test.ts`,
					];
					const selector = (path) =>
						committed.has(path)
							? `a[href="https://github.com/Dahkenangnon/oidfed/blob/${sha}/${path}"]`
							: `a[data-local-path="${path}"]:not([href])`;
					const matching = page
						.locator(".demo-guide tbody tr")
						.filter({ has: page.locator(selector(paths[0])) });
					assert.equal(await matching.count(), 1, name);
					assert.equal(await matching.locator(selector(paths[1])).count(), 1, name);
				}
				page.on("dialog", (dialog) => dialog.accept());
				await page.addInitScript(() =>
					localStorage.setItem("oidfed-explorer-lookup-mode", "browser"),
				);
				await page.goto("https://fed.oidfed.com/single-anchor/");
				await page.locator("summary").filter({ hasText: "Explorer" }).click();
				await page.getByRole("link", { name: "Import demo settings" }).click();
				await page.getByRole("button", { name: /^Add \d+ anchors?$/ }).click({ timeout: 7000 });
				await page.getByRole("button", { name: "Confirm import" }).click();
				await page.getByText("8 trust anchors added.").waitFor();
				await page.reload();
				await page.getByRole("button", { name: "All anchors already present" }).waitFor();
				const anchor = "https://ta.single.fed.oidfed.com";
				await page.getByText("Pin public Federation Entity Keys").click();
				await page
					.getByLabel("Public JWKS")
					.fill(JSON.stringify({ keys: [snapshot.entities[anchor].public] }));
				await page.getByLabel("Trust Anchor Entity ID", { exact: true }).fill(anchor);

				await page.getByRole("button", { name: "Update pin", exact: true }).click();
				await page.getByText("Pinned", { exact: true }).waitFor({ timeout: 5000 });
				await page.goto(
					"https://explore.oidfed.com/chain?" +
						new URLSearchParams({ entity: "https://op.single.fed.oidfed.com", anchor }),
				);
				await page.getByText("Chain Valid", { exact: true }).waitFor({ timeout: 10000 });
			} finally {
				await page.close();
			}
		},
	);
	await t.test("advertised authority and OIDC endpoints", () => probeDeploymentEndpoints(read));
	const inventory = await captureInventory(read);
	assert.equal(inventory.length, entities.length);
	await verifyPublicBindings(inventory, keys);
	const changed = structuredClone(inventory);
	changed[0].pins[0].jwkThumbprint = "different";
	await assert.rejects(() => verifyPublicBindings(changed, keys), /differs/);
	if (process.env.DEMO_PARITY_BASELINE) {
		// Disposable keys differ deliberately. Compare roles, public paths, key counts, and relationships.
		const shape = (rows) =>
			rows.map((row) => ({
				...row,
				pins: row.pins.length,
				endpoints: Object.fromEntries(
					Object.entries(row.endpoints).map(([name, value]) => [
						name,
						name.endsWith(".keys") ? value.length : value,
					]),
				),
			}));
		assert.deepEqual(
			shape(inventory),
			shape(JSON.parse(await readFile(process.env.DEMO_PARITY_BASELINE, "utf8"))),
		);
	}
	const reopened = await deploymentKeys(path, entities);
	assert.deepEqual(reopened, keys);
	const incomplete = JSON.parse(await readFile(path, "utf8"));
	const reused = structuredClone(incomplete);
	const rpId = entities.find((e) => e.protocolRole === "rp").id;
	const rpEntry = reused.entities[rpId];
	rpEntry.oidcSigning = rpEntry.signing;
	rpEntry.oidcPublic = rpEntry.public;
	await writeFile(path, JSON.stringify(reused));
	await assert.rejects(deploymentKeys(path, entities), /Signing key reused/);
	delete incomplete.entities[entities[0].id];
	await writeFile(path, JSON.stringify(incomplete));
	await assert.rejects(deploymentKeys(path, entities), /Missing custody record/);
});
