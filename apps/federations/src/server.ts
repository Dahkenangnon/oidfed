/** Run all six hosted federations from an existing custody snapshot behind a loopback proxy. */
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { homedir } from "node:os";
import { join } from "node:path";
import { virtualHosts } from "@oidfed/federation-examples/http";
import { deploymentKeys } from "@oidfed/federation-examples/keys";
import { assemble } from "@oidfed/federation-examples/runtime";
import type express from "express";
import { aliases, deployment } from "./deployment.js";
import { verifyPublicBindings } from "./inventory.js";

async function start() {
	const keys = await deploymentKeys(
		join(process.env.FED_OIDFED_KEYS_DIR ?? join(homedir(), ".fed-oidfed"), "keys-v2.json"),
		deployment.flatMap((s) => s.topology.entities),
	);
	const inventoryPath = process.env.FED_OIDFED_PUBLIC_INVENTORY;
	if (!inventoryPath)
		throw new Error(
			"Set FED_OIDFED_PUBLIC_INVENTORY to the independently approved public inventory",
		);
	await verifyPublicBindings(JSON.parse(await readFile(inventoryPath, "utf8")), keys);
	const hosts = new Map<string, express.Express>();
	const stopRefresh: Array<() => void> = [];
	for (const { topology, logins } of deployment) {
		const instance = await assemble(topology, keys, logins);
		stopRefresh.push(instance.close);
		for (const [hostname, app] of instance.hosts) {
			if (hosts.has(hostname)) throw new Error("Duplicate public hostname");
			hosts.set(hostname, app);
		}
	}
	const anchor = hosts.get("ta.single.fed.oidfed.com");
	if (!anchor) throw new Error("Missing single anchor");
	for (const alias of aliases) hosts.set(alias, anchor);
	const server = createServer(virtualHosts(hosts));
	server.listen(Number(process.env.PORT ?? 3000), "127.0.0.1", () => {
		process.send?.("ready");
	});
	for (const signal of ["SIGTERM", "SIGINT"])
		process.once(signal, () => {
			for (const stop of stopRefresh) stop();
			server.close();
		});
}
start().catch((error: unknown) => {
	const reason =
		error instanceof Error && "code" in error && error.code === "ENOENT"
			? "Missing custody snapshot or approved public inventory"
			: error instanceof SyntaxError
				? "Invalid JSON in deployment inputs"
				: error instanceof Error &&
						/^(Expected |Missing |Set |Approved |Federation key |Protocol keys |Signing key |Private key |Invalid custody |Unexpected protocol key )/.test(
							error.message,
						)
					? error.message
					: "Check the deployment inputs and resolver readiness";
	console.error("Demo service startup failed.", reason);
	process.exitCode = 1;
});
