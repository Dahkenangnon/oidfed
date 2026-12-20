/** Start a single HTTPS lesson on loopback with disposable identity keys and explicit trust pins. */
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { resolve } from "node:path";
import { Agent, setGlobalDispatcher } from "undici";
import { virtualHosts } from "./http.js";
import { disposableKeys } from "./keys.js";
import { assemble } from "./runtime.js";
import { loginPairs, type ScenarioName, scenarios } from "./scenarios.js";

const name = process.argv.slice(2).find((arg) => arg !== "--");
if (!name || !Object.hasOwn(scenarios, name))
	throw new Error(`Choose a scenario: ${Object.keys(scenarios).join(", ")}`);
const scenario = name as ScenarioName;
const port = Number(process.env.PORT ?? 4443);
const address = (label: string) => `https://${label}.ofed.test:${port}`;
const topology = scenarios[scenario](address);
const keys = new Map(
	await Promise.all(
		topology.entities.map(async (e) => [e.id, await disposableKeys(e.protocolRole)] as const),
	),
);
const certs = process.env.DEMO_TLS_DIR ?? resolve(import.meta.dirname, "../../../.certs");
const agent = new Agent({
	connect: {
		ca: readFileSync(
			resolve(readFileSync(resolve(certs, "ca-path.txt"), "utf8").trim(), "rootCA.pem"),
		),
		lookup(host, _options, callback) {
			if (!topology.entities.some((entity) => new URL(entity.id).hostname === host))
				throw new Error("Unknown local entity");
			callback(null, [{ address: "127.0.0.1", family: 4 }]);
		},
	},
});
setGlobalDispatcher(agent);
const { hosts, anchors, close } = await assemble(topology, keys, loginPairs(scenario, address));
const server = createServer(
	{
		cert: readFileSync(resolve(certs, "ofed.pem")),
		key: readFileSync(resolve(certs, "ofed-key.pem")),
	},
	virtualHosts(hosts),
);
server.once("close", close);
server.listen(port, "127.0.0.1", () => {
	console.log(topology.description);
	for (const e of topology.entities) console.log(e.role, e.id);
	for (const [rp] of loginPairs(scenario, address)) console.log("Start login", `${rp}/start-login`);
	console.log(
		"Disposable local anchor pins",
		JSON.stringify([...anchors].map(([entityId, { jwks }]) => ({ entityId, jwks }))),
	);
});
