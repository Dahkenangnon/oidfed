/** Prepare protected candidate custody and print its expected public inventory for operator review. */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { deploymentKeys, migrateDeploymentKeys } from "@oidfed/federation-examples/keys";
import { deployment } from "./deployment.js";
import { transitionInventory, verifyAnchorPins } from "./inventory.js";

const [dir, baseline] = process.argv.slice(2);
if (!dir || !baseline) throw new Error("Usage: prepare-candidate CUSTODY_DIRECTORY BEFORE_JSON");
const before = JSON.parse(await readFile(baseline, "utf8"));
await verifyAnchorPins(
	before,
	JSON.parse(await readFile(new URL("../anchor-pins.json", import.meta.url), "utf8")),
);
const entities = deployment.flatMap((s) => s.topology.entities);
const destination = join(dir, "keys-v2.json");
try {
	await migrateDeploymentKeys(join(dir, "keys.json"), destination, entities);
} catch (error) {
	if (!(error instanceof Error && "code" in error && error.code === "EEXIST")) throw error;
	console.error("Reusing existing candidate snapshot.");
}
const keys = await deploymentKeys(destination, entities);
console.log(JSON.stringify(await transitionInventory(before, keys), null, 2));
