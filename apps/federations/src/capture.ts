/** Print the public deployment inventory for operator review before and after cutover. */
import { readFile } from "node:fs/promises";
import { isDeepStrictEqual } from "node:util";
import { captureInventory, probeDeploymentEndpoints } from "./inventory.js";

const inventory = await captureInventory();
const baseline = process.argv[2];
if (baseline) {
	await probeDeploymentEndpoints();
	const expected = JSON.parse(await readFile(baseline, "utf8"));
	if (!isDeepStrictEqual(inventory, expected))
		throw new Error(
			"Candidate differs from the public baseline. Capture both inventories and compare before routing traffic.",
		);
}
console.log(JSON.stringify(inventory, null, 2));
