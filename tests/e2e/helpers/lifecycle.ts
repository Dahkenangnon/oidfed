import { afterAll, beforeAll } from "vitest";
import { type FederationTestBed, launchFederation } from "./launcher.js";
import type { TopologyDefinition } from "./scenarios.js";

export function useFederation(topology: TopologyDefinition) {
	let testBed: FederationTestBed;

	beforeAll(async () => {
		testBed = await launchFederation(topology);
	});

	afterAll(async () => {
		await testBed?.close();
	});

	return () => testBed;
}
