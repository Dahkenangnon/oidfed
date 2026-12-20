/** Instantiate shared federation scenarios with the test bed’s existing hostnames. */

import { type ScenarioName, scenarios } from "../../../examples/federation/src/scenarios.js";
import type { TopologyDefinition as Scenario } from "../../../examples/federation/src/types.js";

export type {
	EntityDefinition,
	TopologyDefinition,
} from "../../../examples/federation/src/types.js";

const localId = (name: string) => `https://${name}.ofed.test`;
type Builder = (address: (name: string) => string) => Scenario;
const builders = new WeakMap<Scenario, Builder>();
function fixture(name: ScenarioName, build: Builder = scenarios[name]) {
	const topology = build(localId);
	builders.set(topology, build);
	return topology;
}
/** Build exact local endpoints after the server receives its ephemeral port. */
export function boundScenario(topology: Scenario, port: number) {
	const name = builders.get(topology);
	return name?.((participant) => `${localId(participant)}:${port}`);
}
export const constrainedTopology = fixture("constrained");
export const crossFederationTopology = fixture("cross-federation");
export const hierarchicalTopology = fixture("hierarchical");
export const multiAnchorTopology = fixture("multi-anchor");
export const policyOperatorsTopology = fixture("policy-operators");
export const singleAnchorTopology = fixture("single-anchor");

/** This test OP additionally serves RP-hosted Request Objects. The hosted demo supports PAR URIs only. */
export const requestUriTopology = fixture("single-anchor", (address) => {
	const topology = scenarios["single-anchor"](address);
	for (const e of topology.entities)
		if (e.metadata.openid_provider)
			e.metadata.openid_provider.request_uri_parameter_supported = true;
	return topology;
});
