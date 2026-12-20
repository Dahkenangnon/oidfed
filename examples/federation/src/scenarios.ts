/** Select a scenario and supply named participant addresses for its deployment. */
import { constrained } from "./topologies/constrained.js";
import { crossFederation } from "./topologies/cross-federation.js";
import { hierarchical } from "./topologies/hierarchical.js";
import { multiAnchor } from "./topologies/multi-anchor.js";
import { policyOperators } from "./topologies/policy-operators.js";
import { singleAnchor } from "./topologies/single-anchor.js";

/** Map a participant name within one scenario to its exact Entity ID. */
type Address = (participant: string) => string;
/** The six runnable federation scenarios. */
export const scenarios = {
	constrained: (address: Address) =>
		constrained({
			ta: address("ta"),
			"op-direct": address("op-direct"),
			"ia-deep": address("ia-deep"),
			"op-deep": address("op-deep"),
		}),
	"cross-federation": (address: Address) =>
		crossFederation({
			"ta-x": address("ta-x"),
			"ia-x": address("ia-x"),
			"op-x": address("op-x"),
			"rp-x": address("rp-x"),
			"ta-y": address("ta-y"),
			"ia-y": address("ia-y"),
			"op-y": address("op-y"),
			"rp-y": address("rp-y"),
			bridge: address("bridge"),
		}),
	hierarchical: (address: Address) =>
		hierarchical({
			ta: address("ta"),
			"ia-edu": address("ia-edu"),
			"ia-health": address("ia-health"),
			"op-uni": address("op-uni"),
			rp1: address("rp1"),
			"op-hospital": address("op-hospital"),
			rp2: address("rp2"),
		}),
	"multi-anchor": (address: Address) =>
		multiAnchor({
			"ta-gov": address("ta-gov"),
			"ta-industry": address("ta-industry"),
			"ia-shared": address("ia-shared"),
			op: address("op"),
			rp1: address("rp1"),
			rp2: address("rp2"),
		}),
	"policy-operators": (address: Address) =>
		policyOperators({ ta: address("ta"), ia: address("ia"), op: address("op"), rp: address("rp") }),
	"single-anchor": (address: Address) =>
		singleAnchor({ ta: address("ta"), op: address("op"), rp: address("rp"), rp2: address("rp2") }),
};
export type ScenarioName = keyof typeof scenarios;

/** Interactive RP → OP pairs. Other leaves expose their federation configuration only. */
const browserLogins: Record<ScenarioName, readonly (readonly [string, string])[]> = {
	"single-anchor": [
		["rp", "op"],
		["rp2", "op"],
	],
	hierarchical: [["rp1", "op-uni"]],
	"multi-anchor": [
		["rp1", "op"],
		["rp2", "op"],
	],
	"cross-federation": [["rp-x", "op-x"]],
	constrained: [],
	"policy-operators": [["rp", "op"]],
};

/** Resolve browser login pairs using the same address mapping as the scenario. */
export function loginPairs(name: ScenarioName, address: Address) {
	return new Map(browserLogins[name].map(([rp, op]) => [address(rp), address(op)]));
}
export { lessons } from "./lessons.js";
