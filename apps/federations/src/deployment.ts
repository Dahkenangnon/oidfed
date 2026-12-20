/** Map named example participants to their established public Entity IDs and legacy host aliases. */
import { loginPairs, type ScenarioName, scenarios } from "@oidfed/federation-examples";

const domains: Record<ScenarioName, string> = {
	"single-anchor": "single",
	hierarchical: "hier",
	"multi-anchor": "multi",
	"cross-federation": "xfed",
	constrained: "constr",
	"policy-operators": "policy",
};
export const aliases = ["single.fed.oidfed.com", "minimal.fed.oidfed.com"];

/** Materialize each topology for the public hostname scheme. */
export const deployment = (Object.keys(domains) as ScenarioName[]).map((name) => {
	const address = (participant: string) => {
		let label = participant;
		if (name === "single-anchor" && label === "rp") label = "rp1";
		if (name === "multi-anchor" && label === "ia-shared") label = "ia";
		return `https://${label}.${domains[name]}.fed.oidfed.com`;
	};
	return { name, topology: scenarios[name](address), logins: loginPairs(name, address) };
});
