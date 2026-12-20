/** Connect each public scenario to an observable result and its independently authored SDK test. */
import type { ScenarioName } from "./scenarios.js";
export const lessons: Record<ScenarioName, { title: string; result: string; test: string }> = {
	"single-anchor": {
		title: "Single anchor",
		result:
			"Sign in through each RP. Both return demo-user. One registers automatically with a signed Request Object, the other registers explicitly before authorization.",
		test: "oidc-login-flow",
	},
	hierarchical: {
		title: "Hierarchical federation",
		result:
			"Trace the university OP through the education intermediate and the hospital OP through the health intermediate. Each validated chain ends at the same anchor.",
		test: "trust-chain-resolution",
	},
	"multi-anchor": {
		title: "Multiple trust anchors",
		result:
			"Sign in through RP1 with its government pin or RP2 with its industry pin. Each callback names the anchor its owner selected.",
		test: "cross-federation",
	},
	"cross-federation": {
		title: "Cross-federation registration",
		result:
			"The bridge has two superiors. It can validate under both anchors. RP-X and OP-Y still cannot register without a shared trusted anchor.",
		test: "cross-federation-registration",
	},
	constrained: {
		title: "Path length constraint",
		result:
			"The direct OP validates. The path to the deeper OP is discoverable, but exceeds the allowed number of intermediates.",
		test: "constraints",
	},
	"policy-operators": {
		title: "Metadata policy operators",
		result:
			"The OP declares openid, profile, and email. The anchor’s statement about the intermediate restricts the effective scopes to openid. Try both login actions.",
		test: "metadata-policy-operators",
	},
};
