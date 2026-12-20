/** 2 TAs (gov, industry) → shared IA → OP + 2 RPs. */
import { authority, provider, relyingParty } from "../participants.js";
import type { TopologyDefinition } from "../types.js";

/** Build the multi-anchor scenario using the caller’s exact Entity IDs. */
export function multiAnchor(
	ids: Record<"ta-gov" | "ta-industry" | "ia-shared" | "op" | "rp1" | "rp2", string>,
): TopologyDefinition {
	const taGov = ids["ta-gov"];
	const taIndustry = ids["ta-industry"];
	const iaShared = ids["ia-shared"];
	const op = ids.op;
	const rp1 = ids.rp1;
	const rp2 = ids.rp2;
	return {
		name: "multi-anchor",
		description: "2 TAs (gov, industry) → shared IA → OP + 2 RPs",
		entities: [
			authority(taGov, [], ["fetch", "list", "resolve", "historical_keys"]),
			authority(taIndustry, [], ["fetch", "list", "resolve", "historical_keys"]),
			authority(iaShared, [taGov, taIndustry], ["fetch", "list", "resolve", "historical_keys"]),
			provider(op, iaShared),
			{ ...relyingParty(rp1, iaShared, "automatic"), loginAnchor: taGov },
			{ ...relyingParty(rp2, iaShared, "explicit"), loginAnchor: taIndustry },
		],
	};
}
