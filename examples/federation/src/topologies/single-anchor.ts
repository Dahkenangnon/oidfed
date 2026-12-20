/** Minimal topology: 1 TA, 1 OP, 2 RPs (automatic + explicit). */
import { authority, provider, relyingParty } from "../participants.js";
import type { TopologyDefinition } from "../types.js";

/** Build the single-anchor scenario using the caller’s exact Entity IDs. */
export function singleAnchor(ids: Record<"ta" | "op" | "rp" | "rp2", string>): TopologyDefinition {
	const ta = ids.ta;
	const op = ids.op;
	const rp = ids.rp;
	const rp2 = ids.rp2;
	return {
		name: "single-anchor",
		description: "Minimal topology: 1 TA, 1 OP, 2 RPs (automatic + explicit)",
		entities: [
			{
				...authority(
					ta,
					[],
					[
						"fetch",
						"list",
						"extended_list",
						"resolve",
						"trust_mark",
						"trust_mark_status",
						"trust_mark_list",
						"historical_keys",
					],
				),
				trustMarkIssuers: { [`${ta}/trust-marks/certified`]: [ta] },
			},
			provider(op, ta),
			relyingParty(rp, ta, "automatic"),
			relyingParty(rp2, ta, "explicit"),
		],
	};
}
