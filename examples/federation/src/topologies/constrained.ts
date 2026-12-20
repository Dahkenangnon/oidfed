/** TA with max_path_length=0 → direct OP + IA with nested OP. */
import { authority, provider } from "../participants.js";
import type { TopologyDefinition } from "../types.js";

/** Build the constrained scenario using the caller’s exact Entity IDs. */
export function constrained(
	ids: Record<"ta" | "op-direct" | "ia-deep" | "op-deep", string>,
): TopologyDefinition {
	const ta = ids.ta;
	const opDirect = ids["op-direct"];
	const iaDeep = ids["ia-deep"];
	const opDeep = ids["op-deep"];
	return {
		name: "constrained",
		description: "TA with max_path_length=0 → direct OP + IA with nested OP",
		entities: [
			{
				...authority(ta, [], ["fetch", "list", "resolve", "historical_keys"]),
				// Direct OP: zero intermediates. OP via IA: one intermediate, exceeding the limit.
				constraints: { max_path_length: 0 },
			},
			provider(opDirect, ta, { client_registration_types_supported: ["automatic"] }),
			authority(iaDeep, [ta], ["fetch", "list", "historical_keys"]),
			{
				...provider(opDeep, iaDeep, { client_registration_types_supported: ["automatic"] }),
				expectInvalidPath: true,
			},
		],
	};
}
