/** 2 federations (X, Y) linked by a bridge entity. */
import { authority, provider, relyingParty } from "../participants.js";
import type { TopologyDefinition } from "../types.js";

/** Build the cross-federation scenario using the caller’s exact Entity IDs. */
export function crossFederation(
	ids: Record<
		"ta-x" | "ia-x" | "op-x" | "rp-x" | "ta-y" | "ia-y" | "op-y" | "rp-y" | "bridge",
		string
	>,
): TopologyDefinition {
	const taX = ids["ta-x"];
	const iaX = ids["ia-x"];
	const opX = ids["op-x"];
	const rpX = ids["rp-x"];
	const taY = ids["ta-y"];
	const iaY = ids["ia-y"];
	const opY = ids["op-y"];
	const rpY = ids["rp-y"];
	const bridge = ids.bridge;
	return {
		name: "cross-federation",
		description: "2 federations (X, Y) linked by a bridge entity",
		entities: [
			authority(taX, [], ["fetch", "list", "resolve", "historical_keys"]),
			authority(iaX, [taX], ["fetch", "list", "resolve", "historical_keys"]),
			provider(opX, iaX),
			relyingParty(rpX, iaX, "automatic"),
			authority(taY, [], ["fetch", "list", "resolve", "historical_keys"]),
			authority(iaY, [taY], ["fetch", "list", "resolve", "historical_keys"]),
			provider(opY, iaY),
			relyingParty(rpY, iaY, "automatic"),
			authority(bridge, [taX, taY], ["fetch", "list", "resolve", "historical_keys"]),
		],
	};
}
