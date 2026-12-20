/** TA → 2 Intermediates (edu, health), each with OP + RP. */
import { authority, provider, relyingParty } from "../participants.js";
import type { TopologyDefinition } from "../types.js";

/** Build the hierarchical scenario using the caller’s exact Entity IDs. */
export function hierarchical(
	ids: Record<"ta" | "ia-edu" | "ia-health" | "op-uni" | "rp1" | "op-hospital" | "rp2", string>,
): TopologyDefinition {
	const ta = ids.ta;
	const iaEdu = ids["ia-edu"];
	const iaHealth = ids["ia-health"];
	const opUni = ids["op-uni"];
	const rp1 = ids.rp1;
	const opHospital = ids["op-hospital"];
	const rp2 = ids.rp2;
	return {
		name: "hierarchical",
		description: "TA → 2 Intermediates (edu, health), each with OP + RP",
		entities: [
			{
				...authority(
					ta,
					[],
					[
						"fetch",
						"list",
						"resolve",
						"trust_mark",
						"trust_mark_status",
						"trust_mark_list",
						"historical_keys",
					],
				),
				trustMarkIssuers: { [`${ta}/trust-marks/certified`]: [ta] },
			},
			{
				...authority(iaEdu, [ta], ["fetch", "list", "resolve", "historical_keys"]),
				metadataPolicy: {
					openid_provider: {
						token_endpoint_auth_methods_supported: { default: ["private_key_jwt"] },
					},
				},
			},
			{
				...authority(iaHealth, [ta], ["fetch", "list", "resolve", "historical_keys"]),
				metadataPolicy: {
					openid_provider: {
						token_endpoint_auth_methods_supported: { default: ["private_key_jwt"] },
					},
				},
			},
			provider(opUni, iaEdu),
			relyingParty(rp1, iaEdu, "automatic"),
			provider(opHospital, iaHealth),
			relyingParty(rp2, iaHealth, "explicit"),
		],
	};
}
