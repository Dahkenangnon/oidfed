/** TA → IA with diverse policy operators → OP + RP. */
import { authority, provider, relyingParty } from "../participants.js";
import type { TopologyDefinition } from "../types.js";

/** Build the policy-operators scenario using the caller’s exact Entity IDs. */
export function policyOperators(
	ids: Record<"ta" | "ia" | "op" | "rp", string>,
): TopologyDefinition {
	const ta = ids.ta;
	const ia = ids.ia;
	const op = ids.op;
	const rp = ids.rp;
	return {
		name: "policy-operators",
		description: "TA → IA with diverse policy operators → OP + RP",
		entities: [
			authority(ta, [], ["fetch", "list", "resolve", "historical_keys"]),
			{
				...authority(ia, [ta], ["fetch", "list", "historical_keys"]),
				// subset_of restricts grants, value fixes scopes, add extends algorithms, and essential requires the subject-types claim.
				metadataPolicy: {
					openid_provider: {
						grant_types_supported: { subset_of: ["authorization_code"] },
						scopes_supported: { value: ["openid"] },
						id_token_signing_alg_values_supported: { add: ["ES256"] },
						subject_types_supported: { essential: true },
					},
				},
			},
			provider(op, ia, {
				grant_types_supported: ["authorization_code"],
				id_token_signing_alg_values_supported: ["RS256"],
				scopes_supported: ["openid", "profile", "email"],
				client_registration_types_supported: ["automatic"],
			}),
			relyingParty(rp, ia, "automatic"),
		],
	};
}
