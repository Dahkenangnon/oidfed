/** Describe the published federation roles and endpoints of the example participants. */
import type { EntityDefinition } from "./types.js";

/** Declare a superior and the federation operations it serves. */
export function authority(id: string, superiors: string[], endpoints: string[]): EntityDefinition {
	return {
		id,
		role: superiors.length ? "intermediate" : "trust-anchor",
		...(superiors.length ? { authorityHints: superiors } : {}),
		metadata: {
			federation_entity: Object.fromEntries(
				endpoints.map((name) => [`federation_${name}_endpoint`, `${id}/federation_${name}`]),
			),
		},
	};
}

/** Describe the OP metadata consumed by registration and by superior metadata policies. */
export function provider(
	id: string,
	superior: string,
	overrides: Record<string, unknown> = {},
): EntityDefinition {
	const registration = overrides.client_registration_types_supported ?? ["automatic", "explicit"];
	return {
		id,
		role: "leaf",
		protocolRole: "op",
		authorityHints: [superior],
		metadata: {
			openid_provider: {
				issuer: id,
				authorization_endpoint: `${id}/auth`,
				token_endpoint: `${id}/token`,
				...(Array.isArray(registration) && registration.includes("explicit")
					? { federation_registration_endpoint: `${id}/federation_registration` }
					: {}),
				request_parameter_supported: true,
				request_uri_parameter_supported: false,
				authorization_response_iss_parameter_supported: true,
				code_challenge_methods_supported: ["S256"],
				pushed_authorization_request_endpoint: `${id}/request`,
				token_endpoint_auth_methods_supported: ["private_key_jwt"],
				token_endpoint_auth_signing_alg_values_supported: ["ES256"],
				request_object_signing_alg_values_supported: ["ES256"],
				response_types_supported: ["code"],
				subject_types_supported: ["public"],
				id_token_signing_alg_values_supported: ["RS256", "ES256"],
				client_registration_types_supported: ["automatic", "explicit"],
				...overrides,
			},
		},
	};
}

/** Declare an RP and its registered callback for the chosen registration mode. */
export function relyingParty(
	id: string,
	superior: string,
	mode: "automatic" | "explicit",
): EntityDefinition {
	return {
		id,
		role: "leaf",
		protocolRole: "rp",
		authorityHints: [superior],
		metadata: {
			openid_relying_party: {
				redirect_uris: [`${id}/callback`],
				response_types: ["code"],
				grant_types: ["authorization_code"],
				client_registration_types: [mode],
				token_endpoint_auth_method: "private_key_jwt",
			},
		},
	};
}
