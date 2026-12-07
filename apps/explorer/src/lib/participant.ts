/** Inspect effective protocol metadata on a chain validated to an independently pinned anchor. */
import { discoverEntity, type FederationOptions, validateEntityId } from "@oidfed/core";
import {
	OAuthAuthorizationServerRole,
	OAuthClientRole,
	OAuthResourceRole,
	OidcProviderRole,
	OidcRelyingPartyRole,
} from "@oidfed/oidc";
import {
	CredentialIssuerRole,
	CredentialVerifierProviderRole,
	CredentialVerifierRole,
	WalletProviderRole,
} from "@oidfed/wallet";
import type { Settings } from "./settings";

import { anchorPin, requireResult } from "./trust-evidence";

const oidcRoles = {
	openid_relying_party: OidcRelyingPartyRole,
	openid_provider: OidcProviderRole,
	oauth_authorization_server: OAuthAuthorizationServerRole,
	oauth_client: OAuthClientRole,
	oauth_resource: OAuthResourceRole,
};
const walletRoles = {
	openid_wallet_provider: WalletProviderRole,
	openid_credential_verifier_provider: CredentialVerifierProviderRole,
	openid_credential_issuer: CredentialIssuerRole,
	openid_credential_verifier: CredentialVerifierRole,
	oauth_authorization_server: OAuthAuthorizationServerRole,
};
export const walletTypes = Object.keys(walletRoles);
export async function inspectParticipant(
	profile: "wallet" | "oidc",
	id: string,
	anchor: string,
	settings: Settings,
	options: FederationOptions,
) {
	const discovery = requireResult(
		await discoverEntity(requireResult(validateEntityId(id)), anchorPin(settings, anchor), options),
	);
	const roles = Object.entries(profile === "wallet" ? walletRoles : oidcRoles).flatMap(
		([type, role]) => {
			const metadata = discovery.resolvedMetadata[type];
			if (!metadata) return [];
			const checked = role.parseMetadata(metadata);
			const issues: string[] = checked.success
				? []
				: checked.error.issues.map(
						(issue: { path: readonly PropertyKey[]; message: string }) =>
							`${issue.path.join(".")} — ${issue.message}`,
					);
			if (
				(type === "openid_provider" || type === "oauth_authorization_server") &&
				metadata.issuer !== id
			)
				issues.push("issuer must match the Entity ID");
			if (type === "openid_credential_issuer" && metadata.credential_issuer !== id)
				issues.push("credential_issuer must match the Entity ID");
			return [{ type, issues, metadata }];
		},
	);
	return {
		entity: id,
		anchor: discovery.trustChain.trustAnchorId,
		expiresAt: discovery.trustChain.expiresAt,
		roles,
		marks: discovery.trustChain.trustMarkEvaluations,
	};
}
export function registrationMethods(
	rp: Awaited<ReturnType<typeof inspectParticipant>>,
	op: Awaited<ReturnType<typeof inspectParticipant>>,
) {
	const client = rp.roles.find((role) => role.type === "openid_relying_party");
	const provider = op.roles.find((role) => role.type === "openid_provider");
	if (
		rp.anchor !== op.anchor ||
		!client ||
		!provider ||
		client.issues.length ||
		provider.issues.length
	)
		return undefined;
	const advertised = provider.metadata.client_registration_types_supported;
	const supported = client.metadata.client_registration_types;
	return Array.isArray(advertised) && Array.isArray(supported)
		? advertised.filter(
				(method): method is string => typeof method === "string" && supported.includes(method),
			)
		: undefined;
}

/** Check the relationship using both participants' effective metadata under the selected anchor. */
export function walletRelationship(
	source: Awaited<ReturnType<typeof inspectParticipant>>,
	peer: Awaited<ReturnType<typeof inspectParticipant>>,
	kind: "provider" | "server",
	now = Date.now() / 1000,
) {
	if (source.anchor !== peer.anchor || Math.min(source.expiresAt, peer.expiresAt) <= now)
		return "Trust evidence expired or the anchors differ.";
	const role = source.roles.find(
		(r) =>
			r.type === (kind === "server" ? "openid_credential_issuer" : "openid_credential_verifier"),
	);
	const target = peer.roles.find(
		(r) =>
			r.type ===
			(kind === "server" ? "oauth_authorization_server" : "openid_credential_verifier_provider"),
	);
	if (!role || role.issues.length || !target || target.issues.length)
		return "The required role metadata is missing or invalid.";
	const advertised =
		kind === "server"
			? role.metadata.authorization_servers
			: role.metadata.credential_verifier_providers;
	const permitted = Array.isArray(advertised) && advertised.includes(peer.entity);
	const self = source.entity === peer.entity && (kind === "provider" || advertised === undefined);
	return permitted || self
		? "Relationship confirmed under the selected anchor."
		: "The effective metadata does not authorize this participant.";
}
