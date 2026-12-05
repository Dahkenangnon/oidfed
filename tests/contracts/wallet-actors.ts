// Typecheck the public declarations used by integrators, including role composition boundaries.
import type { EntityRole } from "@oidfed/core";
import {
	CredentialIssuerRole,
	CredentialVerifierInstance,
	CredentialVerifierProviderRole,
	CredentialVerifierRole,
	WalletInstance,
	type WalletInstanceConfig,
	WalletProviderRole,
	type WalletRoleConfig,
} from "@oidfed/wallet";

export function actorContracts(config: WalletInstanceConfig, existing: WalletRoleConfig) {
	const roles: EntityRole[] = [
		new WalletProviderRole(existing),
		new CredentialIssuerRole(existing),
		new CredentialVerifierProviderRole(existing),
		new CredentialVerifierRole(existing),
	];
	const wallet = new WalletInstance(config);
	const terminal = new CredentialVerifierInstance(config);
	// @ts-expect-error A holder's wallet has no federation role metadata or host lifecycle.
	roles.push(wallet);
	// @ts-expect-error A verifier instance cannot be published as a verifier organization.
	roles.push(terminal);
	// @ts-expect-error Wallet Providers do not issue Verifier Attestations.
	new WalletProviderRole({ signing: { verifierAttestation: "terminal" } });
	// @ts-expect-error Credential Issuers do not manage Request Object signing.
	new CredentialIssuerRole({ signing: { authorizationRequest: "request" } });
	return roles;
}
