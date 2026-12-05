// Typecheck the public declarations used by integrators, including role composition boundaries.
import type { EntityRole } from "@oidfed/core";
import {
	CredentialIssuerRole,
	CredentialVerifierInstance,
	CredentialVerifierProviderRole,
	CredentialVerifierRole,
	type SignedDcApiRequest,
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

/** Exercise the published DC API and query result types from a host application. */
export async function receivePlatformRequest(
	wallet: WalletInstance,
	input: SignedDcApiRequest,
	origin: string,
) {
	const response = await wallet.verifyDcApiRequest(input, origin, {
		queryPolicy: ({ activeQueries, authorizedScenarios }) =>
			activeQueries.length > 0 &&
			(authorizedScenarios === undefined || authorizedScenarios.length > 0),
	});
	if (!response.ok) return response;
	const { clientId, responseAudience, signatureIndex, result } = response.value;
	return { clientId, responseAudience, signatureIndex, queries: result.activeQueries };
}

/** Bound role settings can select draft 06 even when the call has no profile argument. */
export async function inheritedAttestationProfile(jwt: string) {
	const options = { offline: true, walletProfile: "draft-06" as const };
	const issuer = new CredentialIssuerRole({ options });
	const result = await issuer.verifyWalletAttestation(jwt);
	if (result.ok) {
		// @ts-expect-error A draft-12 Client Attestation may omit iss.
		const issuerId: string = result.value.attestation.iss;
		return issuerId;
	}
}
