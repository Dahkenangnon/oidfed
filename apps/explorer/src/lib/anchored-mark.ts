/** Verify a mark with the issuer, delegation policy and keys authenticated under one anchor. */
import {
	establishTrustMarkIssuerTrust,
	type FederationOptions,
	fetchEntityConfiguration,
	validateEntityId,
	validateTrustMarkWithIssuer,
} from "@oidfed/core";
import { verifyConfiguration } from "./entity-configuration";
import type { Settings } from "./settings";
import { requireResult } from "./trust-evidence";

export async function anchoredIssuerEvidence(
	issuer: string,
	trustMarkType: string,
	anchor: Settings["trustAnchors"][number],
	options: FederationOptions,
) {
	const id = requireResult(validateEntityId(anchor.entityId));
	const jwtConfig = requireResult(await fetchEntityConfiguration(id, options));
	const config = requireResult(await verifyConfiguration(jwtConfig, id, anchor.jwks, options));
	return establishTrustMarkIssuerTrust({
		issuer,
		trustMarkType,
		trustAnchors: new Map([[id, { jwks: config.payload.jwks }]]),
		options,
	});
}

export async function verifyAnchoredMark(
	jwt: string,
	issuer: string,
	expectedSubject: string,
	expectedTrustMarkType: string,
	anchor: Settings["trustAnchors"][number],
	options: FederationOptions,
) {
	const evidence = await anchoredIssuerEvidence(issuer, expectedTrustMarkType, anchor, options);
	if (!evidence.ok) return evidence;
	return validateTrustMarkWithIssuer(jwt, evidence.value, {
		...options,
		expectedSubject,
		expectedTrustMarkType,
	});
}
