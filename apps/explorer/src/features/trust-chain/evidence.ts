/** Verify supplied chains and signed subordinate evidence using Core and the selected anchor pin. */
import {
	decodeSubordinateStatement,
	discoverEntityFromChain,
	type EntityId,
	type FederationOptions,
	fetchSubordinateEvents,
	fetchSubordinateStatement,
	JWKSetSchema,
	nowSeconds,
	type TrustAnchorSet,
	validateCriticalClaims,
	validateEntityStatementTimeClaims,
	verifyEntityStatement,
} from "@oidfed/core";
import { z } from "zod";
import { requireResult } from "@/lib/trust-evidence";

import { capturePath, type EvidenceInput } from "@/lib/verification-report";

const statements = z.array(z.string().min(1)).min(1);
const configurations = z.record(z.string(), z.string());

export async function checkSuppliedChain(
	entity: EntityId,
	pins: TrustAnchorSet,
	chainText: string,
	configurationText: string,
	options: FederationOptions,
) {
	const chain = statements.parse(JSON.parse(chainText));
	const local = configurations.parse(JSON.parse(configurationText || "{}"));
	const result = requireResult(
		await discoverEntityFromChain(entity, chain, pins, {
			...options,
			offline: true,
			entityConfigurations: new Map(Object.entries(local)),
			httpClient: () =>
				Promise.reject(new Error("Offline validation cannot fetch missing evidence")),
		}),
	);
	return {
		captured: {
			kind: "chain",
			subject: entity,
			anchor: result.trustChain.trustAnchorId,
			chain,
			configurations: local,
		} satisfies EvidenceInput,
		entity: result.entityId,
		anchor: result.trustChain.trustAnchorId,
		expiresAt: result.trustChain.expiresAt,
		effectiveMetadata: result.resolvedMetadata,
		trustMarks: result.trustChain.trustMarkEvaluations,
	};
}
export async function readSubordinateEvidence(
	entity: EntityId,
	pins: TrustAnchorSet,
	subject: EntityId,
	events: boolean,
	options: FederationOptions,
) {
	const path = await capturePath(entity, pins, options);
	const issuer = path.verified;
	let captured: EvidenceInput | undefined;
	const keys = JWKSetSchema.parse(issuer.trustChain.statements[0]?.payload.jwks);

	const field = events ? "federation_subordinate_events_endpoint" : "federation_fetch_endpoint";
	const endpoint = issuer.resolvedMetadata.federation_entity?.[field];
	if (typeof endpoint !== "string")
		throw new Error(`The validated authority does not advertise ${field}.`);
	let evidence: unknown;
	if (events)
		evidence = requireResult(
			await fetchSubordinateEvents(endpoint, subject, {
				...options,
				issuer: entity,
				issuerJwks: keys,
			}),
		);
	else {
		const jwt = requireResult(
			await fetchSubordinateStatement(endpoint, subject, { ...options, issuer: entity }),
		);
		const { payload } = requireResult(decodeSubordinateStatement(jwt));
		if (payload.sub !== subject || payload.iss !== entity || payload.aud !== undefined)
			throw new Error("Unexpected issuer, subject or audience in Subordinate Statement");
		requireResult(validateCriticalClaims(payload));
		requireResult(validateEntityStatementTimeClaims(payload, options));
		requireResult(
			await verifyEntityStatement(jwt, keys, { ...options, artifact: "subordinate-statement" }),
		);
		captured = {
			kind: "relationship",
			subject,
			anchor: issuer.trustChain.trustAnchorId,
			signer: entity,
			chain: path.chain,
			configurations: path.configurations,
			artifact: jwt,
		};
		evidence = payload;
	}
	if (issuer.trustChain.expiresAt <= nowSeconds(options.clock))
		throw new Error("Authority evidence expired during lookup");
	return {
		captured,
		authority: entity,
		subject,
		anchor: issuer.trustChain.trustAnchorId,
		endpoint,
		evidence,
	};
}
