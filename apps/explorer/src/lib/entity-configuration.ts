/** Verify the self-signature and identity before using advertised keys or endpoints. */

import {
	decodeEntityConfiguration,
	err,
	type FederationOptions,
	JWKSetSchema,
	validateCriticalClaims,
	validateEntityStatementTimeClaims,
	verifyEntityStatement,
} from "@oidfed/core";
import { CryptoError, ML_DSA_ALGORITHMS } from "@oidfed/crypto";
import { federationCrypto } from "./crypto";

export async function verifyConfiguration(
	jwt: string,
	entityId: string,
	pinnedKeys?: unknown,
	crypto: FederationOptions = federationCrypto(),
) {
	const configuration = decodeEntityConfiguration(jwt);
	if (!configuration.ok) return configuration;
	const { iss, sub, jwks } = configuration.value.payload;
	if (configuration.value.payload.aud !== undefined)
		return err({
			code: "ERR_TRUST_CHAIN_INVALID" as const,
			description: "A public Entity Configuration must omit aud.",
		});
	if (iss !== entityId || sub !== entityId)
		return err({
			code: "ERR_TRUST_CHAIN_INVALID" as const,
			description: "Issuer and subject must both match the requested Entity ID.",
		});
	const critical = validateCriticalClaims(configuration.value.payload);
	if (!critical.ok) return critical;
	const times = validateEntityStatementTimeClaims(configuration.value.payload, crypto);
	if (!times.ok) return times;
	const alg = configuration.value.header.alg;
	if (
		ML_DSA_ALGORITHMS.some((value) => value === alg) &&
		!crypto.allowedFederationAlgorithms?.some((value) => value === alg)
	)
		return err({
			code: "ERR_UNSUPPORTED_ALG" as const,
			description: `Select ${alg} in Settings to check this Entity Configuration.`,
		});
	const self = await verifyEntityStatement(jwt, jwks, {
		...crypto,
		artifact: "entity-configuration",
	});
	if (!self.ok) {
		const cause = self.error.cause;
		if (
			cause instanceof CryptoError &&
			(cause.code === "UNSUPPORTED_RUNTIME" || cause.code === "UNSUPPORTED_ALGORITHM")
		)
			return err({
				...self.error,
				description: `This runtime cannot verify ${alg}: ${cause.message}`,
			});
		return self;
	}
	if (pinnedKeys !== undefined) {
		const pin = JWKSetSchema.safeParse(pinnedKeys);
		if (!pin.success)
			return err({
				code: "ERR_TRUST_CHAIN_INVALID" as const,
				description: "Invalid pinned federation key set",
			});
		const checked = await verifyEntityStatement(jwt, pin.data, {
			...crypto,
			artifact: "entity-configuration",
		});
		if (!checked.ok)
			return err({
				code: "ERR_TRUST_CHAIN_INVALID" as const,
				description: "Entity Configuration signature does not match the configured pin",
			});
	}
	return configuration;
}
