/** Verify the self-signature and identity before using advertised keys or endpoints. */

import {
	decodeEntityConfiguration,
	err,
	JWKSetSchema,
	validateEntityStatementTimeClaims,
	verifyEntityStatement,
} from "@oidfed/core";
import { engine } from "./crypto";

export async function verifyConfiguration(jwt: string, entityId: string, pinnedKeys?: unknown) {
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
	const times = validateEntityStatementTimeClaims(configuration.value.payload);
	if (!times.ok) return times;
	const self = await verifyEntityStatement(jwt, jwks, { engine });
	if (!self.ok) return self;
	if (pinnedKeys !== undefined) {
		const pin = JWKSetSchema.safeParse(pinnedKeys);
		if (!pin.success)
			return err({
				code: "ERR_TRUST_CHAIN_INVALID" as const,
				description: "Invalid pinned federation key set",
			});
		const checked = await verifyEntityStatement(jwt, pin.data, { engine });
		if (!checked.ok)
			return err({
				code: "ERR_TRUST_CHAIN_INVALID" as const,
				description: "Entity Configuration signature does not match the configured pin",
			});
	}
	return configuration;
}
