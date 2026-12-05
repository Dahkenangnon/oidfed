/** OpenID Federation Subordinate Events Endpoint, Draft 01. */

import { z } from "zod";
import { EntityIdSchema } from "./entity-id.js";

/**
 * Standard subordinate lifecycle event names. Extension events use the extension-preserving event
 * schema.
 */
export const SubordinateEventType = {
	Registration: "registration",
	Revocation: "revocation",
	Suspension: "suspension",
	MetadataUpdate: "metadata_update",
	MetadataPolicyUpdate: "metadata_policy_update",
	JwksUpdate: "jwks_update",
} as const;

/**
 * Validates the `SubordinateEvent` data shape. Use `safeParse` to receive a success/error result, or
 * `parse` when a thrown validation error is appropriate.
 */
export const SubordinateEventSchema = z.looseObject({
	iat: z.number(),
	// Draft 01 §2.3.3 also permits operator-defined event names.
	event: z.string(),
	event_description: z.string().optional(),
	information_uri: z.url().optional(),
});

/**
 * Validates the `SubordinateEventsResponse` data shape. Use `safeParse` to receive a success/error
 * result, or `parse` when a thrown validation error is appropriate.
 */
export const SubordinateEventsResponseSchema = z.looseObject({
	iss: EntityIdSchema,
	sub: EntityIdSchema,
	iat: z.number(),
	exp: z.number().optional(),
	federation_registration_events: z.array(SubordinateEventSchema),
});

/** A recorded subordinate lifecycle event and any associated extension data. */
export type SubordinateEvent = z.infer<typeof SubordinateEventSchema>;
/** Claims and event history carried in a signed Subordinate Events response. */
export type SubordinateEventsResponse = z.infer<typeof SubordinateEventsResponseSchema>;
