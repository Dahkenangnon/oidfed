/** Zod schemas for Trust Mark JWTs and Trust Mark Owner declarations. */

import { z } from "zod";
import { EntityIdSchema } from "./entity-id.js";
import { type JWKSet, JWKSetSchema } from "./jwk.js";

/**
 * Validates the `TrustMarkRef` data shape. Use `safeParse` to receive a success/error result, or
 * `parse` when a thrown validation error is appropriate.
 */
export const TrustMarkRefSchema = z.object({
	trust_mark_type: z.string(),
	trust_mark: z.string(),
});

/**
 * Validates the `TrustMarkOwner` data shape. Use `safeParse` to receive a success/error result, or
 * `parse` when a thrown validation error is appropriate.
 */
export const TrustMarkOwnerSchema = z.looseObject({
	sub: EntityIdSchema,
	jwks: JWKSetSchema,
});

/**
 * Validates the `TrustMarkPayload` data shape. Use `safeParse` to receive a success/error result, or
 * `parse` when a thrown validation error is appropriate.
 */
export const TrustMarkPayloadSchema = z.looseObject({
	iss: EntityIdSchema,
	sub: EntityIdSchema,
	trust_mark_type: z.string(),
	iat: z.number().finite(),
	exp: z.number().finite().optional(),
	logo_uri: z.string().url().optional(),
	ref: z.string().url().optional(),
	delegation: z.string().min(1).optional(),
});

/**
 * Validates the `TrustMarkDelegationPayload` data shape. Use `safeParse` to receive a success/error
 * result, or `parse` when a thrown validation error is appropriate.
 */
export const TrustMarkDelegationPayloadSchema = z.looseObject({
	iss: EntityIdSchema,
	sub: EntityIdSchema,
	trust_mark_type: z.string(),
	iat: z.number().finite(),
	exp: z.number().finite().optional(),
	ref: z.string().url().optional(),
});

/** A published Trust Mark reference containing its type and compact JWT. */
export type TrustMarkRef = z.infer<typeof TrustMarkRefSchema>;
/** The owner identity and public keys configured for a Trust Mark type. */
export type TrustMarkOwner = {
	sub: string;
	jwks: JWKSet;
	[key: string]: unknown;
};
/** Claims in a signed Trust Mark, including its issuer, subject, and type. */
export type TrustMarkPayload = z.infer<typeof TrustMarkPayloadSchema>;
/** Claims in an owner's JWT authorizing an issuer for a Trust Mark type. */
export type TrustMarkDelegationPayload = z.infer<typeof TrustMarkDelegationPayloadSchema>;
