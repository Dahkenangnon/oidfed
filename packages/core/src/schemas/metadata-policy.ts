/**
 * Zod schema for federation metadata policy: operator constraints applied during trust chain
 * resolution.
 */

import { z } from "zod";

const jsonObject = z.record(z.string(), z.unknown());
const metadataValue = z.union([
	z.string(),
	z.number(),
	z.boolean(),
	z.array(z.unknown()),
	jsonObject,
]);
const comparableValue = z.union([z.string(), z.number(), jsonObject]);
const comparableArray = z.array(comparableValue);

/**
 * Validates the `MetadataParameterPolicy` data shape. Use `safeParse` to receive a success/error
 * result, or `parse` when a thrown validation error is appropriate.
 */
export const MetadataParameterPolicySchema = z.looseObject({
	value: z.union([metadataValue, z.null()]).optional(),
	add: comparableArray.optional(),
	default: metadataValue.optional(),
	one_of: comparableArray.optional(),
	subset_of: comparableArray.optional(),
	superset_of: comparableArray.optional(),
	essential: z.boolean().optional(),
});

/**
 * Validates the `EntityTypeMetadataPolicy` data shape. Use `safeParse` to receive a success/error
 * result, or `parse` when a thrown validation error is appropriate.
 */
export const EntityTypeMetadataPolicySchema = z.record(z.string(), MetadataParameterPolicySchema);

/**
 * Validates the `FederationMetadataPolicy` data shape. Use `safeParse` to receive a success/error
 * result, or `parse` when a thrown validation error is appropriate.
 */
export const FederationMetadataPolicySchema = z.record(z.string(), EntityTypeMetadataPolicySchema);

/** The operator declarations applied to one metadata parameter. */
export type MetadataParameterPolicy = z.infer<typeof MetadataParameterPolicySchema>;
/** Policy declarations for the metadata parameters of one entity type. */
export type EntityTypeMetadataPolicy = z.infer<typeof EntityTypeMetadataPolicySchema>;
/** Metadata-policy declarations indexed by entity type and parameter name. */
export type FederationMetadataPolicy = z.infer<typeof FederationMetadataPolicySchema>;
