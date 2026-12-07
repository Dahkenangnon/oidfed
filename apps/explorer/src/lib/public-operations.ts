/** Describe anonymous federation reads that Explorer can repeat through its public relay. */

import { isValidEntityId, JWT_BEARER_CLIENT_ASSERTION_TYPE, validateFetchUrl } from "@oidfed/core";
import { ML_DSA_ALGORITHMS } from "@oidfed/crypto";
import { z } from "zod";

const operations = {
	fetch: ["federation_fetch_endpoint", "application/entity-statement+jwt", ["sub"]],
	list: [
		"federation_list_endpoint",
		"application/json",
		["entity_type", "trust_marked", "intermediate", "trust_mark_type"],
	],
	extended: [
		"federation_extended_list_endpoint",
		"application/json",
		[
			"entity_type",
			"trust_mark_type",
			"audit_timestamps",
			"trust_marked",
			"intermediate",
			"claims",
			"updated_after",
			"updated_before",
			"from",
			"limit",
		],
	],
	collection: [
		"federation_collection_endpoint",
		"application/json",
		[
			"trust_anchor",
			"entity_type",
			"trust_mark_type",
			"query",
			"entity_claims",
			"info_claims",
			"locale",
			"limit",
			"from",
		],
	],
	events: [
		"federation_subordinate_events_endpoint",
		"application/entity-events-statement+jwt",
		["sub"],
	],
	resolve: [
		"federation_resolve_endpoint",
		"application/resolve-response+jwt",
		["sub", "trust_anchor", "entity_type"],
	],
	history: ["federation_historical_keys_endpoint", "application/jwk-set+jwt", []],
	markStatus: [
		"federation_trust_mark_status_endpoint",
		"application/trust-mark-status-response+jwt",
		["trust_mark"],
	],
	markList: ["federation_trust_mark_list_endpoint", "application/json", ["trust_mark_type", "sub"]],
	mark: [
		"federation_trust_mark_endpoint",
		"application/trust-mark+jwt",
		["trust_mark_type", "sub"],
	],
	signedKeys: ["signed_jwks_uri", "application/jwk-set+jwt", []],
} as const;
export const publicReadSchema = z.strictObject({
	mlDsaAlgorithms: z.array(z.enum(ML_DSA_ALGORITHMS)).max(3).optional(),
	entityId: z
		.string()
		.max(2048)
		.refine((value): boolean => isValidEntityId(value)),
	operation: z.enum([
		"configuration",
		"list",
		"fetch",
		"resolve",
		"history",
		"signedKeys",
		"mark",
		"markList",
		"markStatus",
		"extended",
		"collection",
		"events",
	]),
	entityType: z.string().max(128).optional(),
	assertion: z
		.string()
		.max(16_384)
		.regex(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/)
		.optional(),
	expectedEndpoint: z.string().max(2048).optional(),
	parameters: z
		.array(z.tuple([z.string().max(64), z.string().max(65536)]))
		.max(12)
		.optional(),
});
export type PublicRead = z.infer<typeof publicReadSchema>;
export const relayPath = "/api/federation/read";

/** Check the URL syntax and special-use IP literals before offering public egress. */
export function publicDestination(url: URL) {
	const host = url.hostname.replace(/\.$/, "").toLowerCase();
	return (
		validateFetchUrl(url.href).ok &&
		!url.hash &&
		(host.includes(".") || host.includes(":")) &&
		host !== "localhost" &&
		!host.endsWith(".localhost") &&
		!host.endsWith(".internal") &&
		!host.endsWith(".local") &&
		!host.endsWith(".lan") &&
		!host.endsWith(".test") &&
		host !== "home.arpa" &&
		!host.endsWith(".home.arpa")
	);
}

export function advertisedReads(entityId: string, metadata: unknown) {
	const endpoints: { url: URL; read: PublicRead; methods?: string[]; algorithms?: string[] }[] = [];
	if (!metadata || typeof metadata !== "object") return endpoints;
	for (const [type, block] of Object.entries(metadata)) {
		if (!block || typeof block !== "object") continue;
		for (const [operation, [field]] of Object.entries(operations)) {
			if (type !== "federation_entity" && operation !== "signedKeys") continue;
			const url = block[field];
			if (typeof url !== "string" || !URL.canParse(url)) continue;
			endpoints.push({
				url: new URL(url),
				...(type === "federation_entity" && operation !== "signedKeys"
					? {
							methods: block[field + "_auth_methods"] ?? ["none"],
							algorithms: block.endpoint_auth_signing_alg_values_supported,
						}
					: {}),
				read: {
					entityId,
					operation: operation as PublicRead["operation"],
					...(operation === "signedKeys" && { entityType: type }),
				},
			});
		}
	}
	return endpoints;
}

export function requestFor(read: PublicRead, endpoint: URL) {
	const url = new URL(endpoint);
	if (read.operation === "configuration")
		return { url, accept: "application/entity-statement+jwt" };
	const [, accept, allowed] = operations[read.operation];
	if (
		[
			"client_id",
			"client_assertion",
			"client_assertion_type",
			"client_secret",
			"access_token",
		].some((k) => url.searchParams.has(k))
	)
		throw new Error("Endpoint URL contains a credential parameter.");
	for (const [name, value] of read.parameters ?? []) {
		if (name !== "trust_mark" && value.length > 2048)
			throw new Error("Endpoint selector exceeds size limit.");
		if (!(allowed as readonly string[]).includes(name) || endpoint.searchParams.has(name))
			throw new Error("Unexpected federation endpoint parameter");
		url.searchParams.append(name, value);
	}
	return { url, accept };
}

/** Build the allowlisted form after matching the operation to verified responder metadata. */
export function endpointPost(read: PublicRead) {
	const body = new URLSearchParams(read.parameters);
	if (read.expectedEndpoint && read.operation !== "configuration") {
		const allowed: readonly string[] = operations[read.operation][2];
		for (const [k, v] of new URL(read.expectedEndpoint).searchParams)
			if (allowed.includes(k)) body.append(k, v);
	}
	if (read.assertion) {
		body.set("client_assertion_type", JWT_BEARER_CLIENT_ASSERTION_TYPE);
		body.set("client_assertion", read.assertion);
	}
	return body;
}
