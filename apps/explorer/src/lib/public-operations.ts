/** Describe anonymous federation reads that Explorer can repeat through its public relay. */

import { isValidEntityId, validateFetchUrl } from "@oidfed/core";
import { z } from "zod";

const operations = {
	fetch: ["federation_fetch_endpoint", "application/entity-statement+jwt", ["sub"]],
	list: [
		"federation_list_endpoint",
		"application/json",
		["entity_type", "trust_marked", "intermediate", "trust_mark_type"],
	],
	resolve: [
		"federation_resolve_endpoint",
		"application/resolve-response+jwt",
		["sub", "trust_anchor", "entity_type"],
	],
	history: ["federation_historical_keys_endpoint", "application/jwk-set+jwt", []],
	markList: ["federation_trust_mark_list_endpoint", "application/json", ["trust_mark_type", "sub"]],
	mark: [
		"federation_trust_mark_endpoint",
		"application/trust-mark+jwt",
		["trust_mark_type", "sub"],
	],
	signedKeys: ["signed_jwks_uri", "application/jwk-set+jwt", []],
} as const;
export const publicReadSchema = z.strictObject({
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
	]),
	entityType: z.string().max(128).optional(),
	expectedEndpoint: z.string().max(2048).optional(),
	parameters: z
		.array(z.tuple([z.string().max(64), z.string().max(2048)]))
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
	const endpoints: { url: URL; read: PublicRead }[] = [];
	if (!metadata || typeof metadata !== "object") return endpoints;
	for (const [type, block] of Object.entries(metadata)) {
		if (!block || typeof block !== "object") continue;
		for (const [operation, [field]] of Object.entries(operations)) {
			if (type !== "federation_entity" && operation !== "signedKeys") continue;
			const url = block[field];
			if (typeof url !== "string" || !URL.canParse(url)) continue;
			endpoints.push({
				url: new URL(url),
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
	for (const [name, value] of read.parameters ?? []) {
		if (!(allowed as readonly string[]).includes(name) || endpoint.searchParams.has(name))
			throw new Error("Unexpected federation endpoint parameter");
		url.searchParams.append(name, value);
	}
	return { url, accept };
}
