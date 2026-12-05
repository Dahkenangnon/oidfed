/** Fixed-selector comparison and extension-parameter handling for federation endpoints. */

/** Compare repeated endpoint parameters; unknown parameters retain exact ordering. */
export function endpointParameterValuesMatch(
	name: string,
	fixed: readonly string[],
	supplied: readonly string[],
	unorderedParameters: readonly string[],
): boolean {
	if (!unorderedParameters.includes(name))
		return fixed.length === supplied.length && fixed.every((value, i) => value === supplied[i]);
	const expected = new Set(fixed),
		actual = new Set(supplied);
	return expected.size === actual.size && [...expected].every((value) => actual.has(value));
}

/** Validate POST selectors and retain the URL sequence for equivalent membership filters. */
export function validateEndpointPostParameters(
	query: URLSearchParams,
	form: URLSearchParams,
	unorderedParameters: readonly string[],
	operationParameters: ReadonlySet<string>,
	routingParameters: ReadonlySet<string>,
): string | undefined {
	for (const name of new Set(query.keys())) {
		const operation = operationParameters.has(name);
		if (!operation && !routingParameters.has(name)) continue;
		if (!form.has(name)) {
			if (operation) return "Operation parameters must be in the POST body";
			continue;
		}
		const fixed = query.getAll(name);
		const unordered = operation && unorderedParameters.includes(name);
		if (
			!endpointParameterValuesMatch(
				name,
				fixed,
				form.getAll(name),
				unordered ? unorderedParameters : [],
			)
		)
			return "Body parameters conflict with endpoint query parameters";
		if (!operation || unordered) form.delete(name);
		if (unordered) for (const value of fixed) form.append(name, value);
	}
	return undefined;
}

/** Federation §8.2.1 filters by membership in the requested Entity Types. */
export const LIST_UNORDERED_PARAMETERS = Object.freeze(["entity_type"] as const);
/** Extended Listing selectors compared by set membership when reconciling fixed and supplied parameters. */
export const EXTENDED_LIST_UNORDERED_PARAMETERS = Object.freeze([
	"entity_type",
	"trust_mark_type",
] as const);
/** Resolve selectors compared by set membership when reconciling fixed and supplied parameters. */
export const RESOLVE_UNORDERED_PARAMETERS = Object.freeze(["trust_anchor", "entity_type"] as const);

/** Selectors understood by the built-in federation clients and hosts. */
export const ENDPOINT_OPERATION_PARAMETERS = Object.freeze({
	fetch: Object.freeze(["sub"] as const),
	list: Object.freeze(["entity_type", "trust_marked", "trust_mark_type", "intermediate"] as const),
	extendedList: Object.freeze([
		"entity_type",
		"trust_marked",
		"trust_mark_type",
		"intermediate",
		"from",
		"limit",
		"updated_after",
		"updated_before",
		"audit_timestamps",
		"claims",
	] as const),
	resolve: Object.freeze(["sub", ...RESOLVE_UNORDERED_PARAMETERS] as const),
	trustMarkStatus: Object.freeze(["trust_mark"] as const),
	trustMark: Object.freeze(["trust_mark_type", "sub"] as const),
	subordinateEvents: Object.freeze(["sub"] as const),
});

/** Collection §3.3.1 defines these repeated selectors by membership. */
export const COLLECTION_UNORDERED_PARAMETERS = Object.freeze([
	"entity_type",
	"trust_mark_type",
	"entity_claims",
	"info_claims",
	"locale",
] as const);

/** Extra endpoint parameters represented as single or repeated string values. */
export type EndpointAdditionalParameters = Readonly<Record<string, string | readonly string[]>>;
const reserved = new Set([
	"entity_type",
	"trust_anchor",
	"trust_marked",
	"intermediate",
	"from",
	"limit",
	"updated_after",
	"updated_before",
	"audit_timestamps",
	"claims",
	"query",
	"entity_claims",
	"info_claims",
	"locale",
	"trust_mark_type",
	"sub",
	"trust_mark",
	"client_id",
	"client_assertion",
	"client_assertion_type",
	"client_secret",
]);

/** Names owned by federation protocols or their standard authentication fields. */
export function isReservedEndpointParameter(name: string): boolean {
	return reserved.has(name);
}

/** Copy selectors and add extension parameters without overriding selectors or fixed URL values. */
export function prepareEndpointParameters(
	selectors: URLSearchParams,
	additional?: EndpointAdditionalParameters,
	fixed: URLSearchParams = new URLSearchParams(),
): URLSearchParams {
	const result = new URLSearchParams(selectors);
	for (const [name, value] of Object.entries(additional ?? {})) {
		if (reserved.has(name) || result.has(name) || fixed.has(name))
			throw new Error("Additional parameters cannot replace protocol selectors or credentials");
		const values = typeof value === "string" ? [value] : value;
		if (!Array.isArray(values) || !values.every((v: unknown): v is string => typeof v === "string"))
			throw new Error("Invalid additional parameter values");
		for (const item of values) result.append(name, item);
	}
	return result;
}
