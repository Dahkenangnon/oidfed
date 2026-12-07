/** Compare JSON metadata independently of object member order, preserving array order. */
export function metadataJson(value: unknown): string {
	return JSON.stringify(
		value,
		(_, item: unknown) =>
			item && typeof item === "object" && !Array.isArray(item)
				? Object.fromEntries(Object.entries(item).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
				: item,
		2,
	);
}
