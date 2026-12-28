/** Rank documentation sections by symbol, heading, then prose. */
export interface SearchEntry {
	path: string;
	title: string;
	heading: string;
	text: string;
}

export function searchDocs(entries: SearchEntry[], input: string) {
	const query = input.trim().toLowerCase();
	if (!query) return [];
	const terms = query.split(/\s+/);
	return entries.flatMap((entry) => {
		const title = entry.title.toLowerCase();
		const heading = entry.heading.toLowerCase();
		const symbol = entry.path.split("/").at(-1)?.toLowerCase();
		const label = heading || title;
		const exact = label === query || (!heading && symbol === query);
		const content = [title, heading, entry.text].join(" ").toLowerCase();
		if (!exact && !terms.every((term) => content.includes(term))) return [];
		const rank = exact ? 0 : label.includes(query) ? 1 : title.includes(query) ? 2 : 3;
		return [{ entry, rank }];
	}).sort((a, b) => a.rank - b.rank).slice(0, 12).map(({ entry }) => entry);
}
