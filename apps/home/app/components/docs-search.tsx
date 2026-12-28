import { useEffect, useState } from "react";
import { Link } from "react-router";
import { searchDocs, type SearchEntry } from "../lib/docs-search";

let cachedIndex: Promise<SearchEntry[]> | undefined;
function loadIndex() {
	cachedIndex ??= fetch("/docs-search.json").then(async (response) => {
		if (!response.ok) throw new Error("Search index unavailable");
		return await response.json() as SearchEntry[];
	}).catch((error) => {
		cachedIndex = undefined;
		throw error;
	});
	return cachedIndex;
}

export function DocsSearch() {
	const [query, setQuery] = useState("");
	const [entries, setEntries] = useState<SearchEntry[]>();
	const [failed, setFailed] = useState(false);
	useEffect(() => {
		if (!query.trim() || entries) return;
		let active = true;
		setFailed(false);
		loadIndex().then((data) => { if (active) setEntries(data); },
			() => { if (active) setFailed(true); });
		return () => { active = false; };
	}, [query, entries]);

	const results = entries ? searchDocs(entries, query) : [];
	return <div className="docs-search">
		<label>Search docs
			<input type="search" value={query} onChange={(event) => setQuery(event.target.value)}
				onKeyDown={(event) => { if (event.key === "Escape") setQuery(""); }} />
		</label>
		{query.trim() && <>
			<p role="status">{failed ? "Search unavailable. Edit your query to retry." : !entries ? "Loading search…" :
				results.length ? `Showing ${results.length} results` : "No matching documentation."}</p>
			<ul>{results.map(({ path, title, heading }) => <li key={path}>
				<Link to={path} onClick={() => setQuery("")}>{title}{heading && ` · ${heading}`}</Link>
			</li>)}</ul>
		</>}
	</div>;
}
