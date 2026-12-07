/** Build tool URLs from public navigation context and migrate existing bookmarks. */
export function entityFromLocation(pathname: string, search: string) {
	const match = /^\/(?:entity|chain)\/(?!supplied\/?$)([^/]+)\/?$/.exec(pathname);
	if (match?.[1]) {
		try {
			return decodeURIComponent(match[1]);
		} catch {
			return match[1];
		}
	}
	return new URLSearchParams(search).get("entity") ?? undefined;
}

export function toolUrl(path: string, entity?: string, anchor?: string | null) {
	const params = new URLSearchParams();
	if (entity) params.set("entity", entity);
	if (anchor) params.set("anchor", anchor);
	return path + (params.size ? `?${params}` : "");
}

/** Only accept known local tool paths; the fragment never selects another origin. */
export function migrateBookmark(hash: string) {
	const match =
		/^#\/(entity|chain|topology|subordinates|expiry|trust-marks|policy|health|resolve|diff|settings)([/?].*)?$/.exec(
			hash,
		);
	if (!match) return;
	const path = match[1] === "subordinates" || match[1] === "topology" ? "directory" : match[1];
	return `/${path}${match[2] ?? ""}`;
}
