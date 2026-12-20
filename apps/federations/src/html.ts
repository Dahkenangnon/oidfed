/** Escape text and quoted attributes when rendering the static HTML and SVG catalog. */
export function escapeHtml(value: string) {
	const entities: Record<string, string> = {
		"&": "&amp;",
		"<": "&lt;",
		">": "&gt;",
		'"': "&quot;",
		"'": "&#39;",
	};
	return value.replace(/[&<>"']/g, (match) => entities[match] ?? match);
}
