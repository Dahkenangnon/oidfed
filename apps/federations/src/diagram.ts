/** Draw each declared membership once, with anchors at the top and leaves below their superiors. */

import type { TopologyDefinition } from "@oidfed/federation-examples/types";
import { escapeHtml } from "./html.js";

export function membershipDiagram({ entities }: TopologyDefinition) {
	const points = new Map<string, { x: number; y: number }>();
	const levels: Array<typeof entities> = [];
	let remaining = [...entities];
	while (remaining.length) {
		const ready = remaining.filter((e) => e.authorityHints?.every((id) => points.has(id)) ?? true);
		if (!ready.length) throw new Error("Unreachable superior in scenario diagram");
		levels.push(ready);
		for (const entity of ready) points.set(entity.id, { x: 0, y: 0 });
		remaining = remaining.filter((entity) => !points.has(entity.id));
	}
	const width = Math.max(...levels.map((row) => row.length)) * 136;
	const height = levels.length * 88;
	for (const [depth, row] of levels.entries())
		for (const [index, entity] of row.entries())
			points.set(entity.id, { x: (width * (index + 0.5)) / row.length, y: depth * 88 + 40 });
	const edges = [],
		nodes = [];
	for (const entity of entities) {
		const point = points.get(entity.id);
		if (!point) throw new Error("Participant missing from diagram");
		for (const id of entity.authorityHints ?? []) {
			const parent = points.get(id);
			if (!parent) throw new Error("Missing immediate superior");
			edges.push(
				`<line x1="${point.x}" y1="${point.y - 20}" x2="${parent.x}" y2="${parent.y + 24}" marker-end="url(#arrow)"/>`,
			);
		}
		const label = escapeHtml(new URL(entity.id).hostname.split(".")[0] ?? entity.id);
		const role =
			entity.protocolRole?.toUpperCase() ??
			(entity.role === "trust-anchor" ? "Trust Anchor" : "Intermediate");
		nodes.push(
			`<a href="https://explore.oidfed.com/entity/${encodeURIComponent(entity.id)}" aria-label="Inspect ${label}"><rect x="${point.x - 61}" y="${point.y - 21}" width="122" height="43" rx="8"/><text x="${point.x}" y="${point.y - 2}">${label}</text><text class="role" x="${point.x}" y="${point.y + 14}">${escapeHtml(role)}</text></a>`,
		);
	}
	const descriptions = entities.map(
		(e) =>
			new URL(e.id).hostname +
			" → " +
			(e.authorityHints?.map((id) => new URL(id).hostname).join(", ") ?? "Trust Anchor"),
	);
	return `<svg class="topology" viewBox="0 0 ${width} ${height}" aria-labelledby="graph-title graph-desc"><title id="graph-title">Federation relationships</title><desc id="graph-desc">${escapeHtml(descriptions.join(". "))}</desc><defs><marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 L8 4 L0 8 Z"/></marker></defs><g>${edges.join("")}</g>${nodes.join("")}</svg>`;
}
