/** Render the demo's provider prompts and verified RP result without exposing tokens. */
import type { Response } from "express";

export function escapeHtml(value: string) {
	return value.replace(
		/[&<>"']/g,
		(ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch] ?? ch,
	);
}

export function loginDetails(fields: Record<string, string>) {
	return (
		"<dl>" +
		Object.entries(fields)
			.map(([label, value]) => `<dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd>`)
			.join("") +
		"</dl>"
	);
}

export function loginPage(res: Response, title: string, content: string) {
	res
		.set({
			"Cache-Control": "no-store",
			"Referrer-Policy": "same-origin",
			"Content-Security-Policy":
				"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
		})
		.type("html")
		.send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)} · OidFed Federations</title><style>
	:root {
		color-scheme: light dark;
		font: 100%/1.55 system-ui,sans-serif;
		--accent: light-dark(#07558f,#9bd3ff);
	}
	* {
		box-sizing: border-box;
	}
	body {
		margin: 0;
		color: CanvasText;
		background: linear-gradient(155deg,light-dark(#f3eafa,#231c38),Canvas 32rem);
	}
	main {
		max-width: 36rem;
		margin: auto;
		padding: clamp(2rem,9vh,6rem) 1.25rem;
	}
	header {
		font-weight: 650;
		color: var(--accent);
	}
	h1 {
		font-size: clamp(2rem,6vw,3rem);
		line-height: 1.08;
		letter-spacing: -.04em;
		margin: .75em 0 .4em;
	}
	dl {
		border-block: 1px solid light-dark(#d7dce4,#41475a);
		padding: 1rem 0;
		margin: 1.5rem 0;
	}
	dt {
		font-size: .85rem;
		font-weight: 650;
	}
	dd {
		margin: 0 0 .85rem;
		overflow-wrap: anywhere;
	}
	dd:last-child {
		margin: 0;
	}
	form {
		display: flex;
		flex-wrap: wrap;
		gap: .6rem;
	}
	button,a {
		font: inherit;
	}
	button {
		padding: .6rem 1rem;
		border: 1px solid var(--accent);
		border-radius: .5rem;
		cursor: pointer;
		color: Canvas;
		background: var(--accent);
		font-weight: 600;
	}
	button[value=cancel] {
		background: transparent;
		color: var(--accent);
	}
	a {
		color: var(--accent);
	}
	:focus-visible {
		outline: 3px solid var(--accent);
		outline-offset: 3px;
	}
	</style></head><body><main><header>OidFed Federations</header><h1>${escapeHtml(title)}</h1>${content}</main></body></html>`);
}
