/** Render standalone, accessible scenario guides and the public Explorer import from deployment data. */
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import type { Jwk } from "@oidfed/crypto";
import { lessons } from "@oidfed/federation-examples";
import MarkdownIt from "markdown-it";
import { anchorRow } from "./anchor-pins.js";
import { deployment } from "./deployment.js";
import { membershipDiagram } from "./diagram.js";
import { escapeHtml } from "./html.js";

const out = resolve(import.meta.dirname, "../public");
const root = resolve(import.meta.dirname, "../../..");
const git = (args: string[]) => execFileSync("git", args, { cwd: root, encoding: "utf8" });
const release = git(["rev-parse", "--verify", "HEAD"]).trim();
if (process.env.GITHUB_SHA && process.env.GITHUB_SHA !== release)
	throw new Error("Catalog checkout differs from the CI artifact revision");
const source = `https://github.com/Dahkenangnon/oidfed/blob/${release}/`;
const tracked = new Set(git(["ls-tree", "-rz", "--name-only", release]).split("\0"));
const explore = "https://explore.oidfed.com";
const settings = "https://fed.oidfed.com/explorer-settings.json";
const guideUrl = "/guide/";
const guideAction = `<a class="guide-action" href="${guideUrl}">Read the demo guide <span aria-hidden="true">→</span></a>`;

function commandBlock(command: string, label: string) {
	return `<div class="command-block"><pre><code>${escapeHtml(command)}</code></pre>
		<button class="copy-command" type="button" aria-label="${label}" title="${label}" hidden>
			<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
				<g class="clipboard-icon"><rect x="5" y="4.5" width="14" height="17" rx="2"/><rect x="9" y="2.5" width="6" height="4" rx="1"/></g>
				<path class="copied-icon" d="m5 12 4 4 10-10"/>
			</svg>
		</button><span class="copy-feedback" role="status"></span></div>`;
}

function footer(landing: boolean) {
	const credit = `<span>© ${new Date().getUTCFullYear()} Yamonwan Justin Dah-kenangnon</span><span>Federation integration help: <a href="mailto:dah.kenangnon@gmail.com">dah.kenangnon@gmail.com</a></span>`;
	if (!landing) return `<footer class="reader-footer">${credit}</footer>`;
	return `<footer class="site-footer">
		<img src="/footer-brand.webp" width="1280" height="427" alt="OidFed" loading="lazy">
		<nav aria-label="Footer"><a href="https://oidfed.com">Project home</a><a href="https://learn.oidfed.com">Learn</a><a href="${explore}">Explorer</a></nav>
		<div class="credit">${credit}</div>
	</footer>`;
}
function page(
	title: string,
	body: string,
	description = title,
	{
		landing = false,
		entity,
		showGuide = true,
	}: { landing?: boolean; entity?: string | undefined; showGuide?: boolean } = {},
) {
	const testUrl = new URL("/chain", explore);
	if (entity) testUrl.searchParams.set("entity", entity);
	const explorerMenu = `<details class="explorer-menu"><summary>Explorer <span aria-hidden="true">▾</span></summary>
		<div id="explorer-actions"><a href="${explore}/settings?import=${encodeURIComponent(settings)}">Import demo settings</a><a href="${escapeHtml(testUrl.href)}">Test in Explorer</a><a href="/anchor-pins/">View public anchor keys</a></div></details>`;
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="description" content="${escapeHtml(description)}"><title>${escapeHtml(title)} · OidFed Federations</title><meta property="og:image" content="https://fed.oidfed.com/og-image.svg"><link rel="stylesheet" href="/catalog.css"></head><body class="${landing ? "landing" : "guide"}"><header><nav aria-label="Main"><a href="/"><img src="/brand.webp" width="104" alt="OidFed"><span>Federations</span></a><div class="project-links"><a href="https://oidfed.com">Project home</a><a href="https://learn.oidfed.com">Learn</a>${explorerMenu}</div></nav></header><main>${body}${landing || !showGuide ? "" : `<div class="guide-end">${guideAction}</div>`}</main>${footer(landing)}</body></html>`;
}
await mkdir(out, { recursive: true });
await copyFile(
	resolve(import.meta.dirname, "../../shared/assets/logos/horizontal-nav.webp"),
	join(out, "brand.webp"),
);
await copyFile(
	resolve(import.meta.dirname, "../../home/public/footer-globe.svg"),
	join(out, "footer-globe.svg"),
);
await copyFile(
	resolve(import.meta.dirname, "../../shared/assets/logos/footer-dark.webp"),
	join(out, "footer-brand.webp"),
);
await copyFile(resolve(import.meta.dirname, "../catalog.css"), join(out, "catalog.css"));
await copyFile(join(import.meta.dirname, "copy-command.js"), join(out, "copy-command.js"));
await copyFile(
	resolve(import.meta.dirname, "../../shared/assets/oidfed-logo.svg"),
	join(out, "og-image.svg"),
);
// Render the guide from this release so its instructions match the running demo.
const markdown = new MarkdownIt({ html: false });
const standardLink = markdown.renderer.rules.link_open;
markdown.renderer.rules.link_open = (tokens, index, options, env, renderer) => {
	const token = tokens[index];
	const href = token?.attrGet("href");
	if (token && typeof href === "string" && !/^(?:#|[a-z][a-z0-9+.-]*:|\/\/)/i.test(href)) {
		const target = new URL(href, `${source}examples/federation/README.md`);
		const repoPath = decodeURIComponent(target.pathname.slice(new URL(source).pathname.length));
		if (!target.href.startsWith(source) || !existsSync(join(root, repoPath)))
			throw new Error(`Missing repository target in federation guide: ${href}`);
		if (!tracked.has(repoPath)) {
			// The example can be run before its new files have a GitHub permalink.
			return `<a data-local-path="${escapeHtml(repoPath)}" title="${escapeHtml(repoPath)}">Local only · `;
		}
		token.attrSet("href", target.href);
	}
	return standardLink
		? standardLink(tokens, index, options, env, renderer)
		: renderer.renderToken(tokens, index, options);
};
await mkdir(join(out, "guide"), { recursive: true });
const guide = await readFile(
	resolve(import.meta.dirname, "../../../examples/federation/README.md"),
	"utf8",
);
await writeFile(
	join(out, "guide/index.html"),
	page(
		"Federation demo guide",
		`<a href="/">All scenarios</a><article class="demo-guide">${markdown.render(guide)}</article>`,
		"Run the federation examples locally and follow their SDK calls.",
		{ showGuide: false },
	),
);
const anchors = deployment.flatMap(({ topology }) =>
	topology.entities.filter((e) => e.role === "trust-anchor").map((e) => ({ entityId: e.id })),
);
await writeFile(
	join(out, "explorer-settings.json"),
	JSON.stringify(
		{
			trustAnchors: anchors,
			httpTimeoutMs: 10000,
			maxChainDepth: 10,
			theme: "system",
			jsonIndent: 2,
			expirationWarningDays: [7, 30, 90],
		},
		null,
		2,
	),
);
// A release links to the immutable commit containing the reviewed keys. An uncommitted
// checkout can still preview the catalog without claiming the observed keys have been approved.
const pinPath = "apps/federations/anchor-pins.json";
const revision =
	process.env.FED_OIDFED_PIN_REVISION ??
	execFileSync("git", ["log", "-1", "--format=%H", "--", pinPath], {
		cwd: root,
		encoding: "utf8",
	}).trim();
const publicPins = await readFile(join(root, pinPath), "utf8");
const pins: { entityId: string; jwks: { keys: Jwk[] } }[] = JSON.parse(publicPins);
const byId = new Map(pins.map((pin) => [pin.entityId, pin.jwks]));
if (byId.size !== anchors.length || pins.length !== anchors.length)
	throw new Error("Pin inventory must cover all eight anchors");
const rows = deployment
	.flatMap(({ name, topology }) =>
		topology.entities
			.filter((e) => e.role === "trust-anchor")
			.map((e) => {
				const jwks = byId.get(e.id);
				if (!jwks) throw new Error(`Missing public pin for ${e.id}`);
				return anchorRow(name, lessons[name].title, e.id, jwks);
			}),
	)
	.join("");
let pinInstructions =
	"These keys come from the working copy. No committed pin reference is available for this build.";
if (revision) {
	if (!/^[a-f0-9]{40}$/.test(revision))
		throw new Error("Expected a full Git commit for the anchor pins");
	const committed = execFileSync("git", ["show", `${revision}:${pinPath}`], {
		cwd: root,
		encoding: "utf8",
	});
	if (committed !== publicPins)
		throw new Error("The public pins differ from their referenced commit");
	pinInstructions = `Pin revision <a href="https://github.com/Dahkenangnon/oidfed/blob/${revision}/${pinPath}"><code>${revision}</code></a>. Open the file at this commit to verify the public key set for your anchor.`;
}
await mkdir(join(out, "anchor-pins"), { recursive: true });
await writeFile(
	join(out, "anchor-pins", "index.html"),
	page(
		"Public anchor keys",
		`<h1>Public anchor keys</h1>
		<p>In Explorer Settings, select the Trust Anchor by its exact Entity ID. Expand its JWKS below and paste the complete key set into the public keys field.</p>
		<p id="pin-source">${pinInstructions}</p>
		<table class="pin-table" aria-label="Public Trust Anchor keys"><thead><tr><th scope="col">Scenario</th><th scope="col">Trust Anchor Entity ID</th><th scope="col">Key ID and public JWKS</th></tr></thead><tbody id="anchor-rows">${rows}</tbody></table>`,
	),
);
const featured = deployment.find(({ name }) => name === "single-anchor");
if (!featured) throw new Error("Missing single-anchor scenario");
const intro =
	"Follow six live federations from their TypeScript examples to a sign-in, a validated trust chain, or a request refused by policy.";
await writeFile(
	join(out, "index.html"),
	page(
		"Demo federations",
		`<section class="hero"><div><h1>Explore OpenID Federation <span>in action</span></h1><p>${intro}</p><div class="actions"><a href="/single-anchor/">Try a single anchor <span aria-hidden="true">→</span></a><a href="#scenarios">Browse scenarios</a>${guideAction}</div></div><figure>${membershipDiagram(featured.topology)}<figcaption>Single-anchor federation · Select a participant to inspect it.</figcaption></figure></section><section id="scenarios"><h2>Federation scenarios</h2><table aria-label="Federation scenarios"><thead><tr><th scope="col">Scenario</th><th scope="col">What to try</th></tr></thead><tbody>${deployment.map(({ name }) => `<tr><th scope="row"><a href="/${name}/">${escapeHtml(lessons[name].title)}</a></th><td>${escapeHtml(lessons[name].result)}</td></tr>`).join("")}</tbody></table></section>`,
		intro,
		{
			landing: true,
			entity: featured.topology.entities.find((entity) => entity.protocolRole === "op")?.id,
		},
	),
);
for (const { name, topology, logins } of deployment) {
	const dir = join(out, name);
	await mkdir(dir, { recursive: true });
	const lesson = lessons[name];
	const diagram = membershipDiagram(topology);
	const leaf = topology.entities.find((e) => e.protocolRole === "op");
	const anchor = topology.entities.find((e) => e.role === "trust-anchor");
	if (!leaf || !anchor) throw new Error("Scenario needs an OP and anchor for the CLI example");
	const firstRp = [...logins.keys()][0];
	const cli = `oidfed chain ${leaf.id} --trust-anchor ${anchor.id}`;
	const check =
		name === "cross-federation" && firstRp
			? '<p><a href="' +
				escapeHtml(firstRp) +
				'/check-cross-federation">Check RP-X against OP-Y</a> returns HTTP 403 because RP-X has no valid path to that provider.</p>'
			: name === "single-anchor"
				? "<p>This scenario advertises Trust Mark endpoints. No marks have been issued, so the list is empty.</p>"
				: "";
	const participants = topology.entities
		.map((entity) => {
			const role =
				entity.protocolRole === "op"
					? "OpenID Provider"
					: entity.protocolRole === "rp"
						? "Relying party"
						: entity.role === "trust-anchor"
							? "Trust Anchor"
							: entity.role === "intermediate"
								? "Intermediate"
								: "Leaf";
			const login = logins.has(entity.id)
				? `<a href="${escapeHtml(entity.id)}/start-login">Start login${entity.loginAnchor ? ` with ${escapeHtml(entity.loginAnchor)}` : ""}</a>`
				: "";
			return `<tr><th scope="row"><code>${escapeHtml(entity.id)}</code></th><td>${role}</td><td><div class="row-links"><a href="${explore}/chain?entity=${encodeURIComponent(entity.id)}">Explore chain</a>${login}</div></td></tr>`;
		})
		.join("");
	const resources = `<div class="resources">
		<h2>Run locally</h2>${commandBlock(`pnpm --filter @oidfed/federation-examples start -- ${name}`, "Copy pnpm command")}
		<h2>Try with the CLI</h2>${commandBlock(cli, "Copy CLI command")}
		<script type="module" src="/copy-command.js"></script>
	</div>`;
	const checks =
		name === "policy-operators" && firstRp
			? `<p><a href="${escapeHtml(firstRp)}/start-login/profile">Sign in with profile</a> · <a href="${escapeHtml(anchor.id)}/federation_fetch?sub=${encodeURIComponent(topology.entities.find((e) => e.role === "intermediate")?.id ?? "")}">Read the anchor’s signed statement</a></p>`
			: check;

	await writeFile(
		join(dir, "index.html"),
		page(
			lesson.title,
			`<a href="/">All scenarios</a><h1>${escapeHtml(lesson.title)}</h1><p>${escapeHtml(lesson.result)}</p>
			<h2 id="participants">Live participants</h2><table aria-labelledby="participants"><thead><tr><th scope="col">Entity ID</th><th scope="col">Role</th><th scope="col">Actions</th></tr></thead><tbody>${participants}</tbody></table>${checks}
			<div class="scenario-tools"><section><h2>Membership diagram</h2><figure>${diagram}<figcaption>Each arrow points to the participant’s immediate superior.</figcaption></figure></section>${resources}</div>`,
			lesson.result,
			{ entity: leaf.id },
		),
	);
}
await writeFile(
	join(out, "robots.txt"),
	"User-agent: *\nAllow: /\nSitemap: https://fed.oidfed.com/sitemap.xml\n",
);
await writeFile(
	join(out, "sitemap.xml"),
	'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' +
		["", "guide/", "anchor-pins/", ...deployment.map((d) => `${d.name}/`)]
			.map((path) => `<url><loc>https://fed.oidfed.com/${path}</loc></url>`)
			.join("") +
		"</urlset>",
);
await writeFile(
	join(out, "llms.txt"),
	"# OidFed demo federations\n\n" +
		deployment
			.map(
				(d) =>
					`- [${lessons[d.name].title}](https://fed.oidfed.com/${d.name}/): ${lessons[d.name].result}`,
			)
			.join("\n"),
);
await writeFile(
	join(out, "_headers"),
	"/explorer-settings.json\n  Access-Control-Allow-Origin: *\n  Content-Type: application/json\n",
);
