import { readdirSync, readFileSync } from "node:fs";
import { join, posix, relative, resolve, sep } from "node:path";
import GithubSlugger from "github-slugger";
import MarkdownIt, { type Token } from "markdown-it";
import type { DecorationItem } from "shiki/core";
import { highlightCode } from "./highlight.server";
import type { SearchEntry } from "./docs-search";
import { DOCS, externalLinkProps, REPOSITORY } from "./links";

const docsRoot = resolve("../../docs");

function pathFor(source: string) {
	const virtual = source.replace(/^\.api-reference\/(?:@oidfed\/)?/, "api/").replace(
		/^(api\/[^/]+)\/(?!README\.md$)(.+)/, "$1/reference/$2",
	);
	const page = virtual.replace(/(^|\/)README\.md$/, "").replace(/\.(md|ts)$/, "");
	return page ? `${DOCS}/${page.replace(/\/$/, "")}` : DOCS;
}

// Routes only resolve to files enumerated from the documentation tree.
export const documentation = new Map(
	readdirSync(docsRoot, { recursive: true, withFileTypes: true })
		.filter((entry) => entry.isFile() && /\.(md|ts)$/.test(entry.name))
		.map((entry) => relative(docsRoot, join(entry.parentPath, entry.name)).split(sep).join("/"))
		.sort()
		.filter((source) => !source.startsWith("api/"))
		.map((source) => [pathFor(source), source]),
);
export const prerenderedPages = [
	"/",
	"/ecosystem",
	"/about",
	...documentation.keys(),
];

const sources = new Map(Array.from(documentation, ([path, source]) => [source, path]));
const markdown = new MarkdownIt({
	html: true,
	highlight: (code, language) => highlightCode(code, language),
});
const escape = markdown.utils.escapeHtml;

/** Highlight a complete TypeDoc declaration while keeping each referenced type navigable. */
markdown.renderer.rules.api_signature = (tokens, index) => {
	let code = "";
	let linkStart = 0;
	let href = "";
	const links: DecorationItem[] = [];
	for (const child of tokens[index]?.children ?? []) {
		if (child.type === "link_open") {
			linkStart = code.length;
			href = String(child.attrGet("href") ?? "");
		} else if (child.type === "link_close") {
			if (href && code.length > linkStart) {
				const { target, rel } = externalLinkProps(href);
				links.push({
					start: linkStart,
					end: code.length,
					tagName: "a",
					properties: target && rel ? { href, target, rel: rel.split(" ") } : { href },
					alwaysWrap: true,
				});
			}
		} else {
			code += child.content;
		}
	}
	return highlightCode(code, "typescript", "TypeScript declaration", links) + "\n";
};

// TypeDoc emits quoted declarations with a bold name, optional modifiers, or an index signature.
const declarationStart = /^(?:(?:`[^`]+` )*\*\*.+?\*\*(?:\(|:| = |\\<)|\\\[)/;

function markApiSignatures(tokens: Token[]) {
	for (let i = 0; i < tokens.length; i++) {
		const inline = tokens[i + 2];
		if (
			tokens[i]?.type === "blockquote_open" &&
			tokens[i + 1]?.type === "paragraph_open" &&
			inline?.type === "inline" &&
			declarationStart.test(inline.content) &&
			tokens[i + 3]?.type === "paragraph_close" &&
			tokens[i + 4]?.type === "blockquote_close"
		) {
			inline.type = "api_signature";
			tokens.splice(i, 5, inline);
		}
	}
}

const renderFence = markdown.renderer.rules.fence;
markdown.renderer.rules.fence = (...args) => {
	const [tokens, index] = args;
	const token = tokens[index];
	if (!token || !/^mermaid(?:\s|$)/.test(token.info.trim())) {
		return renderFence?.(...args) ?? "";
	}
	return `<figure class="docs-diagram" data-mermaid><div data-diagram-output></div><details open><summary>Diagram source</summary>${highlightCode(token.content, "mermaid")}</details></figure>\n`;
};

function navigationTitle(source: string) {
	const firstLine = readFileSync(join(docsRoot, source), "utf8").split(/\r?\n/, 1)[0] ?? "";
	return firstLine.replace(/^#\s+/, "").trim();
}

function featureGuideTopics() {
	const guides = [...documentation].flatMap(([path, source]) => {
		const match = /^features\/(\d+)\.(?:(\d+)\.)?[^/]+\.md$/.exec(source);
		if (!match) return [];
		return [
			{
				path,
				label: navigationTitle(source),
				topic: Number(match[1]),
				order: Number(match[2] ?? 0),
			},
		];
	});
	guides.sort((a, b) => a.topic - b.topic || a.order - b.order);
	return guides
		.filter(({ order }) => order === 0)
		.map(({ label, path, topic }) => ({
			label,
			path,
			guides: guides
				.filter((guide) => guide.topic === topic && guide.order > 0)
				.map(({ label, path }) => ({ label, path })),
		}));
}

export const guideCatalog = featureGuideTopics();

export const packagePages = [...documentation].flatMap(([path, source]) =>
	/^\.api-reference\/@oidfed\/[^/]+(?:\/(?:web|jose))?\/README\.md$/.test(source)
		? [{ path, label: navigationTitle(source) }]
		: [],
);

function resolveLink(href: string, source: string) {
	if (href.startsWith("https://oidfed.com/docs/")) return href.slice("https://oidfed.com".length);
	if (!href || href.startsWith("#") || /^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith("//")) {
		return href;
	}
	const path = href.split(/[?#]/, 1)[0];
	if (!path || path.startsWith("/")) return href;

	let decoded: string;
	try {
		decoded = decodeURI(path);
	} catch {
		return href;
	}
	const local = posix.join(posix.dirname(source), decoded);
	const suffix = href.slice(path.length);
	const route = sources.get(local) ?? sources.get(posix.join(local, "README.md"));
	if (route) return route + suffix;

	const repoPath = posix.join("docs", local).split("/").map(encodeURIComponent).join("/");
	return `${REPOSITORY}/blob/main/${repoPath}${suffix}`;
}

export function renderDocumentation(path: string) {
	const source = documentation.get(path);
	if (!source) return undefined;

	const contents = readFileSync(join(docsRoot, source), "utf8");
	const page = renderMarkdown(source, contents);
	if (source.startsWith(".api-reference/")) {
		// Only the page's first source identifies its declaration. Later sources may be inherited.
		const location = contents.match(/^Defined in: (.+)$/m)?.[1];
		return { ...page, edit: location?.match(/^\[.*?\]\((https:\/\/github\.com\/[^)]+)\)$/)?.[1] };
	}
	return page;
}

/** Parse a page and assign the same heading IDs for rendering and link checks. */
export function parseDocumentationMarkdown(source: string, contents: string) {
	const slugger = new GithubSlugger();
	const snippet = source.endsWith(".ts");
	const intro = source === "examples/software-crypto.ts"
		? "Copy this helper into your project to generate temporary keys and build a Web Crypto keyring for the examples. For deployment, use [persistent key custody](../features/11.7.crypto.md).\n\n"
		: "";
	const tokens = markdown.parse(
		snippet ? `# ${posix.basename(source)}\n\n${intro}\`\`\`ts\n${contents}\n\`\`\`\n` : contents,
		{},
	);
	const headings = tokens.flatMap((token, index) => {
		const inline = tokens[index + 1];
		if (token.type !== "heading_open" || inline?.type !== "inline") return [];
		const label =
			inline.children
				?.map(({ content }) => content)
				.join("")
				.trim() || inline.content;
		const id = slugger.slug(label);
		token.attrSet("id", id);
		return [{ label, id, level: Number(token.tag.slice(1)) }];
	});
	return { tokens, headings };
}

export function renderMarkdown(source: string, contents: string) {
	const { tokens, headings } = parseDocumentationMarkdown(source, contents);
	let description: string | undefined;

	for (const [i, token] of tokens.entries()) {
		const inline = tokens[i + 1];
		if (
			!description &&
			token.type === "paragraph_open" &&
			inline?.type === "inline" &&
			!inline.content.startsWith("[")
		) {
			const paragraph = inline.children
				?.map(({ content }) => content)
				.join("")
				.replace(/\s+/g, " ")
				.trim();
			if (paragraph) {
				description =
					paragraph.length > 158 ? `${paragraph.slice(0, 155).replace(/\s+\S*$/, "")}…` : paragraph;
			}
		}
		for (const child of token.children ?? []) {
			const attr = child.type === "link_open" ? "href" : child.type === "image" ? "src" : null;
			const href = attr && child.attrGet(attr);
			if (attr && typeof href === "string" && href) {
				const resolved = resolveLink(href, source);
				child.attrSet(attr, resolved);
				if (attr === "href") {
					const { target, rel } = externalLinkProps(resolved);
					if (target && rel) {
						child.attrSet("target", target);
						child.attrSet("rel", rel);
					}
				}
			}
		}
	}

	if (source.startsWith(".api-reference/")) markApiSignatures(tokens);
	return {
		title: headings.findLast(({ level }) => level === 1)?.label ?? "Documentation",
		description:
			description ??
			"OpenID Federation guides and public JavaScript and TypeScript API reference for OidFed.",
		headings: headings.filter(({ level }) => level === 2 || level === 3),
		edit: `${REPOSITORY}/edit/main/docs/${source}`,
		html: markdown.renderer.render(tokens, markdown.options, {}),
	};
}

// Preserve the docs' collapsible sections; everything else authored as HTML is escaped.
markdown.renderer.rules.html_inline = (tokens, index) => escape(tokens[index]?.content ?? "");
markdown.renderer.rules.html_block = (tokens, index) => {
	const content = tokens[index]?.content.trim() ?? "";
	if (content.startsWith("<!--") && content.endsWith("-->")) return "";
	const summary = /^<details>\s*<summary>([^<>]*)<\/summary>$/.exec(content)?.[1];
	if (summary !== undefined) return `<details><summary>${escape(summary)}</summary>\n`;
	if (content === "</details>") return "</details>\n";
	return `<p>${escape(content)}</p>\n`;
};

/** Index rendered heading targets and visible prose without loading the syntax highlighter per page. */
export function documentationSearchIndex() {
	const entries: SearchEntry[] = [];
	for (const [path, source] of documentation) {
		const { tokens, headings } = parseDocumentationMarkdown(source, readFileSync(join(docsRoot, source), "utf8"));
		const title = headings.findLast(({ level }) => level === 1)?.label ?? path;
		let current: SearchEntry = { path, title, heading: "", text: "" };
		entries.push(current);
		for (const [index, token] of tokens.entries()) {
			if (token.type === "heading_open" && token.tag !== "h1") {
				current = { path: path + "#" + token.attrGet("id"), title,
					heading: tokens[index + 1]?.children?.map(({ content }) => content).join("") ?? "", text: "" };
				entries.push(current);
			} else if (token.type === "inline" && tokens[index - 1]?.type !== "heading_open") {
				current.text += " " + (token.children ?? []).map(({ content }) => content).join("");
			}
		}
	}
	return entries;
}
