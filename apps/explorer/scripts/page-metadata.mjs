/** Emit crawler-readable tool pages with stable public URLs and their own share images. */
import { access, mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import pages from "../src/lib/pages.json" with { type: "json" };

const origin = "https://explore.oidfed.com";
const template = await readFile("dist/index.html", "utf8");
const escape = (value) => value.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;");
const meta = (attribute, entries) => Object.entries(entries).map(
	([key, value]) => `<meta ${attribute}="${key}" content="${escape(value)}" />`
);

for (const [path, [name, description]] of Object.entries(pages)) {
	const title = path === "/" ? name : `${name} — OidFed Explorer`;
	const url = origin + path;
	const imagePath = `/social/${path.slice(1).replaceAll("/", "-") || "home"}.png`;
	const image = origin + imagePath;
	await access(join("dist", imagePath));
	const head = [
		`<title>${escape(title)}</title>`,
		`<link rel="canonical" href="${url}" />`,
		...meta("name", { description, "twitter:card": "summary_large_image", "twitter:title": title, "twitter:description": description, "twitter:image": image }),
		...meta("property", { "og:type": "website", "og:site_name": "OidFed Explorer", "og:url": url, "og:title": title, "og:description": description, "og:image": image, "og:image:width": "1200", "og:image:height": "630", "og:image:alt": title }),
	];
	if (path === "/") {
		const app = { "@context": "https://schema.org", "@type": "SoftwareApplication", name, url, description, applicationCategory: "DeveloperApplication", operatingSystem: "Web", isAccessibleForFree: true };
		head.push(`<script type="application/ld+json">${JSON.stringify(app)}</script>`);
	}
	// Pages and Vite preview resolve /tool to /tool.html, including nested tool names.
	const file = join("dist", path === "/" ? "index.html" : path.slice(1) + ".html");
	await mkdir(dirname(file), { recursive: true });
	await writeFile(file, template.replace(/<title>[^<]*<\/title>/, () => head.join("\n\t\t")));
}

const urls = Object.keys(pages).map(path => `<url><loc>${origin}${path}</loc></url>`);
await writeFile("dist/sitemap.xml", `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join("\n")}\n</urlset>\n`);
