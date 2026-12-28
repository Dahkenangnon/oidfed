import type { Config } from "@react-router/dev/config";
import { movedPages } from "./app/lib/api-bookmarks.server";

export default {
	ssr: false,
	async prerender() {
		const { prerenderedPages } = await import("./app/lib/docs.server");
		return [...prerenderedPages, ...movedPages.keys(), "/sitemap.xml", "/docs-search.json"];
	},
} satisfies Config;
