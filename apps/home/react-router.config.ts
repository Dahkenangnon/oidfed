import type { Config } from "@react-router/dev/config";
import { movedPages } from "./app/lib/api-bookmarks.server";
import { prerenderedPages } from "./app/lib/docs.server";

export default {
	ssr: false,
	prerender: [...prerenderedPages, ...movedPages.keys(), "/sitemap.xml"],
} satisfies Config;
