import { index, layout, type RouteConfig, route } from "@react-router/dev/routes";

import { movedPages } from "./lib/api-bookmarks.server";

export default [
	route("docs-search.json", "routes/docs-search-index.ts"),
	route("sitemap.xml", "routes/sitemap.ts"),
	layout("routes/layout.tsx", [
		index("routes/home.tsx"),
		...Array.from(movedPages.keys(), (path) =>
			route(path.slice(1), "routes/moved-doc.tsx", {
				id: "moved:" + path.slice(1).replaceAll("/", "-"),
			}),
		),
		route("docs/*", "routes/docs.tsx"),
		layout("routes/resources.tsx", [
			route("ecosystem", "routes/ecosystem.tsx"),
			route("about", "routes/about.tsx"),
		]),
		route("*", "routes/not-found.tsx"),
	]),
] satisfies RouteConfig;
