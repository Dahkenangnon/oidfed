/** Keep share metadata scoped to the tool when navigating between static route entries. */
import { useEffect } from "react";
import pages from "@/lib/pages.json";
export function useRouteMetadata(pathname: string) {
	useEffect(() => {
		const clean = pathname.replace(/\/$/, "") || "/";
		const path = Object.hasOwn(pages, clean)
			? clean
			: /^\/(entity|chain)\//.exec(clean)?.[0]?.slice(0, -1);
		const entry = pages[path as keyof typeof pages];
		if (!entry || !path) return;
		const [name, description] = entry;
		if (!name || !description) return;
		const title = path === "/" ? name : `${name} — OidFed Explorer`;
		document.title = title;
		const url = `https://explore.oidfed.com${path}`;
		document.querySelector('link[rel="canonical"]')?.setAttribute("href", url);
		const image =
			"https://explore.oidfed.com/social/" +
			(path.slice(1).replaceAll("/", "-") || "home") +
			".png";
		for (const [key, content] of Object.entries({
			"og:title": title,
			"og:description": description,
			"og:image:alt": title,
			"og:url": url,
			"og:image": image,
			"twitter:title": title,
			"twitter:description": description,
			"twitter:image": image,
			description,
		})) {
			document
				.querySelector(`meta[${key.startsWith("og:") ? "property" : "name"}="${key}"]`)
				?.setAttribute("content", content);
		}
	}, [pathname]);
}
