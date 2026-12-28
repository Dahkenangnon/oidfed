import { DOMAIN } from "./seo";

export const REPOSITORY = "https://github.com/Dahkenangnon/oidfed";
export const DOCS = "/docs";
export const LEARN = "https://learn.oidfed.com";
export const EXPLORER = "https://explore.oidfed.com";
export const FEDERATIONS = "https://fed.oidfed.com";

/** Open off-site HTTPS destinations separately, including other OidFed apps. */
export function externalLinkProps(href: string) {
	if (!/^(?:https:)?\/\//i.test(href)) return {};
	if (!URL.canParse(href, DOMAIN)) return {};
	const url = new URL(href, DOMAIN);
	return url.protocol === "https:" && url.origin !== DOMAIN
		? { target: "_blank", rel: "noopener noreferrer" } as const
		: {};
}
