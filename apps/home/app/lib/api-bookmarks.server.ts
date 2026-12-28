import { readFileSync } from "node:fs";
import { join } from "node:path";
import overrides from "./api-bookmark-exceptions.json";

// Retired topic URLs. The current module index is the fallback for an unknown fragment.
const topics: Record<string, string> = {
	authority: "hosts storage",
	core: "authentication chains collection constants contracts endpoints keys marks policy schemas statements storage",
	leaf: "hosts",
	oidc: "registration roles schemas",
	wallet: "wallet",
};
export const movedPages = new Map<string, string>([
	["/home2", "/"],
	["/trust-journal", "/ecosystem"],
	["/docs/features", "/docs"],
]);
for (const [oldGuide, guide] of Object.entries({
	"10.1.localized-metadata": "10.localized-information",
	"6.8.trust-mark-retrieval": "6.5.trust-mark-publication",
	"9.2.subordinate-revocation": "9.1.subordinate-updates",
	"13.1.subordinate-events": "13.subordinate-events",
	"15.4.request-objects": "15.2.oidc-automatic-registration",
	"8.3.chain-selection": "8.1.chain-discovery",
})) {
	movedPages.set("/docs/features/" + oldGuide, "/docs/features/" + guide);
}
for (const [pkg, names] of Object.entries(topics)) {
	for (const topic of names.split(" "))
		movedPages.set(`/docs/api/${pkg}/${topic}`, `/docs/api/${pkg}`);
}
for (const pkg of [...Object.keys(topics), "crypto"]) {
	movedPages.set(`/docs/api/${pkg}/reference`, `/docs/api/${pkg}`);
}
for (const [old, guide] of Object.entries({
	"crypto/adapters": "11.8.crypto-adapters",
	"crypto/migration": "11.9.migration-v3",
	"migration-v3": "11.9.migration-v3",
	"react-native": "11.10.react-native",
}))
	movedPages.set("/docs/api/" + old, "/docs/features/" + guide);

type Fragments = Record<string, string>;
const exceptions: Record<string, Fragments> = overrides;
export function movedFragments(path: string): Fragments {
	return exceptions[path] ?? {};
}

const packageFragments = new Map<string, Fragments>();

/** Reconstruct old Symbol#member bookmarks from the generated pages. Only ambiguous old names need overrides. */
export function bookmarkTargets(path: string, docs: Map<string, string>, root: string): Fragments {
	const match = /^\/docs\/api\/(\w+)\/(\w+)$/.exec(path);
	const [, pkg, topic] = match ?? [];
	if (!pkg || !topic || !topics[pkg]?.split(" ").includes(topic)) return movedFragments(path);
	let result = packageFragments.get(pkg);
	if (!result) {
		result = {};
		for (const [url, file] of docs) {
			if (!url.startsWith(`/docs/api/${pkg}/reference/`)) continue;
			const name = url.slice(url.lastIndexOf("/") + 1).toLowerCase();
			result[name] = url;
			if (!url.includes("/classes/")) continue;
			const headings = readFileSync(join(root, file), "utf8").matchAll(/^### (\w+)(?:\(\))?$/gm);
			const seen = new Set<string>();
			for (const [, method] of headings) {
				if (!method) continue;
				const id = method.toLowerCase();
				result[name + id] ??= url + "#" + id;
				if (seen.has(id)) result[name + id + "-1"] = url + "#" + id + "-1";
				seen.add(id);
			}
		}
		packageFragments.set(pkg, result);
	}
	return { ...result, ...movedFragments(path) };
}
