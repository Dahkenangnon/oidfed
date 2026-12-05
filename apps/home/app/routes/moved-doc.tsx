import { useEffect } from "react";
import { type LoaderFunctionArgs, useLoaderData } from "react-router";
import { bookmarkTargets, movedPages } from "../lib/api-bookmarks.server";
import { documentation } from "../lib/docs.server";
import { buildMeta } from "../lib/seo";

export function loader({ request }: LoaderFunctionArgs) {
	// Static hosts serve React Router data requests alongside the HTML index.
	const path = new URL(request.url).pathname.replace(/(?:\.data|\/)+$/, "");
	const destination = movedPages.get(path);
	if (!destination) throw new Response(null, { status: 404 });
	return { destination, fragments: bookmarkTargets(path, documentation, "../../docs") };
}

export function meta({ loaderData }: { loaderData?: Awaited<ReturnType<typeof loader>> }) {
	return buildMeta({
		title: "Documentation moved",
		description:
			"Follow this bookmark to the current OidFed API reference or the feature guide for this workflow.",
		path: loaderData?.destination ?? "/docs/api",
		noindex: true,
	});
}

/** Fragments stay in the browser, so resolve them after hydration on static hosts. */
export default function MovedDocument() {
	const { destination, fragments } = useLoaderData<typeof loader>();
	useEffect(() => {
		const hash = window.location.hash.slice(1);
		const target = Object.hasOwn(fragments, hash) ? fragments[hash] : undefined;
		window.location.replace(target ?? destination + window.location.search + window.location.hash);
	}, [destination, fragments]);
	return (
		<main className="mx-auto max-w-3xl p-8">
			<a className="site-link" href={destination}>
				Continue to the current documentation
			</a>
		</main>
	);
}
