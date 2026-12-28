/** Serve the static documentation search index independently of article pages. */
import { documentationSearchIndex } from "../lib/docs.server";

export function loader() {
	return Response.json(documentationSearchIndex());
}
