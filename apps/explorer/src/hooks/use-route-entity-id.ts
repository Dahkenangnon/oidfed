/** Recover the exact Entity ID from its encoded hash-route segment, including literal percent escapes. */

import { useLocation } from "react-router";

export function useRouteEntityId() {
	const { pathname } = useLocation();
	const segment = pathname.split("/")[2];
	if (!segment) return undefined;
	try {
		return decodeURIComponent(segment);
	} catch {
		return segment;
	}
}
