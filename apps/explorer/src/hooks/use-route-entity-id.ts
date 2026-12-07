/** Read an Entity ID from a tool URL while preserving literal percent escapes. */
import { useLocation } from "react-router";
import { entityFromLocation } from "@/lib/navigation";

export function useRouteEntityId() {
	const { pathname, search } = useLocation();
	return entityFromLocation(pathname, search);
}
