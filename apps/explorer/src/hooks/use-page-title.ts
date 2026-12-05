/** Set the document title for the current Explorer page. */

import { useEffect } from "react";

export function usePageTitle(title: string) {
	useEffect(() => {
		document.title = title;
		return () => {
			document.title = "OidFed Explorer";
		};
	}, [title]);
}
