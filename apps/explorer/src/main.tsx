/** Mount the Explorer React application in the browser. */

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./app";
import { ErrorBoundary } from "./components/error-boundary";
import { initializeLookupMode } from "./lib/lookup-mode";
import "./index.css";
import { migrateBookmark } from "./lib/navigation";

const bookmark = migrateBookmark(location.hash);
if (bookmark) history.replaceState(null, "", bookmark);

window.addEventListener("hashchange", () => {
	const path = migrateBookmark(location.hash);
	if (path) {
		history.replaceState(history.state, "", path);
		window.dispatchEvent(new PopStateEvent("popstate"));
	}
});

const root = document.getElementById("root");
if (!root) {
	throw new Error("Root element not found");
}

void initializeLookupMode().then(() => {
	createRoot(root).render(
		<StrictMode>
			<ErrorBoundary>
				<App />
			</ErrorBoundary>
		</StrictMode>,
	);
});
