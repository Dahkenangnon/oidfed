/** Choose the public lookup transport before discovery and persist explicit visitor choices. */

import { useSyncExternalStore } from "react";
import { relayPath } from "./public-operations";

export type LookupMode = "browser" | "relay";
export const modeLabels = { browser: "Browser only", relay: "Server-side relay" } as const;
const storageKey = "oidfed-explorer-lookup-mode";
const listeners = new Set<() => void>();
let mode: LookupMode = "browser";
let controller = new AbortController();

export function getLookupMode() {
	return mode;
}

export function lookupModeSignal() {
	return controller.signal;
}

export function setLookupMode(next: LookupMode) {
	try {
		localStorage.setItem(storageKey, next);
	} catch {
		// Keep the choice for this page when storage is unavailable.
	}
	if (next === mode) return;
	mode = next;
	controller.abort();
	controller = new AbortController();
	for (const listener of listeners) listener();
}

export function subscribeLookupMode(listener: () => void) {
	listeners.add(listener);
	return () => {
		listeners.delete(listener);
	};
}

export function useLookupMode() {
	return useSyncExternalStore(subscribeLookupMode, getLookupMode);
}

export async function initializeLookupMode() {
	try {
		const saved = localStorage.getItem(storageKey);
		if (saved === "browser" || saved === "relay") {
			mode = saved;
			return;
		}
	} catch {
		// Detect the deployment when there is no readable preference.
	}
	try {
		const response = await fetch(relayPath, {
			method: "HEAD",
			credentials: "omit",
			cache: "no-store",
			redirect: "error",
			signal: AbortSignal.timeout(2000),
		});
		mode =
			response.status === 204 && response.headers.get("X-OidFed-Relay") === "1"
				? "relay"
				: "browser";
	} catch {
		mode = "browser";
	}
}
