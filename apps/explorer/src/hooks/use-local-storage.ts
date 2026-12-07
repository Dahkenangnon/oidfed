/** Keep React state synchronized with a value in local storage. */

import { useCallback, useState } from "react";

/**
 * A `useState`-like hook backed by localStorage.
 * An explicit initial override takes precedence over localStorage on mount; writes on every `set`.
 *
 * Key convention: `oidfed-explorer-<feature>-<field>`.
 */
export function useLocalStorage<T>(
	key: string,
	initialValue: T,
	override?: T,
): [T, (value: T) => void] {
	const [stored, setStored] = useState<T>(() => {
		if (override !== undefined) return override;
		try {
			const item = localStorage.getItem(key);
			return item !== null ? (JSON.parse(item) as T) : initialValue;
		} catch {
			return initialValue;
		}
	});

	const setValue = useCallback(
		(value: T) => {
			setStored(value);
			try {
				localStorage.setItem(key, JSON.stringify(value));
			} catch {
				// Storage full or blocked — ignore
			}
		},
		[key],
	);

	return [stored, setValue];
}
