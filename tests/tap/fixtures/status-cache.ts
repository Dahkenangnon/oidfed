import type {
	AttestationStatusCache,
	AttestationStatusCacheEntry,
} from "../../../packages/wallet/src/index.js";

export function atomicCache(clock = { now: () => 100 }) {
	const entries = new Map<string, AttestationStatusCacheEntry>();
	let beforeCommit: (() => Promise<void>) | undefined;
	let retries = 0;
	const store: AttestationStatusCache = {
		async get(key) {
			return entries.get(key);
		},
		async transact(key, { signal, deadline }, select) {
			for (;;) {
				signal.throwIfAborted();
				const previous = entries.get(key);
				const selected = select(previous);
				await beforeCommit?.();
				signal.throwIfAborted();
				if (clock.now() >= deadline) throw new Error("Commit expired");
				if (entries.get(key) !== previous) {
					retries++;
					continue;
				}
				if (selected.next) entries.set(key, selected.next);
				return selected.result;
			}
		},
	};
	return {
		entries,
		store,
		retries: () => retries,
		onCommit: (hook: typeof beforeCommit) => {
			beforeCommit = hook;
		},
	};
}
