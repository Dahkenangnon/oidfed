import { z } from "zod";

const snapshotSchema = z.object({
	jwt: z.string(),
	usableUntil: z.number(),
});

const versionSchema = z.object({
	issuedAt: z.number(),
	fingerprint: z.string().regex(/^[0-9a-f]{64}$/u),
	retainUntil: z.number(),
	conflict: z.boolean(),
});

const cacheEntrySchema = z.object({ version: versionSchema, snapshot: z.unknown().optional() });

export interface AttestationStatusCacheEntry {
	readonly version: z.infer<typeof versionSchema>;
	readonly snapshot?: z.infer<typeof snapshotSchema>;
}

export interface AttestationStatusCache {
	get(key: string, signal: AbortSignal): Promise<unknown>;
	/**
	 * Run select against the current entry with serializable semantics, including when there
	 * is no write. Retry select on a conflict. Return its result only after committing.
	 * Reject if cancelled or if the absolute NumericDate deadline has passed at commit.
	 * Retain the record through version.retainUntil and expire the optional snapshot at
	 * snapshot.usableUntil. A missing next value leaves the entry unchanged.
	 */
	transact<T>(
		key: string,
		options: { readonly signal: AbortSignal; readonly deadline: number },
		select: (current: unknown) => {
			readonly result: T;
			readonly next?: AttestationStatusCacheEntry;
		},
	): Promise<T>;
}

export function readStatusCache(
	value: unknown,
	now: number,
): AttestationStatusCacheEntry | "corrupt" | undefined {
	if (value === undefined) return undefined;
	const record = cacheEntrySchema.safeParse(value);
	if (!record.success) return "corrupt";
	const { version } = record.data;
	if (version.retainUntil <= now) return undefined;
	const snapshot = snapshotSchema.safeParse(record.data.snapshot);
	return {
		version,
		...(snapshot.success &&
		snapshot.data.usableUntil > now &&
		snapshot.data.usableUntil <= version.retainUntil
			? { snapshot: snapshot.data }
			: {}),
	};
}

type OrderingResult = "current" | "list_rollback" | "cache_conflict" | "ordering_unavailable";
type OrderedUpdate = {
	readonly result: OrderingResult;
	readonly next?: AttestationStatusCacheEntry;
};

export function orderStatusList(
	current: unknown,
	candidate: AttestationStatusCacheEntry,
	now: number,
): OrderedUpdate {
	const previous = readStatusCache(current, now);
	if (previous === "corrupt") return { result: "ordering_unavailable" };
	if (!previous || previous.version.issuedAt < candidate.version.issuedAt)
		return { result: "current", next: candidate };
	if (previous.version.issuedAt > candidate.version.issuedAt) return { result: "list_rollback" };
	if (previous.version.conflict) return { result: "cache_conflict" };
	const version = {
		...candidate.version,
		retainUntil: Math.max(candidate.version.retainUntil, previous.version.retainUntil),
	};
	if (previous.version.fingerprint !== version.fingerprint) {
		return { result: "cache_conflict", next: { version: { ...version, conflict: true } } };
	}
	return { result: "current", next: { ...candidate, version } };
}
