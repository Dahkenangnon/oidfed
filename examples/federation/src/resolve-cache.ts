/** Prime the public resolver cache for the advertised demo subjects before serving traffic. */
import type { PrimeAnonymousResolveInput } from "@oidfed/core";

export const resolveCacheSeconds = 600;
export type ResolveLesson = {
	resolver: string;
	selector: PrimeAnonymousResolveInput;
	prime(input: PrimeAnonymousResolveInput): Promise<void>;
};

/** Finish the pass even when one selector fails. Return only selectors that need a retry. */
export async function warmResolve(lessons: ResolveLesson[]) {
	const failed: ResolveLesson[] = [];
	for (const lesson of lessons) {
		try {
			await lesson.prime(lesson.selector);
		} catch (error) {
			const reason = error instanceof Error ? error.message : "Resolver unavailable";
			console.error(
				"Resolve warm-up",
				lesson.resolver,
				lesson.selector.subject,
				lesson.selector.trustAnchor,
				lesson.selector.entityTypes,
				reason,
			);
			failed.push(lesson);
		}
	}
	return failed;
}
