/** Read Core results and select an independently configured anchor for a trust decision. */
import { JWKSetSchema, type Result, validateEntityId } from "@oidfed/core";
import type { Settings } from "./settings";
export function requireResult<T>(result: Result<T>): T {
	if (!result.ok) throw new Error(result.error.description);
	return result.value;
}
export function anchorPin(settings: Settings, id: string) {
	const pin = JWKSetSchema.safeParse(
		settings.trustAnchors.find((anchor) => anchor.entityId === id)?.jwks,
	);
	if (!pin.success || !pin.data.keys.length)
		throw new Error("Configure public Federation Entity Keys for this Trust Anchor in Settings.");
	return new Map([[requireResult(validateEntityId(id)), { jwks: pin.data }]]);
}
