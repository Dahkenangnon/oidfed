/** Validate imported trust decisions and describe changes using public key fingerprints. */
import { jwkThumbprint, validateEntityId } from "@oidfed/core";
import { engine } from "@/lib/crypto";
import { blockedPin, parsePublicKeys, type Settings, SettingsSchema } from "@/lib/settings";

export { parsePublicKeys } from "@/lib/settings";

export function parseImportedSettings(value: unknown): Settings {
	const bundle = value && typeof value === "object" && "entityId" in value && "jwks" in value;
	const settings = SettingsSchema.parse(bundle ? { trustAnchors: [value] } : value);
	const seen = new Set<string>();
	for (const anchor of settings.trustAnchors) {
		if (!validateEntityId(anchor.entityId).ok || seen.has(anchor.entityId))
			throw new Error("Invalid or duplicate anchor Entity ID");
		seen.add(anchor.entityId);
		if (anchor.jwks !== undefined) anchor.jwks = parsePublicKeys(anchor.jwks);
	}
	return settings;
}

export async function pinDescription(value: unknown) {
	if (value === blockedPin) return blockedPin;
	if (value === undefined) return "HTTPS discovery (no pin)";
	const keys = parsePublicKeys(value).keys;
	return (
		await Promise.all(
			keys.map(
				async (key) =>
					`${key.kid ?? "Unnamed key"} · ${await jwkThumbprint(key, engine)} · ${[key.alg, key.use, ...(key.key_ops ?? [])].filter(Boolean).join(" ")}`,
			),
		)
	)
		.sort()
		.join("\n");
}

export async function anchorChanges(
	before: Settings["trustAnchors"],
	after: Settings["trustAnchors"],
) {
	const changes: string[] = [];
	for (const id of new Set([...before, ...after].map((a) => a.entityId))) {
		const old = before.find((a) => a.entityId === id),
			next = after.find((a) => a.entityId === id);
		const from = old ? await pinDescription(old.jwks) : "Absent";
		const to = next ? await pinDescription(next.jwks) : "Remove anchor";
		if (from !== to) changes.push(`${id}\nCurrent: ${from}\nProposed: ${to}`);
	}
	return changes;
}

export async function confirmPins(
	before: Settings["trustAnchors"],
	after: Settings["trustAnchors"],
) {
	const changes = await anchorChanges(before, after);
	return (
		!changes.length ||
		window.confirm(
			"Confirm anchor changes. Compare fingerprints with your independent source.\n\n" +
				changes.join("\n\n"),
		)
	);
}
