/** Validate, load and persist Explorer settings. */

import { JWKSetSchema } from "@oidfed/core";
import { assertPublicJwk, ML_DSA_ALGORITHMS } from "@oidfed/crypto";
import { z } from "zod";
import { metadataJson } from "./metadata-json";

export const TrustAnchorSchema = z.object({
	entityId: z.string().url(),
	jwks: z.unknown().optional(),
});

export const SettingsSchema = z.object({
	mlDsaAlgorithms: z.array(z.enum(ML_DSA_ALGORITHMS)).max(3).optional(),
	trustAnchors: z.array(TrustAnchorSchema).default([]),
	httpTimeoutMs: z.number().min(1000).max(60000).default(10000),
	maxChainDepth: z.number().min(1).max(50).default(10),
	theme: z.enum(["light", "dark", "system"]).default("system"),
	jsonIndent: z.number().min(1).max(8).default(2),
	expirationWarningDays: z.array(z.number().positive()).default([7, 30, 90]),
});

export type Settings = z.infer<typeof SettingsSchema>;

const STORAGE_KEY = "oidfed-explorer-settings";

export function parsePublicKeys(value: unknown) {
	const input = JWKSetSchema.parse(value);
	if (!input.keys.length) throw new Error("A pin requires public keys.");
	return { keys: input.keys.map((key) => assertPublicJwk(key)) };
}

// Keep a defined, invalid JWKS so every verifier fails closed until the operator repairs it.
export const blockedPin = "Conflicting or invalid saved pin";

function pinIdentity(value: ReturnType<typeof parsePublicKeys>) {
	return JSON.stringify(
		value.keys
			.map((key) =>
				metadataJson({
					...key,
					...(key.key_ops && { key_ops: [...key.key_ops].sort() }),
				}),
			)
			.sort(),
	);
}

function restoreAnchors(entries: Settings["trustAnchors"]): Settings["trustAnchors"] {
	const anchors = new Map<string, Settings["trustAnchors"][number]>();
	for (const { entityId, jwks } of entries) {
		const previous = anchors.get(entityId);
		if (previous && (jwks === undefined || previous.jwks === blockedPin)) continue;
		if (jwks === undefined) {
			anchors.set(entityId, { entityId });
			continue;
		}
		try {
			const pin = parsePublicKeys(jwks);
			const conflict =
				previous?.jwks !== undefined &&
				pinIdentity(parsePublicKeys(previous.jwks)) !== pinIdentity(pin);
			anchors.set(entityId, { entityId, jwks: conflict ? blockedPin : pin });
		} catch {
			anchors.set(entityId, { entityId, jwks: blockedPin });
		}
	}
	return [...anchors.values()];
}

export function loadSettings(): Settings {
	try {
		const raw = localStorage.getItem(STORAGE_KEY);
		if (!raw) {
			return SettingsSchema.parse({});
		}
		const settings = SettingsSchema.parse(JSON.parse(raw));
		return { ...settings, trustAnchors: restoreAnchors(settings.trustAnchors) };
	} catch {
		return SettingsSchema.parse({});
	}
}

export function saveSettings(settings: Settings): void {
	localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
}

const RECENT_KEY = "oidfed-explorer-recent";
const MAX_RECENT = 20;

export interface RecentEntity {
	readonly entityId: string;
	readonly timestamp: number;
}

export function loadRecentEntities(): readonly RecentEntity[] {
	try {
		const raw = localStorage.getItem(RECENT_KEY);
		if (!raw) return [];
		return JSON.parse(raw) as RecentEntity[];
	} catch {
		return [];
	}
}

export function addRecentEntity(entityId: string): void {
	const recent = loadRecentEntities().filter((r) => r.entityId !== entityId);
	const updated = [{ entityId, timestamp: Date.now() }, ...recent].slice(0, MAX_RECENT);
	localStorage.setItem(RECENT_KEY, JSON.stringify(updated));
}
