/** Load verified deployment keys or generate isolated, disposable keys for a local lesson. */
import { createPrivateKey, createPublicKey, randomUUID } from "node:crypto";
import { link, open, readFile, unlink } from "node:fs/promises";
import { calculateJwkThumbprint, exportJWK, generateKeyPair, type JWK } from "jose";

type PrivateKey = JWK & { kty: string; kid: string; alg: "ES256" | "RS256" };
/** Federation and protocol bindings for a participant. The primary OP token key is RSA. */
export interface ParticipantKeys {
	federation: PrivateKey;
	protocol?: PrivateKey;
	additionalProtocol?: PrivateKey;
}

/** Produce the same RFC 7638 public fingerprints operators compare in Explorer. */
export async function publicKeyPins(keys: readonly JWK[]) {
	const pins = await Promise.all(
		keys.map(async (key) => {
			if (key.d !== undefined || key.k !== undefined)
				throw new Error("Expected only public key material");
			return { kid: key.kid ?? "", jwkThumbprint: await calculateJwkThumbprint(key) };
		}),
	);
	return pins.sort((a, b) => a.kid.localeCompare(b.kid));
}

async function generate(alg: PrivateKey["alg"]): Promise<PrivateKey> {
	const pair = await generateKeyPair(alg, { extractable: true });
	const key = await exportJWK(pair.privateKey);
	if (!key.kty) throw new Error("Generated key lacks a key type");
	return {
		...key,
		kty: key.kty,
		alg,
		kid: await calculateJwkThumbprint(await exportJWK(pair.publicKey)),
	};
}

/** Create separate signing keys for a disposable local participant. */
export async function disposableKeys(role: "op" | "rp" | undefined): Promise<ParticipantKeys> {
	return {
		federation: await generate("ES256"),
		...(role ? { protocol: await generate(role === "op" ? "RS256" : "ES256") } : {}),
		...(role === "op" ? { additionalProtocol: await generate("ES256") } : {}),
	};
}

type Participant = { id: string; protocolRole?: string };
type Entry = {
	signing: PrivateKey;
	public: JWK;
	oidcSigning?: PrivateKey;
	oidcPublic?: JWK;
	extraSigning?: PrivateKey;
	extraPublic?: JWK;
};

async function checked(key: PrivateKey | undefined, pub: JWK | undefined, alg: PrivateKey["alg"]) {
	if (!key || !pub || !key.kid || key.kid !== pub.kid || key.alg !== alg || pub.d || pub.k)
		throw new Error("Missing or inconsistent signing key identity");
	const actual = createPublicKey(createPrivateKey({ format: "jwk", key })).export({
		format: "jwk",
	});
	if (
		(alg === "ES256" ? actual.crv !== "P-256" : actual.kty !== "RSA") ||
		(await calculateJwkThumbprint(actual)) !== (await calculateJwkThumbprint(pub))
	)
		throw new Error("Private key does not match the recorded public key or algorithm");
	return key;
}

async function readSnapshot(path: string) {
	const content = await readFile(path, "utf8");
	try {
		return JSON.parse(content);
	} catch {
		throw new Error("Invalid custody snapshot JSON");
	}
}

/** Create a separate v2 snapshot. The existing deployment and rollback keep reading v1. */
export async function migrateDeploymentKeys(
	source: string,
	destination: string,
	entities: readonly Participant[],
) {
	const old = await readSnapshot(source);
	if (old.version !== 1 || !old.entities) throw new Error("Expected a version-one source snapshot");
	const entries: Record<string, Entry> = {};
	for (const entity of entities) {
		const entry: Entry = old.entities[entity.id];
		if (!entry) throw new Error(`Missing custody record for ${entity.id}`);
		await checked(entry.signing, entry.public, "ES256");
		const base = { signing: entry.signing, public: entry.public };
		if (!entity.protocolRole) {
			entries[entity.id] = base;
			continue;
		}
		const ec = await generate("ES256");
		const pub = {
			...createPublicKey(createPrivateKey({ format: "jwk", key: ec })).export({ format: "jwk" }),
			kid: ec.kid,
			alg: ec.alg,
		};
		const op = entity.protocolRole === "op";
		if (op) {
			if (!entry.oidcPublic) throw new Error("Missing OP RSA public key");
			const rsa = await checked(entry.oidcSigning, entry.oidcPublic, "RS256");
			entries[entity.id] = {
				...base,
				oidcSigning: rsa,
				oidcPublic: entry.oidcPublic,
				extraSigning: ec,
				extraPublic: pub,
			};
		} else {
			entries[entity.id] = { ...base, oidcSigning: ec, oidcPublic: pub };
		}
	}
	const temp = `${destination}.${randomUUID()}`;
	const output = await open(temp, "wx", 0o600);
	try {
		try {
			await output.writeFile(JSON.stringify({ version: 2, entities: entries }));
			await output.sync();
		} finally {
			await output.close();
		}
		await deploymentKeys(temp, entities);
		await link(temp, destination);
	} finally {
		await unlink(temp);
	}
}

/** Load approved bindings and reject reuse of any public key across participants or purposes. */
export async function deploymentKeys(path: string, entities: readonly Participant[]) {
	const snapshot = await readSnapshot(path);
	if (snapshot.version !== 2 || !snapshot.entities)
		throw new Error("Expected a version-two key snapshot");
	const result = new Map<string, ParticipantKeys>();
	const fingerprints = new Set<string>();
	for (const entity of entities) {
		const entry: Entry = snapshot.entities[entity.id];
		if (!entry) throw new Error(`Missing custody record for ${entity.id}`);
		if (
			(!entity.protocolRole && (entry.oidcSigning || entry.oidcPublic)) ||
			(entity.protocolRole !== "op" && (entry.extraSigning || entry.extraPublic))
		) {
			throw new Error(`Unexpected protocol key for ${entity.id} in the candidate snapshot`);
		}
		const op = entity.protocolRole === "op";
		const federation = await checked(entry.signing, entry.public, "ES256");
		const protocol = entity.protocolRole
			? await checked(entry.oidcSigning, entry.oidcPublic, op ? "RS256" : "ES256")
			: undefined;
		const additionalProtocol = op
			? await checked(entry.extraSigning, entry.extraPublic, "ES256")
			: undefined;
		for (const key of [
			federation,
			...(protocol ? [protocol] : []),
			...(additionalProtocol ? [additionalProtocol] : []),
		]) {
			const fingerprint = await calculateJwkThumbprint(key);
			if (fingerprints.has(fingerprint))
				throw new Error(`Signing key reused across bindings at ${entity.id}`);
			fingerprints.add(fingerprint);
		}
		result.set(entity.id, {
			federation,
			...(protocol ? { protocol } : {}),
			...(additionalProtocol ? { additionalProtocol } : {}),
		});
	}
	return result;
}
