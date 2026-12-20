/** Capture public identity and endpoint continuity for side-by-side deployment rehearsals. */
import { createPrivateKey, createPublicKey } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { type ParticipantKeys, publicKeyPins } from "@oidfed/federation-examples/keys";
import { aliases, deployment } from "./deployment.js";

/** Record only the public fields that must survive moving a deployment. Never treat a capture as a trust decision. */
export async function captureInventory(read: typeof fetch = fetch) {
	const result = [];
	for (const { topology } of deployment)
		for (const entity of topology.entities) {
			const response = await read(`${entity.id}/.well-known/openid-federation`, {
				redirect: "error",
				signal: AbortSignal.timeout(10000),
			});
			if (!response.ok) throw new Error(`HTTP ${response.status} at ${entity.id}`);
			const parts = (await response.text()).trim().split(".");
			if (parts.length !== 3) throw new Error(`Expected a compact statement from ${entity.id}`);
			const claims = JSON.parse(Buffer.from(parts[1] ?? "", "base64url").toString());
			if (claims.iss !== entity.id || claims.sub !== entity.id)
				throw new Error(`Entity identity mismatch at ${entity.id}`);
			const roles = Object.keys(claims.metadata ?? {}).sort();
			const endpoints: Record<string, unknown> = {};
			for (const role of roles) {
				const metadata = claims.metadata[role];
				for (const [field, value] of Object.entries(metadata))
					if (
						field.endsWith("_endpoint") ||
						["issuer", "jwks_uri", "signed_jwks_uri", "redirect_uris"].includes(field)
					)
						endpoints[`${role}.${field}`] = value;
				if (metadata.jwks) endpoints[`${role}.keys`] = await publicKeyPins(metadata.jwks.keys);
				if (metadata.jwks_uri) {
					if (new URL(metadata.jwks_uri).origin !== entity.id)
						throw new Error("Unexpected JWKS host");
					const keyResponse = await read(metadata.jwks_uri, {
						redirect: "error",
						signal: AbortSignal.timeout(10000),
					});
					if (!keyResponse.ok)
						throw new Error(`Cannot read published protocol keys for ${entity.id}`);
					endpoints[`${role}.keys`] = await publicKeyPins((await keyResponse.json()).keys);
				}
			}
			result.push({
				id: entity.id,
				superiors: claims.authority_hints ?? [],
				roles,
				pins: await publicKeyPins(claims.jwks.keys),
				endpoints,
			});
		}
	for (const alias of aliases) {
		const response = await read(`https://${alias}/.well-known/openid-federation`, {
			redirect: "error",
			signal: AbortSignal.timeout(10000),
		});
		if (!response.ok) throw new Error(`Unavailable host alias ${alias}`);
		const payload = (await response.text()).split(".")[1];
		if (
			!payload ||
			JSON.parse(Buffer.from(payload, "base64url").toString()).iss !==
				"https://ta.single.fed.oidfed.com"
		)
			throw new Error(`Incorrect alias identity ${alias}`);
	}
	return result;
}

function publicHalf(key: ParticipantKeys["federation"]) {
	return {
		...createPublicKey(createPrivateKey({ format: "jwk", key })).export({ format: "jwk" }),
		kid: key.kid,
	};
}

export type PublicInventory = Awaited<ReturnType<typeof captureInventory>>;

/** Check the operator's independently approved bindings before opening the hosted listener. */
export async function verifyPublicBindings(
	inventory: PublicInventory,
	keys: ReadonlyMap<string, ParticipantKeys>,
) {
	if (
		!Array.isArray(inventory) ||
		inventory.length !== keys.size ||
		new Set(inventory.map((item) => item.id)).size !== keys.size
	)
		throw new Error(
			"Approved public inventory does not cover every hosted participant exactly once",
		);

	for (const { topology } of deployment)
		for (const entity of topology.entities) {
			const expected = inventory.find((item) => item.id === entity.id);
			const pair = keys.get(entity.id);
			if (
				!expected ||
				!pair ||
				!isDeepStrictEqual(expected.pins, await publicKeyPins([publicHalf(pair.federation)]))
			)
				throw new Error(`Federation key differs from approved inventory for ${entity.id}`);
			if (!entity.protocolRole) continue;
			if (!pair.protocol) throw new Error(`Missing protocol key for ${entity.id}`);
			const role = entity.protocolRole === "op" ? "openid_provider" : "openid_relying_party";
			const published = await publicKeyPins(
				[pair.protocol, ...(pair.additionalProtocol ? [pair.additionalProtocol] : [])].map(
					publicHalf,
				),
			);
			if (!isDeepStrictEqual(expected.endpoints[`${role}.keys`], published))
				throw new Error(`Protocol keys differ from approved inventory for ${entity.id}`);
		}
}

/** Derive the candidate inventory with only the reviewed protocol-key and registration changes. */
export async function transitionInventory(
	before: PublicInventory,
	keys: ReadonlyMap<string, ParticipantKeys>,
) {
	const after = structuredClone(before);
	for (const { topology } of deployment)
		for (const entity of topology.entities) {
			const row = after.find((item) => item.id === entity.id);
			const pair = keys.get(entity.id);
			if (!row || !pair) throw new Error("Incomplete migration inventory");
			if (!entity.protocolRole) continue;
			if (!pair.protocol) throw new Error(`Missing protocol key for ${entity.id}`);
			const op = entity.protocolRole === "op";
			const role = op ? "openid_provider" : "openid_relying_party";
			const current = row.endpoints[`${role}.keys`];
			const rsa = op ? await publicKeyPins([publicHalf(pair.protocol)]) : [];
			const expectedLegacy = [...row.pins, ...rsa].sort((a, b) => a.kid.localeCompare(b.kid));
			if (!isDeepStrictEqual(current, expectedLegacy))
				throw new Error(`Unexpected previous protocol binding at ${entity.id}`);
			row.endpoints[`${role}.keys`] = await publicKeyPins([
				publicHalf(pair.protocol),
				...(pair.additionalProtocol ? [publicHalf(pair.additionalProtocol)] : []),
			]);
			if (op && !entity.metadata.openid_provider?.federation_registration_endpoint)
				delete row.endpoints["openid_provider.federation_registration_endpoint"];
		}
	await verifyPublicBindings(after, keys);
	return after;
}

/** Exercise the advertised authority operations using their declared URLs and known demo subjects. */
export async function probeDeploymentEndpoints(read: typeof fetch = fetch) {
	for (const { topology } of deployment)
		for (const authority of topology.entities) {
			if (authority.protocolRole === "op")
				await probeProvider(authority.id, authority.metadata.openid_provider ?? {}, read);
			const endpoints = authority.metadata.federation_entity;
			if (!endpoints) continue;
			let anchor = authority;
			while (anchor.authorityHints?.length) {
				const parent = topology.entities.find((e) => e.id === anchor.authorityHints?.[0]);
				if (!parent) throw new Error("Missing superior in probe");
				anchor = parent;
			}
			const child = topology.entities.find((e) => e.authorityHints?.includes(authority.id));
			for (const [field, value] of Object.entries(endpoints)) {
				const url = new URL(String(value));
				const mark = `${authority.id}/trust-marks/certified`;
				let expected = 200;
				let method = "GET";
				switch (field) {
					case "federation_resolve_endpoint":
						url.searchParams.set("sub", authority.id);
						url.searchParams.set("trust_anchor", anchor.id);
						break;
					case "federation_fetch_endpoint":
						url.searchParams.set("sub", child?.id ?? anchor.id);
						if (!child) expected = 404;
						break;
					case "federation_trust_mark_endpoint":
						url.searchParams.set("sub", child?.id ?? authority.id);
						url.searchParams.set("trust_mark_type", mark);
						expected = 404;
						break;
					case "federation_trust_mark_list_endpoint":
						url.searchParams.set("trust_mark_type", mark);
						break;
					case "federation_trust_mark_status_endpoint":
						method = "POST";
						expected = 400;
						break;
					case "federation_list_endpoint":
					case "federation_extended_list_endpoint":
					case "federation_historical_keys_endpoint":
						break;
					default:
						throw new Error(`Unprobed federation endpoint ${field}`);
				}
				const reply = await read(url, {
					method,
					redirect: "error",
					signal: AbortSignal.timeout(10000),
				});
				if (reply.status !== expected)
					throw new Error(
						`${field} for ${authority.id} returned ${reply.status}; expected ${expected}`,
					);
				if (
					field === "federation_resolve_endpoint" &&
					!reply.headers.get("content-type")?.startsWith("application/resolve-response+jwt")
				)
					throw new Error(`Expected a signed Resolve response at ${authority.id}`);
			}
		}
}

/** Compare a separately reviewed public pin file against the federation keys in a capture. */
export async function verifyAnchorPins(
	inventory: PublicInventory,
	pins: readonly { entityId: string; jwks: { keys: Parameters<typeof publicKeyPins>[0] } }[],
) {
	const anchors = deployment.flatMap((s) =>
		s.topology.entities.filter((e) => e.role === "trust-anchor"),
	);
	if (pins.length !== anchors.length) throw new Error("Anchor pin coverage differs");
	for (const anchor of anchors) {
		const published = inventory.find((e) => e.id === anchor.id);
		const reviewed = pins.find((e) => e.entityId === anchor.id);
		if (
			!published ||
			!reviewed ||
			!isDeepStrictEqual(published.pins, await publicKeyPins(reviewed.jwks.keys))
		)
			throw new Error(`Review the anchor key set for ${anchor.id}`);
	}
}

/** Verify discovery flags and the advertised routes of each hosted authorization-code provider. */
async function probeProvider(id: string, declared: Record<string, unknown>, read: typeof fetch) {
	const check = async (path: string, statuses: readonly number[], init?: RequestInit) => {
		const url = new URL(path, id);
		if (url.origin !== id) throw new Error(`Unexpected endpoint origin for ${id}`);
		const response = await read(url, {
			...init,
			redirect: "manual",
			signal: AbortSignal.timeout(10000),
		});
		if (!statuses.includes(response.status))
			throw new Error(`${url.pathname} for ${id} returned ${response.status}`);
		return response;
	};
	const discovery = await (await check("/.well-known/openid-configuration", [200])).json();
	if (discovery.issuer !== id) throw new Error(`OIDC issuer mismatch at ${id}`);
	for (const field of [
		"request_parameter_supported",
		"request_uri_parameter_supported",
		"authorization_response_iss_parameter_supported",
		"code_challenge_methods_supported",
		"response_types_supported",
		"token_endpoint_auth_methods_supported",
	]) {
		if (!isDeepStrictEqual(discovery[field], declared[field]))
			throw new Error(`OIDC discovery disagrees on ${field} at ${id}`);
	}
	await check(discovery.authorization_endpoint, [400]);
	await check(discovery.token_endpoint, [400, 401], {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded" },
		body: "grant_type=authorization_code",
	});
	await check(discovery.userinfo_endpoint, [401]);
	await check(discovery.jwks_uri, [200]);
	await check(discovery.pushed_authorization_request_endpoint, [400], {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded" },
		body: "client_id=invalid",
	});
	if (typeof declared.federation_registration_endpoint === "string")
		await check(declared.federation_registration_endpoint, [400], {
			method: "POST",
			headers: { "content-type": "application/trust-chain+json" },
			body: "[]",
		});
}
