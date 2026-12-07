/** Serve bounded federation lookups with explicitly supplied endpoint assertions on Cloudflare's public Internet egress. */

import {
	BodyLimitExceeded,
	DEFAULT_MAX_RESPONSE_BYTES,
	decodeApplicationJwt,
	entityConfigurationUrl,
	entityId,
	fetchEntityConfiguration,
	readBytesWithLimit,
	validateEntityId,
} from "@oidfed/core";
import { federationCrypto } from "../src/lib/crypto";
import { verifyConfiguration } from "../src/lib/entity-configuration";
import {
	advertisedReads,
	endpointPost,
	publicDestination,
	publicReadSchema,
	relayPath,
	requestFor,
} from "../src/lib/public-operations";

const limits = new Map<string, { until: number; count: number }>();
let active = 0;

function admit(client: string) {
	const now = Date.now();
	const current = limits.get(client);
	if (current && current.until > now) return ++current.count <= 90;
	for (const [key, record] of limits) {
		if (record.until > now) break;
		limits.delete(key);
	}
	if (limits.size >= 2048) return false;
	limits.set(client, { until: now + 60_000, count: 1 });
	return true;
}
function json(value: unknown, status = 200) {
	return Response.json(value, {
		status,
		headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
	});
}
class RelayUnavailable extends Error {}

async function publicGet(
	url: URL,
	accept: string,
	signal: AbortSignal,
	ownHost: string,
	form?: URLSearchParams,
) {
	const host = url.hostname.replace(/\.$/, "").toLowerCase();
	// DNS destinations are also restricted at connect time by the public-only outbound network.
	if (!publicDestination(url) || host === ownHost)
		throw new Error("The relay accepts public HTTPS endpoints only");
	let response: Response;
	try {
		response = await fetch(url, {
			method: form ? "POST" : "GET",
			...(form && { body: form }),
			headers: { Accept: accept },
			redirect: "manual",
			credentials: "omit",
			signal,
			cache: "no-store",
		});
	} catch (cause) {
		throw new RelayUnavailable("The relay could not reach the federation endpoint.", { cause });
	}
	if (response.status >= 300 && response.status < 400) {
		await response.body?.cancel();
		throw new Error("The federation endpoint returned a redirect");
	}
	const contentType = response.headers.get("content-type") ?? "";
	const mediaType = contentType.split(";")[0]?.trim().toLowerCase();
	const challenge =
		response.status === 401 ? response.headers.get("www-authenticate")?.slice(0, 512) : undefined;
	const result = {
		...(challenge && { challenge }),
		status: response.status,
		contentType,
		body: "",
	};
	// Keep the upstream HTTP diagnostics without forwarding an HTML page or unrelated file.
	if (mediaType !== (response.ok ? accept : "application/json")) {
		await response.body?.cancel();
		return result;
	}
	let bytes: Uint8Array<ArrayBuffer> | null;
	try {
		bytes = await readBytesWithLimit(response.body, DEFAULT_MAX_RESPONSE_BYTES, signal);
	} catch (cause) {
		if (cause instanceof BodyLimitExceeded) throw cause;
		throw new RelayUnavailable("The federation response was interrupted.", { cause });
	}
	const body = new TextDecoder().decode(bytes ?? undefined);
	if (form?.has("client_assertion") && !response.ok) return result;
	if (response.ok) return { ...result, body };
	try {
		const problem = JSON.parse(body);
		if (typeof problem?.error === "string")
			return {
				...result,
				body: JSON.stringify({
					error: problem.error,
					...(typeof problem.error_description === "string" && {
						error_description: problem.error_description,
					}),
				}),
			};
	} catch {
		/* Upstream errors can have malformed JSON. Preserve their HTTP status. */
	}
	return result;
}

export async function relay(request: Request) {
	const origin = new URL(request.url);
	if (origin.pathname !== relayPath) return json({ error: "Unknown operation" }, 404);
	if (request.method === "HEAD")
		return new Response(null, {
			status: 204,
			headers: { "X-OidFed-Relay": "1", "cache-control": "no-store" },
		});
	if (request.method !== "POST") return json({ error: "Use POST" }, 405);
	if (
		request.headers.get("origin") !== origin.origin ||
		request.headers.get("content-type") !== "application/json"
	)
		return json({ error: "Same-origin JSON requests required" }, 403);
	if (active >= 16 || !admit(request.headers.get("cf-connecting-ip") ?? "local"))
		return json({ error: "Too many lookups. Try again shortly." }, 429);
	active++;
	try {
		const signal = AbortSignal.any([request.signal, AbortSignal.timeout(12_000)]);
		const input = await readBytesWithLimit(request.body, 131_072, signal);
		const read = publicReadSchema.safeParse(
			JSON.parse(new TextDecoder().decode(input ?? undefined)),
		);
		if (!read.success) return json({ error: "Invalid federation read" }, 400);
		const { entityId: id, operation, entityType } = read.data;
		if (read.data.assertion && (operation === "configuration" || operation === "signedKeys"))
			return json({ error: "Authentication is unavailable for this operation" }, 400);
		const ec = await publicGet(
			new URL(entityConfigurationUrl(entityId(id))),
			"application/entity-statement+jwt",
			signal,
			origin.hostname,
		);
		if (operation === "configuration") return json(ec);
		if (ec.status !== 200)
			return json({ error: `Entity Configuration returned HTTP ${ec.status}` }, 502);
		// Apply Core's response policy to the bounded upstream read before trusting its endpoints.
		const crypto = federationCrypto(read.data.mlDsaAlgorithms ?? []);
		const statement = await fetchEntityConfiguration(entityId(id), {
			...crypto,
			signal,
			httpClient: async () =>
				new Response(ec.body, { status: ec.status, headers: { "Content-Type": ec.contentType } }),
		});
		if (!statement.ok) return json({ error: statement.error.description }, 422);
		const verified = await verifyConfiguration(statement.value, id, undefined, crypto);
		if (!verified.ok) return json({ error: verified.error.description }, 422);
		const endpoint = advertisedReads(id, verified.value.payload.metadata).find(
			(e) => e.read.operation === operation && e.read.entityType === entityType,
		);
		if (!endpoint)
			return json({ error: "The verified entity does not advertise that endpoint" }, 422);
		if (read.data.expectedEndpoint !== endpoint.url.href)
			return json(
				{ error: "The advertised endpoint changed. Reload the Entity Configuration." },
				409,
			);
		const { url, accept } = requestFor(read.data, endpoint.url);
		if (read.data.assertion) {
			if (!endpoint.methods?.includes("private_key_jwt"))
				return json({ error: "Client authentication is not advertised for this operation." }, 409);
			const parsed = decodeApplicationJwt(read.data.assertion, { maxCompactBytes: 16384 });
			if (!parsed.ok) return json({ error: "Invalid client assertion." }, 400);
			const { header, payload: claims } = parsed.value;
			const now = Math.floor(Date.now() / 1000);
			if (
				claims.aud !== id ||
				typeof claims.iss !== "string" ||
				!validateEntityId(claims.iss).ok ||
				claims.iss !== claims.sub ||
				typeof claims.exp !== "number" ||
				claims.exp <= now ||
				claims.exp > now + 120 ||
				typeof claims.jti !== "string" ||
				!claims.jti ||
				typeof header.alg !== "string" ||
				!crypto.allowedAlgorithmsForArtifact("client-assertion").some((a) => a === header.alg) ||
				(endpoint.algorithms && !endpoint.algorithms.includes(header.alg))
			)
				return json({ error: "Assertion does not match the responder or signing policy." }, 400);
		}
		const post = read.data.assertion !== undefined || operation === "markStatus";
		return json(
			await publicGet(
				post ? endpoint.url : url,
				accept,
				signal,
				origin.hostname,
				post ? endpointPost(read.data) : undefined,
			),
		);
	} catch (error) {
		return json(
			{
				error:
					error instanceof SyntaxError
						? "Invalid request encoding"
						: error instanceof Error
							? error.message
							: "Public federation lookup failed",
				...(error instanceof RelayUnavailable && { unavailable: true }),
			},
			error instanceof SyntaxError ? 400 : 502,
		);
	} finally {
		active--;
	}
}
export default {
	fetch(request: Request, env: { ASSETS: { fetch(request: Request): Promise<Response> } }) {
		return new URL(request.url).pathname.startsWith("/api/federation/")
			? relay(request)
			: env.ASSETS.fetch(request);
	},
};
