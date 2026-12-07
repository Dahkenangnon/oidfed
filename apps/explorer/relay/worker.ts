/** Serve bounded anonymous federation reads on Cloudflare's public Internet egress. */

import {
	BodyLimitExceeded,
	DEFAULT_MAX_RESPONSE_BYTES,
	entityConfigurationUrl,
	entityId,
	fetchEntityConfiguration,
	readBytesWithLimit,
} from "@oidfed/core";
import { engine } from "../src/lib/crypto";
import { verifyConfiguration } from "../src/lib/entity-configuration";
import {
	advertisedReads,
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

async function publicGet(url: URL, accept: string, signal: AbortSignal, ownHost: string) {
	const host = url.hostname.replace(/\.$/, "").toLowerCase();
	// DNS destinations are also restricted at connect time by the public-only outbound network.
	if (!publicDestination(url) || host === ownHost)
		throw new Error("The relay accepts public HTTPS endpoints only");
	let response: Response;
	try {
		response = await fetch(url, {
			method: "GET",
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
	const result = { status: response.status, contentType, body: "" };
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
		const input = await readBytesWithLimit(request.body, 16_384, signal);
		const read = publicReadSchema.safeParse(
			JSON.parse(new TextDecoder().decode(input ?? undefined)),
		);
		if (!read.success) return json({ error: "Invalid federation read" }, 400);
		const { entityId: id, operation, entityType } = read.data;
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
		const statement = await fetchEntityConfiguration(entityId(id), {
			engine,
			signal,
			httpClient: async () =>
				new Response(ec.body, { status: ec.status, headers: { "Content-Type": ec.contentType } }),
		});
		if (!statement.ok) return json({ error: statement.error.description }, 422);
		const verified = await verifyConfiguration(statement.value, id);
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
		return json(await publicGet(url, accept, signal, origin.hostname));
	} catch (error) {
		return json(
			{
				error: error instanceof Error ? error.message : "Public federation lookup failed",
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
