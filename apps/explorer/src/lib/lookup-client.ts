/** Adapt anonymous public federation reads to the browser or same-origin Explorer relay. */

import {
	BodyLimitExceeded,
	DEFAULT_MAX_RESPONSE_BYTES,
	decodeEntityConfiguration,
	entityConfigurationUrl,
	entityId,
	type HttpClient,
	readBytesWithLimit,
	validateFetchUrl,
	WELL_KNOWN_OPENID_FEDERATION,
} from "@oidfed/core";

import {
	advertisedReads,
	type PublicRead,
	publicDestination,
	relayPath,
	requestFor,
} from "./public-operations";

// Each upstream byte may need six JSON escape characters. Reserve space for envelope fields.
const maxEnvelopeBytes = 6 * DEFAULT_MAX_RESPONSE_BYTES + 16_384;

export function lookupClient(
	relayed: boolean,
	unreadable: (url: string) => void,
	initial: ReturnType<typeof advertisedReads> = [],
	operationSignal?: AbortSignal,
	modeSignal?: AbortSignal,
): HttpClient & { relayed: boolean } {
	const endpoints = [...initial];
	const fetchRead: HttpClient = async (input, init) => {
		const request = new Request(input, init);
		const checkedUrl = validateFetchUrl(request.url);
		if (!checkedUrl.ok) throw new Error(checkedUrl.error.description);
		const url = checkedUrl.value;
		const timeout = AbortSignal.timeout(15_000);
		const signal = AbortSignal.any([
			request.signal,
			timeout,
			...(modeSignal ? [modeSignal] : []),
			...(operationSignal ? [operationSignal] : []),
		]);
		signal.throwIfAborted();
		const configuration = url.pathname.endsWith(WELL_KNOWN_OPENID_FEDERATION) && !url.search;
		let read: PublicRead | undefined;
		if (configuration) {
			read = {
				operation: "configuration",
				entityId: url.href.slice(0, -WELL_KNOWN_OPENID_FEDERATION.length),
			};
		} else {
			for (const endpoint of endpoints) {
				if (endpoint.url.origin !== url.origin || endpoint.url.pathname !== url.pathname) continue;
				const parameters = [...url.searchParams].filter(
					([key]) => !endpoint.url.searchParams.has(key),
				);
				const candidate = { ...endpoint.read, expectedEndpoint: endpoint.url.href, parameters };
				try {
					const expected = requestFor(candidate, endpoint.url).url;
					expected.searchParams.sort();
					const actual = new URL(url);
					actual.searchParams.sort();
					if (actual.href !== expected.href) continue;
				} catch {
					continue;
				}
				read = candidate;
				break;
			}
		}
		if (
			!publicDestination(url) ||
			(read && (!URL.canParse(read.entityId) || !publicDestination(new URL(read.entityId)))) ||
			[...url.searchParams.values()].some(
				(value) => URL.canParse(value) && !publicDestination(new URL(value)),
			) ||
			request.method !== "GET" ||
			request.credentials === "include" ||
			[...request.headers.keys()].some((name) => name !== "accept")
		)
			read = undefined;

		let response: Response | undefined;
		let bytes: Uint8Array<ArrayBuffer> | null;
		client.relayed = Boolean(relayed && read);
		const active = () =>
			!modeSignal?.aborted &&
			!operationSignal?.aborted &&
			(!request.signal.aborted || operationSignal?.aborted === false);
		if (relayed && read) {
			let envelope: Response;
			try {
				envelope = await fetch(relayPath, {
					method: "POST",
					credentials: "omit",
					redirect: "error",
					headers: { "Content-Type": "application/json" },
					body: JSON.stringify(read),
					signal,
				});
			} catch (error) {
				if (active()) unreadable(url.href);
				throw error;
			}
			if (!envelope.headers.get("content-type")?.includes("application/json")) {
				if (active()) unreadable(url.href);
				throw new Error("The server-side relay is unavailable on this installation.");
			}
			// Separate a transport interruption from an intact but malformed relay response.
			let body: string;
			try {
				const bytes = await readBytesWithLimit(envelope.body, maxEnvelopeBytes, signal);
				body = new TextDecoder().decode(bytes ?? undefined);
			} catch (error) {
				if (!(error instanceof BodyLimitExceeded) && active()) unreadable(url.href);
				throw error;
			}
			const result = JSON.parse(body);
			if (!envelope.ok) {
				if (
					active() &&
					(result.unavailable === true ||
						envelope.status === 429 ||
						envelope.status === 503 ||
						envelope.status === 504)
				)
					unreadable(url.href);
				throw new Error(result.error ?? `Relay returned HTTP ${envelope.status}`);
			}
			response = new Response([204, 205, 304].includes(result.status) ? null : result.body, {
				status: result.status,
				headers: { "Content-Type": result.contentType },
			});
			bytes = await readBytesWithLimit(response.body, DEFAULT_MAX_RESPONSE_BYTES, signal);
		} else {
			try {
				response = await fetch(input, { ...init, credentials: "omit", signal });
				bytes = await readBytesWithLimit(response.body, DEFAULT_MAX_RESPONSE_BYTES, signal);
			} catch (error) {
				// Core aborts its per-request signal on deadline as well as on cancellation.
				// The owning operation stays active after a deadline, so a retry is still useful.
				const timedOut =
					timeout.aborted || (request.signal.aborted && operationSignal?.aborted === false);
				if (
					read &&
					!relayed &&
					active() &&
					(!signal.aborted || timedOut) &&
					(!response ||
						(response.ok &&
							(error instanceof TypeError ||
								(error instanceof DOMException && error.name === "NetworkError") ||
								timedOut)))
				)
					unreadable(url.href);
				throw error;
			}
		}
		if (configuration && response.ok && bytes) {
			// Both trailing-slash spellings have the same discovery URL. Preserve the signed identity.
			const jwt = new TextDecoder().decode(bytes);

			const decoded = decodeEntityConfiguration(jwt);
			if (decoded.ok && entityConfigurationUrl(entityId(decoded.value.payload.sub)) === url.href) {
				// This map only identifies the requested operation. The worker independently
				// authenticates the endpoint declaration before making its request.
				endpoints.push(
					...advertisedReads(decoded.value.payload.sub, decoded.value.payload.metadata),
				);
			}
		}
		return new Response(bytes, {
			status: response.status,
			headers: response.headers,
			statusText: response.statusText,
		});
	};
	const client = Object.assign(fetchRead, { relayed: false });
	return client;
}
