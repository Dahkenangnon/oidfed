/** Route federation reads and expressly approved authenticated requests to the browser or same-origin Explorer relay. */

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
import { type AuthTarget, credentialSession } from "./endpoint-credentials";
import { verifyConfiguration } from "./entity-configuration";
import {
	advertisedReads,
	endpointPost,
	type PublicRead,
	publicDestination,
	relayPath,
	requestFor,
} from "./public-operations";
import { loadSettings } from "./settings";

// Each upstream byte may need six JSON escape characters. Reserve space for envelope fields.
const maxEnvelopeBytes = 6 * DEFAULT_MAX_RESPONSE_BYTES + 16_384;

const callers = new WeakMap<Response, string>();
/** Identify the local test client used for this specific response, including concurrent lookups. */
export const authenticatedCaller = (response: Response) => callers.get(response);

export function lookupClient(
	relayed: boolean,
	unreadable: (url: string) => void,
	initial: ReturnType<typeof advertisedReads> = [],
	operationSignal?: AbortSignal,
	modeSignal?: AbortSignal,
	auth?: { owner: string; active: () => boolean; retry: () => void },
): HttpClient & { relayed: boolean } {
	const endpoints = [...initial];
	const appliedReads = new Map<string, number>();
	let sequence = 0;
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
		const sequenceNumber = configuration ? ++sequence : 0;
		let read: PublicRead | undefined;
		let matched: (typeof endpoints)[number] | undefined;
		const form =
			request.method === "POST" &&
			request.headers.get("content-type")?.startsWith("application/x-www-form-urlencoded")
				? new URLSearchParams(await request.clone().text())
				: undefined;
		if (configuration) {
			read = {
				operation: "configuration",
				entityId: url.href.slice(0, -WELL_KNOWN_OPENID_FEDERATION.length),
			};
		} else {
			for (const endpoint of endpoints) {
				if (endpoint.url.origin !== url.origin || endpoint.url.pathname !== url.pathname) continue;
				if (
					form &&
					endpoint.read.operation !== "markStatus" &&
					endpoint.read.operation !== "collection"
				)
					continue;
				if (request.method === "GET" && endpoint.read.operation === "markStatus") continue;
				const accept = request.headers.get("accept");
				if (
					accept &&
					accept !== "*/*" &&
					!accept.includes(requestFor(endpoint.read, endpoint.url).accept)
				)
					continue;
				const query = [...url.searchParams].filter(([key]) => !endpoint.url.searchParams.has(key));
				const parameters = [...query, ...(form ?? [])];
				const candidate = { ...endpoint.read, expectedEndpoint: endpoint.url.href, parameters };
				try {
					const expected = requestFor(candidate, endpoint.url).url;
					expected.searchParams.sort();
					const actual = new URL(url);
					for (const [k, v] of form ?? []) actual.searchParams.append(k, v);
					actual.searchParams.sort();
					if (actual.href !== expected.href) continue;
				} catch {
					continue;
				}
				if (matched) {
					if (
						!matched.methods?.some((m) => m !== "none") &&
						!endpoint.methods?.some((m) => m !== "none") &&
						requestFor(matched.read, matched.url).accept ===
							requestFor(endpoint.read, endpoint.url).accept
					)
						continue;
					throw new Error("Several advertised operations match this endpoint request.");
				}
				matched = endpoint;
				read = candidate;
			}
		}
		const eligibleHeaders =
			request.credentials !== "include" &&
			[...request.headers.keys()].every(
				(name) => name === "accept" || (form && name === "content-type"),
			);
		const target: AuthTarget | undefined =
			matched && read && eligibleHeaders && (request.method === "GET" || form)
				? {
						responder: read.entityId,
						endpoint: matched.url.href,
						operation: read.operation,
						selectors: new URLSearchParams(read.parameters).toString(),
						mode: relayed ? "relay" : "browser",
						algorithms: matched.algorithms,
						methods: matched.methods,
					}
				: undefined;
		let assertion: string | undefined;
		let clientId: string | undefined;
		const extension =
			target && auth?.active() ? credentialSession.takeExtension(target, auth.owner) : undefined;
		if (extension) clientId = extension.clientId;
		if (!extension && target && matched?.methods?.some((m) => m !== "none")) {
			const optional = matched.methods.includes("none");
			if (
				matched.methods.includes("private_key_jwt") &&
				auth?.active() &&
				credentialSession.permitted(target, auth.owner)
			) {
				if (relayed && (!publicDestination(url) || !publicDestination(new URL(target.responder))))
					throw new Error(
						"The relay cannot reach this private destination. Select Browser only and confirm again.",
					);
				clientId = credentialSession.current()?.clientId;
				assertion = await credentialSession.sign(target, auth.owner, signal);
			} else {
				if (auth && auth.active()) credentialSession.offer({ ...auth, target, optional });
				if (!optional)
					throw new Error(
						"Client authentication required. Open Client credentials to configure and approve this lookup.",
					);
			}
		}
		if (
			!publicDestination(url) ||
			(read && (!URL.canParse(read.entityId) || !publicDestination(new URL(read.entityId)))) ||
			[...url.searchParams.values()].some(
				(value) => URL.canParse(value) && !publicDestination(new URL(value)),
			) ||
			(request.method !== "GET" &&
				!(form && (read?.operation === "collection" || read?.operation === "markStatus"))) ||
			!eligibleHeaders
		)
			read = undefined;

		if (assertion && relayed && !read)
			throw new Error("This authenticated request is ineligible for the relay.");
		if (assertion && read) read = { ...read, assertion };
		let response: Response | undefined;
		let bytes: Uint8Array<ArrayBuffer> | null;
		client.relayed = Boolean(relayed && read);
		const active = () =>
			!modeSignal?.aborted &&
			!operationSignal?.aborted &&
			(!request.signal.aborted || operationSignal?.aborted === false);
		if (relayed && read) {
			// Configuration reads return the signed bytes for verification in the browser.
			const algorithms =
				read.operation === "configuration" ? undefined : loadSettings().mlDsaAlgorithms;
			let envelope: Response;
			try {
				envelope = await fetch(relayPath, {
					method: "POST",
					credentials: "omit",
					redirect: "error",
					headers: { "Content-Type": "application/json" },
					body: JSON.stringify(
						algorithms?.length ? { ...read, mlDsaAlgorithms: algorithms } : read,
					),
					signal,
				});
			} catch (error) {
				if (active() && !assertion) unreadable(url.href);
				if (assertion)
					throw new Error(
						"No relay response. The authenticated request may have reached the endpoint.",
					);
				throw error;
			}
			if (!envelope.headers.get("content-type")?.includes("application/json")) {
				if (active() && !assertion) unreadable(url.href);
				throw new Error("The server-side relay is unavailable on this installation.");
			}
			// Separate a transport interruption from an intact but malformed relay response.
			let body: string;
			try {
				const bytes = await readBytesWithLimit(envelope.body, maxEnvelopeBytes, signal);
				body = new TextDecoder().decode(bytes ?? undefined);
			} catch (error) {
				if (!assertion && !(error instanceof BodyLimitExceeded) && active()) unreadable(url.href);
				throw error;
			}
			const result = JSON.parse(body);
			if (!envelope.ok) {
				if (
					active() &&
					!assertion &&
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
				headers: {
					"Content-Type": result.contentType,
					...(result.challenge && { "WWW-Authenticate": result.challenge }),
				},
			});
			bytes = await readBytesWithLimit(response.body, DEFAULT_MAX_RESPONSE_BYTES, signal);
		} else {
			try {
				if ((extension || assertion) && target && matched) {
					const body = endpointPost({
						...matched.read,
						expectedEndpoint: target.endpoint,
						parameters: [...new URLSearchParams(target.selectors)],
						...(assertion && { assertion }),
					});
					for (const [name, value] of extension?.parameters ?? []) body.append(name, value);
					const headers = new Headers(extension?.headers);
					headers.set("Accept", requestFor(matched.read, matched.url).accept);
					response = await fetch(target.endpoint, {
						method: "POST",
						headers,
						body,
						credentials: "omit",
						redirect: "error",
						cache: "no-store",
						referrerPolicy: "no-referrer",
						signal,
					});
				} else response = await fetch(input, { ...init, credentials: "omit", signal });
				bytes = await readBytesWithLimit(response.body, DEFAULT_MAX_RESPONSE_BYTES, signal);
			} catch (error) {
				// Core aborts its per-request signal on deadline as well as on cancellation.
				// The owning operation stays active after a deadline, so a retry is still useful.
				const timedOut =
					timeout.aborted || (request.signal.aborted && operationSignal?.aborted === false);
				if (extension)
					throw new Error(
						"Browser could not read the authenticated response. Check endpoint CORS and TLS. The request may have reached the endpoint.",
					);
				if (assertion)
					throw new Error(
						"No response received. The authenticated request may have reached the endpoint.",
					);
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
				const declarations = advertisedReads(
					decoded.value.payload.sub,
					decoded.value.payload.metadata,
				);
				if (declarations.some((e) => e.methods?.some((m) => m !== "none"))) {
					const pin = loadSettings().trustAnchors.find(
						(a) => a.entityId === decoded.value.payload.sub,
					)?.jwks;
					const verified = await verifyConfiguration(jwt, decoded.value.payload.sub, pin);
					if (!verified.ok)
						throw new Error("Cannot authenticate using unverified endpoint metadata.");
				}
				// A refreshed configuration also withdraws declarations that disappeared.
				const id = decoded.value.payload.sub;
				if (!signal.aborted && sequenceNumber > (appliedReads.get(id) ?? 0)) {
					appliedReads.set(id, sequenceNumber);
					for (let i = endpoints.length - 1; i >= 0; i--)
						if (endpoints[i]?.read.entityId === id) endpoints.splice(i, 1);
					endpoints.push(...declarations);
				}
			}
		}
		if (!assertion && !extension && response.status === 401 && auth?.active() && target) {
			const challenge = response.headers.get("www-authenticate")?.slice(0, 512);
			credentialSession.offer({ ...auth, target: { ...target, challenge }, optional: false });
			throw new Error(
				"Authentication required (HTTP 401). Open Client credentials to approve this lookup.",
			);
		}
		if ((assertion || extension) && (response.status === 401 || response.status === 403))
			throw new Error(
				response.status === 401
					? "Client authentication rejected (HTTP 401)."
					: "Permission denied (HTTP 403).",
			);
		const output = new Response(bytes, {
			status: response.status,
			headers: response.headers,
			statusText: response.statusText,
		});
		if ((assertion || extension) && clientId) callers.set(output, clientId);
		return output;
	};
	const client = Object.assign(fetchRead, { relayed: false });
	return client;
}
