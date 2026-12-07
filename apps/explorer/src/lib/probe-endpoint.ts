/** Probe advertised federation endpoints and record their response characteristics. */

import {
	decodeSubordinateStatement,
	entityConfigurationUrl,
	entityId,
	fetchEntityCollection,
	fetchEntityConfiguration,
	fetchExtendedSubordinatesList,
	fetchListSubordinates,
	type HttpClient,
	type JWKSet,
	MediaType,
	validateCriticalClaims,
	validateEntityStatementTimeClaims,
	verifyEntityStatement,
	verifyHistoricalKeysResponse,
	verifySubordinateEventsResponse,
} from "@oidfed/core";

import { federationCrypto } from "./crypto";
import { verifyConfiguration } from "./entity-configuration";
import { requireResult } from "./trust-evidence";
export interface EndpointResult {
	readonly name: string;
	readonly url: string;
	readonly status: number | null;
	readonly latency: number | null;
	readonly contentType: string | null;
	readonly expectedContentType: string;
	readonly ok: boolean;
	readonly outcome: "Verified" | "Reachable" | "Restricted" | "Inconclusive" | "Failed";
	readonly error: string | null;
}

/** Record the actual configuration response and validate the same bytes used for the inventory. */
export async function inspectHealthConfiguration(
	authority: string,
	httpClient: HttpClient,
	httpTimeoutMs: number,
	signal: AbortSignal,
) {
	const id = entityId(authority);
	const start = performance.now();
	let contentType: string | null = null,
		status: number | null = null;
	const crypto = federationCrypto();
	const jwt = requireResult(
		await fetchEntityConfiguration(id, {
			...crypto,
			httpTimeoutMs,
			signal,
			httpClient: async (input, init) => {
				const response = await httpClient(input, init);
				contentType = response.headers.get("content-type");
				status = response.status;
				return response;
			},
		}),
	);
	const config = requireResult(await verifyConfiguration(jwt, id, undefined, crypto));
	const result: EndpointResult = {
		name: "Entity Configuration",
		url: entityConfigurationUrl(id),
		status,
		latency: Math.round(performance.now() - start),
		contentType,
		expectedContentType: MediaType.EntityStatement,
		ok: true,
		outcome: "Verified",
		error: null,
	};
	return { config, result };
}

export type ProbeStrategy = "get-bare" | "get-with-sub" | "needs-input" | "reachability-only";

export const ENDPOINT_EXPECTED_TYPES: ReadonlyArray<{
	readonly key: string;
	readonly label: string;
	readonly expectedContentType: string;
	readonly strategy: ProbeStrategy;
}> = [
	{
		key: "federation_fetch_endpoint",
		label: "federation_fetch_endpoint",
		expectedContentType: MediaType.EntityStatement,
		strategy: "get-with-sub",
	},
	{
		key: "federation_list_endpoint",
		label: "federation_list_endpoint",
		expectedContentType: MediaType.Json,
		strategy: "get-bare",
	},
	{
		key: "federation_resolve_endpoint",
		label: "federation_resolve_endpoint",
		expectedContentType: MediaType.ResolveResponse,
		strategy: "needs-input",
	},
	{
		key: "federation_trust_mark_status_endpoint",
		label: "federation_trust_mark_status_endpoint",
		expectedContentType: MediaType.TrustMarkStatusResponse,
		strategy: "needs-input",
	},
	{
		key: "federation_historical_keys_endpoint",
		label: "federation_historical_keys_endpoint",
		expectedContentType: "application/jwk-set+jwt",
		strategy: "get-bare",
	},
	{
		key: "federation_extended_list_endpoint",
		label: "federation_extended_list_endpoint",
		expectedContentType: "application/json",
		strategy: "get-bare",
	},
	{
		key: "federation_collection_endpoint",
		label: "federation_collection_endpoint",
		expectedContentType: "application/json",
		strategy: "get-bare",
	},
	{
		key: "federation_subordinate_events_endpoint",
		label: "federation_subordinate_events_endpoint",
		expectedContentType: "application/entity-events-statement+jwt",
		strategy: "get-with-sub",
	},
	{
		key: "federation_trust_mark_list_endpoint",
		label: "federation_trust_mark_list_endpoint",
		expectedContentType: "application/json",
		strategy: "needs-input",
	},
	{
		key: "federation_trust_mark_endpoint",
		label: "federation_trust_mark_endpoint",
		expectedContentType: "application/trust-mark+jwt",
		strategy: "needs-input",
	},
];

const requiredInput: Readonly<Record<string, string>> = {
	federation_resolve_endpoint: "Enter the subject and Trust Anchor in Query a Resolve Endpoint.",
	federation_trust_mark_status_endpoint: "Check a real Trust Mark in the Trust Marks tool.",
	federation_trust_mark_list_endpoint: "Choose List Issued in Trust Marks and enter the mark type.",
	federation_trust_mark_endpoint:
		"Choose Fetch from Issuer in Trust Marks and enter the mark type and subject.",
};
export async function probeEndpoint(
	name: string,
	url: string,
	expectedContentType: string,
	timeoutMs: number,
	strategy: ProbeStrategy,
	authority: string,
	httpClient: HttpClient = fetch,
	signal?: AbortSignal,
	subject?: string,
	authMethods?: unknown,
	keys?: JWKSet,
): Promise<EndpointResult> {
	const restricted =
		Array.isArray(authMethods) && authMethods.length > 0 && !authMethods.includes("none");
	if (restricted || strategy === "needs-input" || (strategy === "get-with-sub" && !subject)) {
		return {
			name,
			url,
			expectedContentType,
			status: null,
			latency: null,
			contentType: null,
			ok: false,
			outcome: restricted ? "Restricted" : "Inconclusive",
			error: restricted
				? "Endpoint advertises authenticated access."
				: strategy === "get-with-sub"
					? "Select a subordinate to test this endpoint."
					: (requiredInput[name] ?? "Supply the operation’s required parameters."),
		};
	}
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), timeoutMs);
	const start = performance.now();

	try {
		let probeUrl = url;
		const fetchInit: RequestInit = {
			signal: signal ? AbortSignal.any([signal, controller.signal]) : controller.signal,
			credentials: "omit",
		};

		if (strategy === "get-with-sub" && subject) {
			const destination = new URL(url);
			destination.searchParams.set("sub", subject);
			probeUrl = destination.href;
		}

		const response = await httpClient(probeUrl, fetchInit);
		const latency = Math.round(performance.now() - start);

		const contentType = response.headers.get("content-type");
		const statusOk = response.status >= 200 && response.status < 300;
		const ctOk = contentType?.split(";")[0]?.trim().toLowerCase() === expectedContentType;

		let verified = false;
		let problem: string | null = null;
		if (statusOk && ctOk) {
			try {
				const options = {
					...federationCrypto(),
					httpClient: async () => response,
					...(fetchInit.signal && { signal: fetchInit.signal }),
				};
				switch (name) {
					case "federation_list_endpoint":
						requireResult(await fetchListSubordinates(url, undefined, options));
						verified = true;
						break;
					case "federation_extended_list_endpoint":
						requireResult(await fetchExtendedSubordinatesList(url, {}, options));
						verified = true;
						break;
					case "federation_collection_endpoint":
						requireResult(await fetchEntityCollection(url, {}, options));
						verified = true;
						break;
					case "federation_historical_keys_endpoint":
						if (keys) {
							requireResult(
								await verifyHistoricalKeysResponse(await response.text(), keys, {
									...options,
									expectedIssuer: authority,
								}),
							);
							verified = true;
						}
						break;
					case "federation_subordinate_events_endpoint":
						if (keys && subject) {
							requireResult(
								await verifySubordinateEventsResponse(await response.text(), keys, {
									...options,
									issuer: entityId(authority),
									subject: entityId(subject),
								}),
							);
							verified = true;
						}
						break;
					case "federation_fetch_endpoint":
						if (keys && subject) {
							const jwt = await response.text();
							const { payload } = requireResult(decodeSubordinateStatement(jwt));
							if (payload.iss !== authority || payload.sub !== subject || payload.aud !== undefined)
								throw new Error("Subordinate Statement identity or audience mismatch");
							requireResult(validateCriticalClaims(payload));
							requireResult(validateEntityStatementTimeClaims(payload));
							requireResult(
								await verifyEntityStatement(jwt, keys, {
									...options,
									artifact: "subordinate-statement",
								}),
							);
							verified = true;
						}
						break;
				}
			} catch (cause) {
				problem = cause instanceof Error ? cause.message : "Invalid endpoint response";
			}
		}
		if (!response.bodyUsed) await response.body?.cancel();
		const ok = statusOk && ctOk && !problem;
		const error =
			problem ??
			(ok
				? null
				: response.status === 401 || response.status === 403
					? "Access restricted"
					: response.status === 400 && strategy !== "get-bare"
						? "Endpoint reached; probe parameters were rejected"
						: statusOk
							? "Unexpected response media type"
							: `Endpoint returned HTTP ${response.status}`);
		return {
			name,
			url: probeUrl,
			status: response.status,
			latency,
			contentType,
			expectedContentType,
			outcome: verified
				? "Verified"
				: ok
					? "Reachable"
					: response.status === 401 || response.status === 403
						? "Restricted"
						: "Failed",
			ok,
			error,
		};
	} catch (err) {
		const latency = Math.round(performance.now() - start);
		const isAbort = err instanceof DOMException && err.name === "AbortError";
		return {
			name,
			url,
			status: null,
			latency,
			contentType: null,
			expectedContentType,
			ok: false,
			outcome: "Failed",
			error: isAbort ? "Request timed out" : err instanceof Error ? err.message : "Unknown error",
		};
	} finally {
		clearTimeout(timer);
	}
}
