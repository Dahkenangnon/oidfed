/** HTTP challenge retrieval and response handling for client attestation authentication. */

import { runAsyncOperation } from "./async-operation.js";
import { FederationErrorCode } from "./constants.js";
import { validDpopNonce } from "./dpop.js";
import { err, ok, type Result } from "./errors.js";
import { performFetchWithHeaders } from "./http/fetch.js";
import { errorResponse, jsonResponse, requireMethods } from "./http.js";
import type { FederationOptions } from "./types.js";

const invalid = () =>
	err({ code: FederationErrorCode.InvalidRequest, description: "Invalid attestation challenge" });
function valid(value: unknown): value is string {
	return typeof value === "string" && value.length > 0 && !/[\r\n]/.test(value);
}
/**
 * Challenge values returned by the endpoint in one response. The attestation challenge is read
 * from the JSON body and the DPoP nonce from the response header.
 */
export interface AttestationChallenges {
	readonly attestationChallenge?: string;
	readonly dpopNonce?: string;
}
/** Retrieve the challenge and nonce from the same POST response. */
export async function fetchAttestationChallenges(
	endpoint: string,
	options: FederationOptions,
): Promise<Result<AttestationChallenges>> {
	return fetchChallenges(endpoint, options, true);
}
async function fetchChallenges(
	endpoint: string,
	options: FederationOptions,
	includeDpop: boolean,
): Promise<Result<AttestationChallenges>> {
	const response = await performFetchWithHeaders(endpoint, {
		...options,
		method: "POST",
		accept: "application/json",
		expectedStatus: 200,
		contentTypePolicy: "media-type",
		redirect: "manual",
	});
	if (!response.ok) return response;
	try {
		const body: unknown = JSON.parse(response.value.body);
		if (!body || typeof body !== "object" || Array.isArray(body)) return invalid();
		const challenge = Object.hasOwn(body, "attestation_challenge")
			? (body as Record<string, unknown>).attestation_challenge
			: undefined;
		const nonce = includeDpop ? response.value.headers.get("DPoP-Nonce") : null;
		if (
			(challenge !== undefined && !valid(challenge)) ||
			(nonce !== null && !validDpopNonce(nonce))
		)
			return invalid();
		return ok({
			...(typeof challenge === "string" ? { attestationChallenge: challenge } : {}),
			...(nonce === null ? {} : { dpopNonce: nonce }),
		});
	} catch {
		return invalid();
	}
}
/** Fetch a dedicated proof challenge. */
export async function fetchAttestationChallenge(
	endpoint: string,
	options: FederationOptions,
): Promise<Result<string>> {
	const response = await fetchChallenges(endpoint, options, false);
	if (!response.ok) return response;
	return response.value.attestationChallenge === undefined
		? invalid()
		: ok(response.value.attestationChallenge);
}
/** A returned challenge replaces the previous challenge for the next request (draft-07 §8.1). */
export function readAttestationChallenge(headers: Headers): Result<string | undefined> {
	const value = headers.get("OAuth-Client-Attestation-Challenge");
	return value === null ? ok(undefined) : valid(value) ? ok(value) : invalid();
}
/** Create a non-cacheable JSON challenge response; malformed challenge values throw. */
export function createAttestationChallengeResponse(
	value: string | AttestationChallenges,
): Response {
	const { attestationChallenge, dpopNonce } =
		typeof value === "string" ? { attestationChallenge: value, dpopNonce: undefined } : value;
	if (
		(attestationChallenge === undefined && dpopNonce === undefined) ||
		(attestationChallenge !== undefined && !valid(attestationChallenge)) ||
		(dpopNonce !== undefined && !validDpopNonce(dpopNonce))
	)
		throw new TypeError("Invalid attestation challenge or DPoP nonce");
	const response = jsonResponse(
		attestationChallenge === undefined ? {} : { attestation_challenge: attestationChallenge },
	);
	if (dpopNonce !== undefined) response.headers.set("DPoP-Nonce", dpopNonce);
	response.headers.set("Cache-Control", "no-store");
	return response;
}
/** Host owns challenge generation, validity and optional atomic consumption. */
export function createAttestationChallengeHandler(
	issue: (
		request: Request,
		signal: AbortSignal,
	) => string | AttestationChallenges | Promise<string | AttestationChallenges>,
	options: FederationOptions,
): (request: Request) => Promise<Response> {
	return async (request) => {
		const method = requireMethods(request, ["POST"]);
		if (method) return method;
		try {
			return createAttestationChallengeResponse(
				await runAsyncOperation((signal) => issue(request, signal), {
					...options,
					signal: options.signal ?? request.signal,
				}),
			);
		} catch {
			return errorResponse(500, "server_error", "Challenge issuance failed");
		}
	};
}
