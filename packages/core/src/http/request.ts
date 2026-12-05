/** Construct federation HTTP requests and read their bodies with byte limits. */

import { utf8Decode } from "@oidfed/crypto";
import { waitForOperation } from "../async-operation.js";
import { BodyLimitExceeded, readStreamBytes } from "./body-bytes.js";

// Some Fetch implementations can consume a Request but do not expose its body stream.
// Only the factory can establish a byte count before such a body is buffered.
const ownedSizes = new WeakMap<Request, number | null>();

/** Construct an in-process Fetch request whose finite body can be read with a byte limit. */
export function createFederationRequest(
	input: string | Request | URL,
	init?: RequestInit,
): Request {
	if ("body" in Request.prototype) return new Request(input, init);

	const body = init?.body;
	if (body == null) {
		const request = new Request(input, init);
		const inherited = input instanceof Request ? ownedSizes.get(input) : null;
		if (inherited !== undefined) ownedSizes.set(request, inherited);
		return request;
	}

	let payload: Blob;
	let contentType: string | undefined;
	if (typeof body === "string") {
		payload = new Blob([body]);
		contentType = "text/plain;charset=UTF-8";
	} else if (body instanceof URLSearchParams) {
		payload = new Blob([URLSearchParams.prototype.toString.call(body)]);
		contentType = "application/x-www-form-urlencoded;charset=UTF-8";
	} else if (body instanceof Blob || body instanceof ArrayBuffer || ArrayBuffer.isView(body)) {
		payload = new Blob([body]);
		if (body instanceof Blob && body.type) contentType = body.type;
	} else {
		return new Request(input, init);
	}
	const headers = new Headers(
		init?.headers ?? (input instanceof Request ? input.headers : undefined),
	);
	if (contentType && !headers.has("content-type")) headers.set("content-type", contentType);
	const request = new Request(input, { ...init, headers, body: payload });
	ownedSizes.set(request, payload.size);
	return request;
}

/** An absent body is a valid empty form for the Entity Collection endpoint. */
export function hasAbsentRequestBody(request: Request): boolean {
	return request.body === null || ownedSizes.get(request) === null;
}

type BodyResult =
	| { ok: true; text: string }
	| { ok: false; status: 400 | 413; description: string };

/** Read a federation endpoint body, distinguishing an oversized payload from an unreadable one. */
export async function readFederationRequestBody(
	request: Request,
	maxBytes: number,
	signal = request.signal,
): Promise<BodyResult> {
	const tooLarge = { ok: false, status: 413, description: "Request body too large" } as const;
	if (Number.parseInt(request.headers.get("content-length") ?? "", 10) > maxBytes) {
		void request.body?.cancel().catch(() => {});
		return tooLarge;
	}
	const unreadable = {
		ok: false,
		status: 400,
		description: "A readable request body is required",
	} as const;
	if (request.bodyUsed || request.body?.locked) return unreadable;
	let bytes: Uint8Array;
	if (request.body) {
		try {
			bytes = await readStreamBytes(request.body, maxBytes, signal);
		} catch (error) {
			if (error instanceof BodyLimitExceeded) return tooLarge;
			throw error;
		}
	} else {
		signal.throwIfAborted();
		const size = ownedSizes.get(request);
		if (size == null) return unreadable;
		if (size > maxBytes) return tooLarge;
		bytes = new Uint8Array(await waitForOperation(request.arrayBuffer(), [signal]));
		if (bytes.byteLength > maxBytes) return tooLarge;
	}
	return { ok: true, text: utf8Decode(bytes, { fatal: false }) };
}
