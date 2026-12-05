import { createFederationRequest, readFederationRequestBody } from "@oidfed/core";
import type QUnit from "qunit";
import { FederationErrorCode, MediaType } from "../../../../packages/core/src/constants.js";
import { readResponseBody } from "../../../../packages/core/src/http/response-body.js";
import {
	errorResponse,
	extractRequestParams,
	isExactContentType,
	jsonResponse,
	jwtResponse,
	parseContentTypeHeader,
	parseQueryParams,
	readBodyWithLimit,
	readStreamWithLimit,
	requireMethod,
	requireMethods,
	SECURITY_HEADERS,
	toPublicError,
} from "../../../../packages/core/src/http.js";
import { BodyLimitExceeded, readBytesWithLimit } from "../../../../packages/core/src/index.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── http ──────────────────────────────────────────────────────────
	module("core / SECURITY_HEADERS", () => {
		test("contains all 5 expected security headers", (t) => {
			t.equal(SECURITY_HEADERS["Cache-Control"], "no-store");
			t.equal(SECURITY_HEADERS["X-Content-Type-Options"], "nosniff");
			t.equal(SECURITY_HEADERS["Strict-Transport-Security"], "max-age=31536000; includeSubDomains");
			t.equal(SECURITY_HEADERS["X-Frame-Options"], "DENY");
			t.equal(SECURITY_HEADERS["Referrer-Policy"], "no-referrer");
			t.equal(Object.keys(SECURITY_HEADERS).length, 5);
		});
	});

	module("core / Content-Type helpers", () => {
		test("parses media type and parameters without accepting them as exact", (t) => {
			const parsed = parseContentTypeHeader(" application/entity-statement+jwt; charset=utf-8 ");
			t.equal(parsed?.raw, "application/entity-statement+jwt; charset=utf-8");
			t.equal(parsed?.mediaType, MediaType.EntityStatement);
			t.deepEqual(parsed?.parameters, ["charset=utf-8"]);
			t.false(isExactContentType(parsed?.raw, MediaType.EntityStatement));
		});

		test("requires exact registered media type after trimming outer whitespace", (t) => {
			t.true(isExactContentType(" application/entity-statement+jwt ", MediaType.EntityStatement));
			t.false(isExactContentType(null, MediaType.EntityStatement));
			t.true(isExactContentType("Application/Entity-Statement+Jwt", MediaType.EntityStatement));
			t.false(
				isExactContentType(
					"text/plain; note=application/entity-statement+jwt",
					MediaType.EntityStatement,
				),
			);
		});
	});

	module("core / jwtResponse", () => {
		test("returns 200 with correct Content-Type and security headers", (t) => {
			const res = jwtResponse("eyJhbGc...", "application/entity-statement+jwt");
			t.equal(res.status, 200);
			t.equal(res.headers.get("Content-Type"), "application/entity-statement+jwt");
			t.equal(res.headers.get("Cache-Control"), "no-store");
			t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
		});
	});

	module("core / jsonResponse", () => {
		test("returns 200 with JSON Content-Type by default", async (t) => {
			const res = jsonResponse({ foo: "bar" });
			t.equal(res.status, 200);
			t.equal(res.headers.get("Content-Type"), "application/json");
			const body = (await res.json()) as { foo: string };
			t.deepEqual(body, { foo: "bar" });
		});

		test("accepts a custom status code", (t) => {
			const res = jsonResponse({ ok: true }, 201);
			t.equal(res.status, 201);
		});
	});

	module("core / errorResponse", () => {
		test("returns OAuth-style error with security headers", async (t) => {
			const res = errorResponse(400, "invalid_request", "bad param");
			t.equal(res.status, 400);
			t.equal(res.headers.get("Content-Type"), "application/json");
			t.equal(res.headers.get("Cache-Control"), "no-store");
			const body = (await res.json()) as { error: string; error_description: string };
			t.deepEqual(body, { error: "invalid_request", error_description: "bad param" });
		});
	});

	module("core / toPublicError", () => {
		test("passes through known federation error codes", (t) => {
			const result = toPublicError({ code: "invalid_request", description: "bad param" });
			t.equal(result.code, "invalid_request");
			t.equal(result.description, "bad param");
			t.equal(result.status, 400);
		});

		test("sanitizes internal error codes to server_error", (t) => {
			const result = toPublicError({
				code: "ERR_SIGNATURE_INVALID",
				description: "secret internal detail",
			});
			t.equal(result.code, "server_error");
			t.equal(result.description, "An internal error occurred");
			t.equal(result.status, 500);
		});

		test("maps invalid_client to 401", (t) => {
			const result = toPublicError({ code: "invalid_client", description: "bad client" });
			t.equal(result.status, 401);
		});

		test("maps not_found to 404", (t) => {
			const result = toPublicError({ code: "not_found", description: "gone" });
			t.equal(result.status, 404);
		});

		test("maps temporarily_unavailable to 503", (t) => {
			const result = toPublicError({ code: "temporarily_unavailable", description: "try later" });
			t.equal(result.status, 503);
		});

		test("maps federation endpoint error codes to public statuses", (t) => {
			const cases: Array<[FederationErrorCode, number]> = [
				[FederationErrorCode.InvalidIssuer, 404],
				[FederationErrorCode.InvalidSubject, 404],
				[FederationErrorCode.InvalidTrustAnchor, 404],
				[FederationErrorCode.InvalidTrustChain, 400],
				[FederationErrorCode.InvalidMetadata, 400],
				[FederationErrorCode.UnsupportedParameter, 400],
			];

			for (const [code, status] of cases) {
				const result = toPublicError({ code, description: `${code} description` });
				t.equal(result.status, status, code);
				t.equal(result.code, code, code);
				t.equal(result.description, `${code} description`, code);
			}
		});
	});

	module("core / requireMethod", () => {
		test("returns null when method matches", (t) => {
			const req = new Request("https://example.com", { method: "GET" });
			t.equal(requireMethod(req, "GET"), null);
		});

		test("returns 405 with Allow header when method mismatches", async (t) => {
			const req = new Request("https://example.com", { method: "POST" });
			const res = requireMethod(req, "GET");
			t.notEqual(res, null);
			t.equal(res?.status, 405);
			t.equal(res?.headers.get("Allow"), "GET");
		});
	});

	module("core / requireMethods", () => {
		test("returns null when method is in allowed list", (t) => {
			const req = new Request("https://example.com", { method: "POST" });
			t.equal(requireMethods(req, ["GET", "POST"]), null);
		});

		test("returns 405 with joined Allow header", (t) => {
			const req = new Request("https://example.com", { method: "DELETE" });
			const res = requireMethods(req, ["GET", "POST"]);
			t.notEqual(res, null);
			t.equal(res?.status, 405);
			t.equal(res?.headers.get("Allow"), "GET, POST");
		});
	});

	module("core / parseQueryParams", () => {
		test("extracts params from URL", (t) => {
			const req = new Request("https://example.com/path?foo=bar&baz=42");
			const params = parseQueryParams(req);
			t.equal(params.get("foo"), "bar");
			t.equal(params.get("baz"), "42");
		});
	});

	module("core / extractRequestParams", () => {
		test("extracts query params for GET", async (t) => {
			const req = new Request("https://example.com?sub=https://leaf.example.com");
			const result = await extractRequestParams(req);
			t.equal(result.params.get("sub"), "https://leaf.example.com");
			t.equal(result.clientAssertion, undefined);
		});

		test("extracts body params and client_assertion for POST", async (t) => {
			const body =
				"grant_type=client_credentials&client_assertion=jwt123&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer";
			const req = createFederationRequest("https://example.com", {
				method: "POST",
				body,
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
			});
			const result = await extractRequestParams(req);
			t.equal(result.clientAssertion, "jwt123");
			t.equal(result.clientAssertionType, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
			t.equal(result.params.get("grant_type"), "client_credentials");
			t.equal(result.params.get("client_assertion"), null);
		});
	});

	module("core / readBytesWithLimit", () => {
		test("preserves exact bytes and distinguishes absent and empty bodies", async (t) => {
			const bytes = new Uint8Array([0, 0xef, 0xbb, 0xbf, 0xff, 128]);
			const stream = new ReadableStream<Uint8Array>({
				start(controller) {
					controller.enqueue(bytes.subarray(0, 2));
					controller.enqueue(bytes.subarray(2));
					controller.close();
				},
			});
			t.deepEqual(await readBytesWithLimit(stream, bytes.length), bytes);
			t.strictEqual(stream.locked, false);
			t.strictEqual(await readBytesWithLimit(null, 0), null);
			const empty = new ReadableStream<Uint8Array>({ start: (controller) => controller.close() });
			t.deepEqual(await readBytesWithLimit(empty, 0), new Uint8Array());
		});

		test("cancels a stalled or oversized stream and preserves the failure category", async (t) => {
			const controller = new AbortController();
			let cancellations = 0;
			const stalled = new ReadableStream<Uint8Array>({
				cancel: () => {
					cancellations++;
				},
			});
			const reading = readBytesWithLimit(stalled, 1, controller.signal);
			const aborted = t.rejects(reading, /Read cancelled by caller/);
			controller.abort(new Error("Read cancelled by caller"));
			await aborted;
			t.strictEqual(stalled.locked, false);
			const oversized = new ReadableStream<Uint8Array>({
				start(stream) {
					stream.enqueue(new Uint8Array(2));
				},
				cancel() {
					cancellations++;
				},
			});
			await t.rejects(readBytesWithLimit(oversized, 1), BodyLimitExceeded);
			t.strictEqual(oversized.locked, false);
			t.strictEqual(cancellations, 2);
			const broken = new ReadableStream<Uint8Array>({
				start(stream) {
					stream.error(new Error("Transport interrupted"));
				},
			});
			await t.rejects(readBytesWithLimit(broken, 5), /Transport interrupted/);
		});
	});

	module("core / legacy text reader limits", () => {
		test("preserves fractional and unbounded limits while the byte API rejects them", async (t) => {
			const request = () =>
				createFederationRequest("https://example.test", { method: "POST", body: "ok" });
			const stream = () => new Response("ok").body as ReadableStream<Uint8Array>;
			const signal = new AbortController().signal;
			for (const limit of [Infinity, NaN, 2.5]) {
				t.deepEqual(await readStreamWithLimit(stream(), limit), { ok: true, text: "ok" });
				t.deepEqual(await readBodyWithLimit(request(), limit), { ok: true, text: "ok" });
				t.strictEqual(await readResponseBody(new Response("ok"), limit, signal), "ok");
				await t.rejects(readBytesWithLimit(stream(), limit), RangeError);
			}
			for (const limit of [1.5, -1]) {
				t.deepEqual(await readStreamWithLimit(stream(), limit), { ok: false });
				t.deepEqual(await readBodyWithLimit(request(), limit), { ok: false });
				await t.rejects(readResponseBody(new Response("ok"), limit, signal), BodyLimitExceeded);
			}
		});
	});

	module("core / readStreamWithLimit", () => {
		test("reads stream within limit", async (t) => {
			const stream = new ReadableStream({
				start(controller) {
					controller.enqueue(new TextEncoder().encode("hello"));
					controller.close();
				},
			});
			const result = await readStreamWithLimit(stream, 100);
			t.deepEqual(result, { ok: true, text: "hello" });
		});

		test("rejects stream exceeding limit", async (t) => {
			const stream = new ReadableStream({
				start(controller) {
					controller.enqueue(new TextEncoder().encode("x".repeat(200)));
					controller.close();
				},
			});
			const result = await readStreamWithLimit(stream, 100);
			t.deepEqual(result, { ok: false });
		});
	});

	module("core / readBodyWithLimit", () => {
		test("bounds the encoded bytes of local requests and preserves the body when forwarding headers", async (t) => {
			const url = "https://authority.example/status";
			const form = new URLSearchParams({ name: "été" });
			const view = new Uint8Array([0, 97, 98, 0]).subarray(1, 3);
			for (const [body, expected] of [
				["é", "é"],
				[form, form.toString()],
				[new Blob(["🙂"], { type: "text/plain" }), "🙂"],
				[view, "ab"],
				[view.slice().buffer, "ab"],
				[new DataView(view.buffer, 1, 2), "ab"],
				["", ""],
			] as const) {
				const build = () => createFederationRequest(url, { method: "POST", body });
				const req = build();
				const native = new Request(url, { method: "POST", body });
				t.equal(req.headers.get("content-type"), native.headers.get("content-type"));
				const forwarded = createFederationRequest(req, { headers: { "x-test": "forwarded" } });
				const length = new TextEncoder().encode(expected).length;
				t.deepEqual(await readBodyWithLimit(forwarded, length), { ok: true, text: expected });
				if (length) {
					t.false((await readFederationRequestBody(forwarded, length)).ok);
					const oversized = build();
					oversized.headers.set("content-length", "0");
					const read = await readFederationRequestBody(oversized, length - 1);
					t.equal(!read.ok && read.status, 413);
				}
			}
		});

		test("handles ordinary incoming requests using only bounded reads", async (t) => {
			const req = new Request("https://entity.example", { method: "POST", body: "external" });
			const streamVisible = !!req.body;
			const result = await readFederationRequestBody(req, 8);
			if (streamVisible) t.deepEqual(result, { ok: true, text: "external" });
			else {
				t.equal(!result.ok && result.status, 400);
				t.false(req.bodyUsed, "Opaque external input is rejected before buffering");
			}
		});

		test("returns ok: false for null body", async (t) => {
			const req = new Request("https://example.com");
			const result = await readBodyWithLimit(req, 1024);
			t.deepEqual(result, { ok: false });
		});

		test("reads body within limit", async (t) => {
			const req = createFederationRequest("https://example.com", {
				method: "POST",
				body: "small body",
			});
			const result = await readBodyWithLimit(req, 1024);
			t.deepEqual(result, { ok: true, text: "small body" });
		});

		test("rejects via Content-Length early check", async (t) => {
			const req = createFederationRequest("https://example.com", {
				method: "POST",
				body: "x",
				headers: { "Content-Length": "99999" },
			});
			// Browsers strip Content-Length (forbidden header); skip when that happens
			if (!req.headers.get("content-length")) {
				t.ok(true, "skipped: browser stripped Content-Length");
				return;
			}
			const result = await readBodyWithLimit(req, 100);
			t.deepEqual(result, { ok: false });
		});

		test("rejects via streaming when body exceeds limit", async (t) => {
			const req = createFederationRequest("https://example.com", {
				method: "POST",
				body: "x".repeat(200),
			});
			const result = await readBodyWithLimit(req, 100);
			t.deepEqual(result, { ok: false });
		});
	});
};
