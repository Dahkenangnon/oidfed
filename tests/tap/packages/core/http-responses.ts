import {
	createFederationRequest,
	errorResponse,
	extractRequestParams,
	jsonResponse,
	jwtResponse,
	parseQueryParams,
	requireMethod,
	requireMethods,
	SECURITY_HEADERS,
	toPublicError,
} from "@oidfed/core";
import type QUnit from "qunit";
import type { FederationError } from "../../../../packages/core/src/index.js";
import { InternalErrorCode } from "../../../../packages/core/src/index.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// endpoints/helpers
	// -------------------------------------------------------------------------
	module("authority / SECURITY_HEADERS", () => {
		test("includes Cache-Control no-store", (t) => {
			t.equal(SECURITY_HEADERS["Cache-Control"], "no-store");
		});

		test("includes X-Content-Type-Options nosniff", (t) => {
			t.equal(SECURITY_HEADERS["X-Content-Type-Options"], "nosniff");
		});

		test("includes Strict-Transport-Security", (t) => {
			t.true(/max-age=\d+/.test(SECURITY_HEADERS["Strict-Transport-Security"] ?? ""));
		});

		test("includes X-Frame-Options DENY", (t) => {
			t.equal(SECURITY_HEADERS["X-Frame-Options"], "DENY");
		});

		test("includes Referrer-Policy no-referrer", (t) => {
			t.equal(SECURITY_HEADERS["Referrer-Policy"], "no-referrer");
		});
	});

	module("authority / jwtResponse", () => {
		test("returns 200 with correct content type and body", (t) => {
			const res = jwtResponse("jwt.token.here", "application/entity-statement+jwt");
			t.equal(res.status, 200);
			t.equal(res.headers.get("Content-Type"), "application/entity-statement+jwt");
		});

		test("includes security headers", async (t) => {
			const res = jwtResponse("jwt.token.here", "application/entity-statement+jwt");
			t.equal(res.headers.get("Cache-Control"), "no-store");
			t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
			t.ok(res.headers.get("Strict-Transport-Security"));
		});

		test("returns the JWT as the body", async (t) => {
			const res = jwtResponse("my.jwt.token", "application/entity-statement+jwt");
			t.equal(await res.text(), "my.jwt.token");
		});
	});

	module("authority / jsonResponse", () => {
		test("returns JSON with correct content type", async (t) => {
			const res = jsonResponse({ foo: "bar" });
			t.equal(res.status, 200);
			t.equal(res.headers.get("Content-Type"), "application/json");
			t.deepEqual(await res.json(), { foo: "bar" });
		});

		test("includes security headers", (t) => {
			const res = jsonResponse([]);
			t.equal(res.headers.get("Cache-Control"), "no-store");
			t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
		});

		test("supports custom status code", (t) => {
			const res = jsonResponse({ error: "test" }, 400);
			t.equal(res.status, 400);
		});
	});

	module("authority / errorResponse", () => {
		test("returns error JSON with code", async (t) => {
			const res = errorResponse(400, "invalid_request", "Missing sub");
			t.equal(res.status, 400);
			t.deepEqual(await res.json(), { error: "invalid_request", error_description: "Missing sub" });
		});

		test("omits error_description when not provided", async (t) => {
			// @ts-expect-error description is typed as required but runtime-optional via JSON.stringify eliding undefined
			const res = errorResponse(500, "server_error");
			const body = (await res.json()) as Record<string, unknown>;
			t.deepEqual(body, { error: "server_error" });
			t.equal(body.error_description, undefined);
		});

		test("includes security headers", (t) => {
			// @ts-expect-error description is typed as required but runtime-optional via JSON.stringify eliding undefined
			const res = errorResponse(404, "not_found");
			t.equal(res.headers.get("Cache-Control"), "no-store");
			t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
		});
	});

	module("authority / toPublicError", () => {
		test("passes through public federation error codes", (t) => {
			const e: FederationError = {
				code: "invalid_request" as FederationError["code"],
				description: "Missing parameter",
			};
			const result = toPublicError(e);
			t.equal(result.code, "invalid_request");
			t.equal(result.description, "Missing parameter");
			t.equal(result.status, 400);
		});

		test("maps not_found to 404", (t) => {
			const e: FederationError = {
				code: "not_found" as FederationError["code"],
				description: "Entity not found",
			};
			const result = toPublicError(e);
			t.equal(result.status, 404);
			t.equal(result.code, "not_found");
		});

		test("sanitizes internal error codes to server_error", (t) => {
			const e: FederationError = {
				code: InternalErrorCode.SignatureInvalid as string as FederationError["code"],
				description: "HMAC mismatch at byte 47 of key material",
			};
			const result = toPublicError(e);
			t.equal(result.code, "server_error");
			t.equal(result.status, 500);
			t.equal(result.description, "An internal error occurred");
			t.false(result.description.includes("HMAC"));
		});

		test("sanitizes unknown error codes to server_error", (t) => {
			const e: FederationError = {
				code: "some_unknown_code" as FederationError["code"],
				description: "Secret internal details",
			};
			const result = toPublicError(e);
			t.equal(result.code, "server_error");
			t.equal(result.description, "An internal error occurred");
		});

		test("maps temporarily_unavailable to 503", (t) => {
			const e: FederationError = {
				code: "temporarily_unavailable" as FederationError["code"],
				description: "Try again later",
			};
			const result = toPublicError(e);
			t.equal(result.status, 503);
		});
	});

	module("authority / parseQueryParams", () => {
		test("extracts query parameters from request", (t) => {
			const req = new Request(
				"https://example.com/path?sub=https%3A%2F%2Ffoo.com&type=openid_provider",
			);
			const params = parseQueryParams(req);
			t.equal(params.get("sub"), "https://foo.com");
			t.equal(params.get("type"), "openid_provider");
		});

		test("returns empty params for no query string", (t) => {
			const req = new Request("https://example.com/path");
			const params = parseQueryParams(req);
			t.equal(params.toString(), "");
		});
	});

	module("authority / requireMethod", () => {
		test("returns null when method matches", (t) => {
			const req = new Request("https://example.com", { method: "GET" });
			t.equal(requireMethod(req, "GET"), null);
		});

		test("returns 405 when method does not match", async (t) => {
			const req = new Request("https://example.com", { method: "POST" });
			const res = requireMethod(req, "GET");
			t.ok(res !== null);
			t.equal(res?.status, 405);
			t.equal(res?.headers.get("Allow"), "GET");
		});

		test("includes security headers on 405", (t) => {
			const req = new Request("https://example.com", { method: "DELETE" });
			const res = requireMethod(req, "POST");
			t.equal(res?.headers.get("Cache-Control"), "no-store");
			t.equal(res?.headers.get("X-Content-Type-Options"), "nosniff");
		});

		test("is case-insensitive", (t) => {
			const req = new Request("https://example.com", { method: "get" });
			t.equal(requireMethod(req, "GET"), null);
		});
	});

	module("authority / requireMethods", () => {
		test("returns null when method matches any listed method", (t) => {
			const req = new Request("https://example.com", { method: "POST" });
			t.equal(requireMethods(req, ["GET", "POST"]), null);
		});

		test("returns null for GET when GET is listed", (t) => {
			const req = new Request("https://example.com", { method: "GET" });
			t.equal(requireMethods(req, ["GET", "POST"]), null);
		});

		test("returns 405 when method is not listed", async (t) => {
			const req = new Request("https://example.com", { method: "DELETE" });
			const res = requireMethods(req, ["GET", "POST"]);
			t.ok(res !== null);
			t.equal(res?.status, 405);
			t.equal(res?.headers.get("Allow"), "GET, POST");
		});

		test("includes security headers on 405", (t) => {
			const req = new Request("https://example.com", { method: "PUT" });
			const res = requireMethods(req, ["GET"]);
			t.equal(res?.headers.get("Cache-Control"), "no-store");
			t.equal(res?.headers.get("X-Content-Type-Options"), "nosniff");
		});
	});

	module("authority / extractRequestParams", () => {
		test("extracts params from GET query string", async (t) => {
			const req = new Request(
				"https://example.com/path?sub=https%3A%2F%2Ffoo.com&type=openid_provider",
			);
			const result = await extractRequestParams(req);
			t.equal(result.params.get("sub"), "https://foo.com");
			t.equal(result.params.get("type"), "openid_provider");
			t.equal(result.clientAssertion, undefined);
			t.equal(result.clientAssertionType, undefined);
		});

		test("extracts params from POST body", async (t) => {
			const req = createFederationRequest("https://example.com/path", {
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body: "sub=https%3A%2F%2Ffoo.com&type=openid_provider",
			});
			const result = await extractRequestParams(req);
			t.equal(result.params.get("sub"), "https://foo.com");
			t.equal(result.params.get("type"), "openid_provider");
			t.equal(result.clientAssertion, undefined);
		});

		test("separates client_assertion fields from POST body", async (t) => {
			const req = createFederationRequest("https://example.com/path", {
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body: "sub=https%3A%2F%2Ffoo.com&client_assertion=jwt.token.here&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer",
			});
			const result = await extractRequestParams(req);
			t.equal(result.params.get("sub"), "https://foo.com");
			t.false(result.params.has("client_assertion"));
			t.false(result.params.has("client_assertion_type"));
			t.equal(result.clientAssertion, "jwt.token.here");
			t.equal(result.clientAssertionType, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
		});
	});
};
