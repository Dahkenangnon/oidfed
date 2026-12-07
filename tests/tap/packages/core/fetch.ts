import type QUnit from "qunit";
import { FederationErrorCode, JwtTyp, MediaType } from "../../../../packages/core/src/constants.js";
import { isErr, isOk } from "../../../../packages/core/src/errors.js";
import { performFetch } from "../../../../packages/core/src/http/fetch.js";
import { isAvailabilityFailure } from "../../../../packages/core/src/http/fetch-failure.js";
import {
	expandIPv6,
	ipv4ToInt,
	isSpecialUseIP,
	isSpecialUseIPv4,
	isSpecialUseIPv6,
	validateFetchUrl,
} from "../../../../packages/core/src/http/fetch-url.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { MemoryCache } from "../../../../packages/core/src/storage/cache.js";
import {
	fetchEntityConfiguration,
	fetchSubordinateStatement,
	validateEntityId,
} from "../../../../packages/core/src/trust-chain/fetch.js";
import type { EntityId } from "../../../../packages/core/src/types.js";
import { cacheStorage } from "../../../storage-fixtures.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("core / bounded discovery transport", () => {
		test("limits UTF-8 tolerance to known federation response types", async (t) => {
			for (const [expected, acceptsCharset] of [
				[MediaType.EntityStatement, true],
				[MediaType.EntityEventsStatement, true],
				[MediaType.ResolveResponse, true],
				[MediaType.JwkSet, true],
				[MediaType.TrustMark, true],
				[MediaType.TrustMarkStatusResponse, true],
				[MediaType.TrustMarkDelegation, true],
				[MediaType.TrustChain, true],
				["application/explicit-registration-response+jwt", true],
				["application/example+jwt", false],
				["application/example+json", false],
			] as const) {
				const result = await performFetch("https://example.com/artifact", {
					engine: testEngine,
					expectedContentType: expected,
					httpClient: async () =>
						new Response("artifact", {
							headers: { "Content-Type": `${expected}; Charset="Utf-8"` },
						}),
				});
				t.equal(result.ok, acceptsCharset, expected);
			}
		});
		test("an allowlist disables redirects before transport", async (t) => {
			const url = "https://example.com/config";
			let requests = 0;
			for (const redirects of [false, true]) {
				const result = await performFetch(url, {
					engine: testEngine,
					allowedHosts: ["example.com"],
					expectedContentType: null,
					httpClient: async (_url, init) => {
						requests++;
						t.equal(init?.redirect, "error");
						return redirects
							? new Response(null, {
									status: 302,
									headers: { location: "https://elsewhere.example/config" },
								})
							: new Response("ok");
					},
				});
				t.equal(result.ok, !redirects);
			}
			t.equal(requests, 2);
		});
		test("timeout and cancellation release an uncooperative discovery transport", async (t) => {
			for (const cancel of [false, true]) {
				const controller = new AbortController();
				let finish!: (response: Response) => void;
				const task = performFetch("https://example.com/config", {
					engine: testEngine,
					httpTimeoutMs: 30,
					signal: controller.signal,
					httpClient: () =>
						new Promise((resolve) => {
							finish = resolve;
						}),
				});
				if (cancel) controller.abort();
				const result = await task;
				t.false(result.ok);
				if (result.ok) return;
				t.equal(isAvailabilityFailure(result.error), !cancel);
				finish(new Response("late"));
			}
		});
	});
	// ── trust-chain/fetch ─────────────────────────────────────────────
	module("core / validateFetchUrl", () => {
		test("accepts valid HTTPS URL", (t) => {
			t.true(isOk(validateFetchUrl("https://example.com/.well-known/openid-federation")));
		});
		test("rejects non-HTTPS URL", (t) => {
			t.true(isErr(validateFetchUrl("http://example.com/.well-known/openid-federation")));
		});
		test("rejects URL with credentials", (t) => {
			t.true(isErr(validateFetchUrl("https://user:pass@example.com/path")));
		});
		test("rejects URL longer than 2048 characters", (t) => {
			t.true(isErr(validateFetchUrl(`https://example.com/${"a".repeat(2048)}`)));
		});
		test("rejects invalid URL", (t) => {
			t.true(isErr(validateFetchUrl("not-a-url")));
		});
		test("rejects loopback IP 127.0.0.1", (t) => {
			t.true(isErr(validateFetchUrl("https://127.0.0.1/.well-known/openid-federation")));
		});
		test("rejects private IP 10.0.0.1", (t) => {
			t.true(isErr(validateFetchUrl("https://10.0.0.1/.well-known/openid-federation")));
		});
		test("rejects private IP 192.168.1.1", (t) => {
			t.true(isErr(validateFetchUrl("https://192.168.1.1/.well-known/openid-federation")));
		});
		test("rejects private IP 172.16.0.1", (t) => {
			t.true(isErr(validateFetchUrl("https://172.16.0.1/.well-known/openid-federation")));
		});
		test("allows public IP", (t) => {
			t.true(isOk(validateFetchUrl("https://8.8.8.8/.well-known/openid-federation")));
		});
		test("respects allowedHosts filter", (t) => {
			t.true(
				isOk(
					validateFetchUrl("https://allowed.example.com/path", {
						allowedHosts: ["allowed.example.com"],
					}),
				),
			);
			t.true(
				isErr(
					validateFetchUrl("https://other.example.com/path", {
						allowedHosts: ["allowed.example.com"],
					}),
				),
			);
		});
	});
	module("core / validateEntityId", () => {
		test("accepts valid entity ID", (t) => {
			t.true(isOk(validateEntityId("https://example.com")));
		});
		test("rejects non-HTTPS entity ID", (t) => {
			t.true(isErr(validateEntityId("http://example.com")));
		});
		test("rejects entity ID with credentials", (t) => {
			t.true(isErr(validateEntityId("https://user:pass@example.com")));
		});
	});
	module("core / fetchEntityConfiguration", () => {
		test("constructs correct URL with /.well-known/openid-federation", async (t) => {
			let capturedUrl = "";
			const mockFetch = async (url: string | URL | Request) => {
				capturedUrl = url.toString();
				return new Response("jwt-token", {
					status: 200,
					headers: { "Content-Type": "application/entity-statement+jwt" },
				});
			};
			const result = await fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
			});
			t.true(isOk(result));
			t.equal(capturedUrl, "https://example.com/.well-known/openid-federation");
		});
		test("strips trailing slash from entity ID before constructing well-known URL", async (t) => {
			let capturedUrl = "";
			const mockFetch = async (url: string | URL | Request) => {
				capturedUrl = url.toString();
				return new Response("jwt-token", {
					status: 200,
					headers: { "Content-Type": "application/entity-statement+jwt" },
				});
			};
			const result = await fetchEntityConfiguration("https://example.com/" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
			});
			t.true(isOk(result));
			t.equal(capturedUrl, "https://example.com/.well-known/openid-federation");
		});
		test("preserves path component when constructing well-known URL", async (t) => {
			let capturedUrl = "";
			const mockFetch = async (url: string | URL | Request) => {
				capturedUrl = url.toString();
				return new Response("jwt-token", {
					status: 200,
					headers: { "Content-Type": "application/entity-statement+jwt" },
				});
			};
			const result = await fetchEntityConfiguration("https://example.com/tenant/" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
			});
			t.true(isOk(result));
			t.equal(capturedUrl, "https://example.com/tenant/.well-known/openid-federation");
		});
		test("preserves port and path when constructing well-known URL", async (t) => {
			let capturedUrl = "";
			const mockFetch = async (url: string | URL | Request) => {
				capturedUrl = url.toString();
				return new Response("jwt-token", {
					status: 200,
					headers: { "Content-Type": "application/entity-statement+jwt" },
				});
			};
			const result = await fetchEntityConfiguration(
				"https://example.com:8443/tenant/" as EntityId,
				{ engine: testEngine, httpClient: mockFetch },
			);
			t.true(isOk(result));
			t.equal(capturedUrl, "https://example.com:8443/tenant/.well-known/openid-federation");
		});
		test("sets Accept header for entity-statement+jwt", async (t) => {
			let capturedInit: RequestInit | undefined;
			const mockFetch = async (_url: string | URL | Request, init?: RequestInit) => {
				capturedInit = init;
				return new Response("jwt", {
					status: 200,
					headers: { "Content-Type": "application/entity-statement+jwt" },
				});
			};
			await fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
			});
			t.notEqual(capturedInit?.headers, undefined);
			const headers = new Headers(capturedInit?.headers);
			t.equal(headers.get("Accept"), "application/entity-statement+jwt");
		});
		test("returns cached result on cache hit", async (t) => {
			const cache = new MemoryCache();
			const keys = await generateSigningKey("ES256");
			const jwt = await signEntityStatement(
				{ exp: Math.floor(Date.now() / 1000) + 60 },
				new SigningEntryFixture(keys.privateKey),
				{ typ: JwtTyp.EntityStatement },
			);
			let callCount = 0;
			const mockFetch = async () => {
				callCount++;
				return new Response(jwt, {
					status: 200,
					headers: { "Content-Type": "application/entity-statement+jwt" },
				});
			};
			const r1 = await fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
				storage: cacheStorage(cache),
			});
			t.true(isOk(r1));
			t.equal(callCount, 1);
			const r2 = await fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
				storage: cacheStorage(cache),
			});
			t.true(isOk(r2));
			t.equal(callCount, 1);
		});
		test("returns error on non-200 status", async (t) => {
			const mockFetch = async () => new Response("Not found", { status: 404 });
			const result = await fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
			});
			t.true(isErr(result));
			if (isErr(result)) t.equal(result.error.code, FederationErrorCode.NotFound);
		});
		test("rejects response with wrong Content-Type", async (t) => {
			const mockFetch = async () =>
				new Response("not-a-jwt", { status: 200, headers: { "Content-Type": "text/html" } });
			const result = await fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.equal(result.error.code, "ERR_NETWORK");
				t.true(result.error.description.includes("Content-Type"));
			}
		});
		test("accepts only an optional UTF-8 charset on Entity Statement lookups", async (t) => {
			const subject = "https://example.com" as EntityId;
			for (const [contentType, accepted] of [
				["application/entity-statement+jwt", true],
				["application/entity-statement+jwt;charset=UTF-8", true],
				['Application/Entity-Statement+JWT; Charset="utf-8"', true],
				["application/entity-statement+jwt;charset=iso-8859-1", false],
				["application/entity-statement+jwt;profile=example", false],
				["application/entity-statement+jwt;charset=utf-8;charset=utf-8", false],
				["application/entity-statement+jwt;", false],
				["application/jwt;charset=utf-8", false],
			] as const) {
				const options = {
					engine: testEngine,
					httpClient: async () =>
						new Response("original.jwt.bytes", {
							headers: { "Content-Type": contentType },
						}),
				};
				for (const result of [
					await fetchEntityConfiguration(subject, options),
					await fetchSubordinateStatement("https://superior.example/fetch", subject, options),
				]) {
					t.equal(result.ok, accepted, contentType);
					if (result.ok) t.equal(result.value, "original.jwt.bytes");
					else t.true(result.error.description.includes("Content-Type"));
				}
			}
		});
		test("rejects response with missing Content-Type", async (t) => {
			const mockFetch = async () => new Response("jwt-token", { status: 200 });
			const result = await fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.equal(result.error.code, "ERR_NETWORK");
				t.true(result.error.description.includes("Content-Type"));
			}
		});
		test("rejects response with text/plain Content-Type", async (t) => {
			const mockFetch = async () =>
				new Response("jwt-token", { status: 200, headers: { "Content-Type": "text/plain" } });
			const result = await fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
			});
			t.true(isErr(result));
			if (isErr(result)) {
				t.equal(result.error.code, "ERR_NETWORK");
				t.true(result.error.description.includes("Content-Type"));
			}
		});
		test("rejects response exceeding maxResponseBytes via Content-Length", async (t) => {
			const mockFetch = async () =>
				new Response("small body", {
					status: 200,
					headers: {
						"Content-Type": "application/entity-statement+jwt",
						"Content-Length": "999999",
					},
				});
			const result = await fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
				maxResponseBytes: 1024,
			});
			t.true(isErr(result));
			if (isErr(result)) t.true(result.error.description.includes("Response too large"));
		});
		test("rejects response exceeding maxResponseBytes via body length", async (t) => {
			const mockFetch = async () =>
				new Response("x".repeat(2048), {
					status: 200,
					headers: { "Content-Type": "application/entity-statement+jwt" },
				});
			const result = await fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
				maxResponseBytes: 1024,
			});
			t.true(isErr(result));
			if (isErr(result)) t.true(result.error.description.includes("Response too large"));
		});
		test("accepts response body exactly at limit", async (t) => {
			const limit = 1024;
			const mockFetch = async () =>
				new Response("x".repeat(limit), {
					status: 200,
					headers: { "Content-Type": "application/entity-statement+jwt" },
				});
			t.true(
				isOk(
					await fetchEntityConfiguration("https://example.com" as EntityId, {
						engine: testEngine,
						httpClient: mockFetch,
						maxResponseBytes: limit,
					}),
				),
			);
		});
		test("rejects response body 1 byte over limit when streamed", async (t) => {
			const limit = 1024;
			const encoded = new TextEncoder().encode("x".repeat(limit + 1));
			const stream = new ReadableStream<Uint8Array>({
				start(c) {
					c.enqueue(encoded);
					c.close();
				},
			});
			const mockFetch = async () =>
				new Response(stream, {
					status: 200,
					headers: { "Content-Type": "application/entity-statement+jwt" },
				});
			const result = await fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
				maxResponseBytes: limit,
			});
			t.true(isErr(result));
			if (isErr(result)) t.true(result.error.description.includes("Response too large"));
		});
		test("rejects spoofed Content-Length with oversized streaming body", async (t) => {
			const limit = 1024;
			const encoded = new TextEncoder().encode("x".repeat(limit + 100));
			const stream = new ReadableStream<Uint8Array>({
				start(c) {
					c.enqueue(encoded);
					c.close();
				},
			});
			const mockFetch = async () =>
				new Response(stream, {
					status: 200,
					headers: { "Content-Type": "application/entity-statement+jwt", "Content-Length": "10" },
				});
			const result = await fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
				maxResponseBytes: limit,
			});
			t.true(isErr(result));
			if (isErr(result)) t.true(result.error.description.includes("Response too large"));
		});
		test("returns timeout error on abort", async (t) => {
			const mockFetch = async (_url: string | URL | Request, init?: RequestInit) =>
				new Promise<Response>((_, reject) => {
					if (init?.signal)
						init.signal.addEventListener("abort", () =>
							reject(new DOMException("Aborted", "AbortError")),
						);
				});
			const controller = new AbortController();
			const promise = fetchEntityConfiguration("https://example.com" as EntityId, {
				engine: testEngine,
				httpClient: mockFetch,
				signal: controller.signal,
				httpTimeoutMs: 60000,
			});
			controller.abort();
			const result = await promise;
			t.true(isErr(result));
			if (isErr(result)) t.equal(result.error.code, "ERR_TIMEOUT");
		});
	});
	module("core / fetchEntityConfiguration — SSRF protection", () => {
		const ssrfNeverCalled = async () => {
			throw new Error("should not be called");
		};
		test("rejects HTTP (non-HTTPS) entity ID", async (t) => {
			const result = await fetchEntityConfiguration("http://example.com" as EntityId, {
				engine: testEngine,
				httpClient: ssrfNeverCalled,
			});
			t.true(isErr(result));
			if (isErr(result)) t.true(result.error.description.includes("HTTPS"));
		});
		test("rejects private IP 127.0.0.1", async (t) => {
			const result = await fetchEntityConfiguration("https://127.0.0.1" as EntityId, {
				engine: testEngine,
				httpClient: ssrfNeverCalled,
			});
			t.true(isErr(result));
			if (isErr(result)) t.true(result.error.description.includes("special-use address"));
		});
		test("rejects private IP 10.0.0.1", async (t) => {
			t.true(
				isErr(
					await fetchEntityConfiguration("https://10.0.0.1" as EntityId, {
						engine: testEngine,
						httpClient: ssrfNeverCalled,
					}),
				),
			);
		});
		test("rejects private IP 172.16.0.1", async (t) => {
			t.true(
				isErr(
					await fetchEntityConfiguration("https://172.16.0.1" as EntityId, {
						engine: testEngine,
						httpClient: ssrfNeverCalled,
					}),
				),
			);
		});
		test("rejects private IP 192.168.1.1", async (t) => {
			t.true(
				isErr(
					await fetchEntityConfiguration("https://192.168.1.1" as EntityId, {
						engine: testEngine,
						httpClient: ssrfNeverCalled,
					}),
				),
			);
		});
		test("rejects URL with credentials", async (t) => {
			const result = await fetchEntityConfiguration("https://user:pass@example.com" as EntityId, {
				engine: testEngine,
				httpClient: ssrfNeverCalled,
			});
			t.true(isErr(result));
			if (isErr(result)) t.true(result.error.description.includes("credentials"));
		});
		test("rejects URL exceeding 2048 characters", async (t) => {
			const longId = `https://example.com/${"a".repeat(2048)}` as EntityId;
			const result = await fetchEntityConfiguration(longId, {
				engine: testEngine,
				httpClient: ssrfNeverCalled,
			});
			t.true(isErr(result));
			if (isErr(result)) t.true(result.error.description.includes("2048"));
		});
	});
	module("core / fetchSubordinateStatement — SSRF protection", () => {
		const ssrf2NeverCalled = async () => {
			throw new Error("should not be called");
		};
		test("rejects HTTP fetch endpoint", async (t) => {
			const result = await fetchSubordinateStatement(
				"http://example.com/federation_fetch",
				"https://sub.example.com" as EntityId,
				{ engine: testEngine, httpClient: ssrf2NeverCalled },
			);
			t.true(isErr(result));
		});
		test("rejects private IP fetch endpoint", async (t) => {
			const result = await fetchSubordinateStatement(
				"https://192.168.1.1/federation_fetch",
				"https://sub.example.com" as EntityId,
				{ engine: testEngine, httpClient: ssrf2NeverCalled },
			);
			t.true(isErr(result));
		});
	});
	module("core / fetchSubordinateStatement", () => {
		test("constructs URL with ?sub= query parameter", async (t) => {
			let capturedUrl = "";
			const mockFetch = async (url: string | URL | Request) => {
				capturedUrl = url.toString();
				return new Response("jwt", {
					status: 200,
					headers: { "Content-Type": "application/entity-statement+jwt" },
				});
			};
			const result = await fetchSubordinateStatement(
				"https://superior.example.com/federation_fetch",
				"https://subject.example.com" as EntityId,
				{ engine: testEngine, httpClient: mockFetch },
			);
			t.true(isOk(result));
			t.true(capturedUrl.includes("sub=https%3A%2F%2Fsubject.example.com"));
		});
		test("returns error for non-200 response", async (t) => {
			const mockFetch = async () => new Response("Error", { status: 500 });
			const result = await fetchSubordinateStatement(
				"https://superior.example.com/federation_fetch",
				"https://subject.example.com" as EntityId,
				{ engine: testEngine, httpClient: mockFetch },
			);
			t.true(isErr(result));
		});
	});
	module("core / ipv4ToInt", () => {
		test("converts valid IPv4 addresses", (t) => {
			t.equal(ipv4ToInt("0.0.0.0"), 0x00000000);
			t.equal(ipv4ToInt("127.0.0.1"), 0x7f000001);
			t.equal(ipv4ToInt("10.0.0.1"), 0x0a000001);
			t.equal(ipv4ToInt("255.255.255.255"), 0xffffffff);
			t.equal(ipv4ToInt("8.8.8.8"), 0x08080808);
		});
		test("returns -1 for non-IPv4 strings", (t) => {
			t.equal(ipv4ToInt("not-an-ip"), -1);
			t.equal(ipv4ToInt("::1"), -1);
			t.equal(ipv4ToInt("256.0.0.1"), -1);
			t.equal(ipv4ToInt("1.2.3"), -1);
		});
	});
	module("core / isSpecialUseIPv4", () => {
		test("blocks 0.0.0.0/8 — This network", (t) => {
			t.true(isSpecialUseIPv4("0.0.0.0"));
			t.true(isSpecialUseIPv4("0.1.2.3"));
			t.true(isSpecialUseIPv4("0.255.255.255"));
		});
		test("blocks 10.0.0.0/8 — Private", (t) => {
			t.true(isSpecialUseIPv4("10.0.0.0"));
			t.true(isSpecialUseIPv4("10.0.0.1"));
			t.true(isSpecialUseIPv4("10.255.255.255"));
		});
		test("blocks 100.64.0.0/10 — Shared Address Space", (t) => {
			t.true(isSpecialUseIPv4("100.64.0.0"));
			t.true(isSpecialUseIPv4("100.64.0.1"));
			t.true(isSpecialUseIPv4("100.127.255.255"));
			t.false(isSpecialUseIPv4("100.63.255.255"));
			t.false(isSpecialUseIPv4("100.128.0.0"));
		});
		test("blocks 127.0.0.0/8 — Loopback", (t) => {
			t.true(isSpecialUseIPv4("127.0.0.1"));
			t.true(isSpecialUseIPv4("127.255.255.255"));
		});
		test("blocks 169.254.0.0/16 — Link-local", (t) => {
			t.true(isSpecialUseIPv4("169.254.0.0"));
			t.true(isSpecialUseIPv4("169.254.1.1"));
			t.true(isSpecialUseIPv4("169.254.255.255"));
		});
		test("blocks 172.16.0.0/12 — Private", (t) => {
			t.true(isSpecialUseIPv4("172.16.0.0"));
			t.true(isSpecialUseIPv4("172.16.0.1"));
			t.true(isSpecialUseIPv4("172.31.255.255"));
			t.false(isSpecialUseIPv4("172.15.255.255"));
			t.false(isSpecialUseIPv4("172.32.0.0"));
		});
		test("blocks 192.0.0.0/24 — IETF Protocol Assignments", (t) => {
			t.true(isSpecialUseIPv4("192.0.0.0"));
			t.true(isSpecialUseIPv4("192.0.0.255"));
		});
		test("blocks 192.0.2.0/24 — TEST-NET-1 (documentation)", (t) => {
			t.true(isSpecialUseIPv4("192.0.2.0"));
			t.true(isSpecialUseIPv4("192.0.2.1"));
			t.true(isSpecialUseIPv4("192.0.2.255"));
		});
		test("blocks 192.88.99.0/24 — 6to4 Relay Anycast", (t) => {
			t.true(isSpecialUseIPv4("192.88.99.0"));
			t.true(isSpecialUseIPv4("192.88.99.255"));
		});
		test("blocks 192.168.0.0/16 — Private", (t) => {
			t.true(isSpecialUseIPv4("192.168.0.0"));
			t.true(isSpecialUseIPv4("192.168.1.1"));
			t.true(isSpecialUseIPv4("192.168.255.255"));
		});
		test("blocks 198.18.0.0/15 — Benchmarking", (t) => {
			t.true(isSpecialUseIPv4("198.18.0.0"));
			t.true(isSpecialUseIPv4("198.19.255.255"));
			t.false(isSpecialUseIPv4("198.17.255.255"));
			t.false(isSpecialUseIPv4("198.20.0.0"));
		});
		test("blocks 198.51.100.0/24 — TEST-NET-2 (documentation)", (t) => {
			t.true(isSpecialUseIPv4("198.51.100.0"));
			t.true(isSpecialUseIPv4("198.51.100.255"));
		});
		test("blocks 203.0.113.0/24 — TEST-NET-3 (documentation)", (t) => {
			t.true(isSpecialUseIPv4("203.0.113.0"));
			t.true(isSpecialUseIPv4("203.0.113.255"));
		});
		test("blocks 224.0.0.0/4 — Multicast", (t) => {
			t.true(isSpecialUseIPv4("224.0.0.0"));
			t.true(isSpecialUseIPv4("239.255.255.255"));
		});
		test("blocks 240.0.0.0/4 — Reserved", (t) => {
			t.true(isSpecialUseIPv4("240.0.0.0"));
			t.true(isSpecialUseIPv4("254.255.255.255"));
		});
		test("blocks 255.255.255.255/32 — Limited Broadcast", (t) => {
			t.true(isSpecialUseIPv4("255.255.255.255"));
		});
		test("allows public unicast addresses", (t) => {
			t.false(isSpecialUseIPv4("8.8.8.8"));
			t.false(isSpecialUseIPv4("1.1.1.1"));
			t.false(isSpecialUseIPv4("93.184.216.34"));
			t.false(isSpecialUseIPv4("208.67.222.222"));
		});
	});
	module("core / expandIPv6", () => {
		test("expands :: (all zeros)", (t) => {
			t.equal(expandIPv6("::"), "00000000000000000000000000000000");
		});
		test("expands ::1 (loopback)", (t) => {
			t.equal(expandIPv6("::1"), "00000000000000000000000000000001");
		});
		test("expands full address without ::", (t) => {
			t.equal(
				expandIPv6("2001:0db8:0000:0000:0000:0000:0000:0001"),
				"20010db8000000000000000000000001",
			);
		});
		test("expands address with :: in the middle", (t) => {
			t.equal(expandIPv6("fe80::1"), "fe800000000000000000000000000001");
		});
		test("handles IPv4-mapped notation ::ffff:192.168.1.1", (t) => {
			t.equal(expandIPv6("::ffff:192.168.1.1"), "00000000000000000000ffffc0a80101");
		});
		test("returns empty string for invalid addresses", (t) => {
			t.equal(expandIPv6("not-an-ipv6"), "");
			t.equal(expandIPv6("::1::2"), "");
		});
	});
	module("core / isSpecialUseIPv6", () => {
		test("blocks :: — Unspecified Address", (t) => {
			t.true(isSpecialUseIPv6("::"));
		});
		test("blocks ::1 — Loopback", (t) => {
			t.true(isSpecialUseIPv6("::1"));
		});
		test("blocks ::ffff:0:0/96 — IPv4-mapped (any IPv4)", (t) => {
			t.true(isSpecialUseIPv6("::ffff:192.168.1.1"));
			t.true(isSpecialUseIPv6("::ffff:10.0.0.1"));
			t.true(isSpecialUseIPv6("::ffff:8.8.8.8"));
		});
		test("blocks 64:ff9b::/96 — IPv4/IPv6 translation", (t) => {
			t.true(isSpecialUseIPv6("64:ff9b::1"));
			t.true(isSpecialUseIPv6("64:ff9b::192.0.2.1"));
		});
		test("blocks 64:ff9b:1::/48 — IPv4/IPv6 translation", (t) => {
			t.true(isSpecialUseIPv6("64:ff9b:1::"));
			t.true(isSpecialUseIPv6("64:ff9b:1:0:0:0:0:1"));
		});
		test("blocks 100::/64 — Discard-only", (t) => {
			t.true(isSpecialUseIPv6("100::1"));
			t.true(isSpecialUseIPv6("100:0:0:0::1"));
			t.false(isSpecialUseIPv6("100:1::"));
		});
		test("blocks 2001::/23 — IETF Protocol Assignments (second group 0000–01ff)", (t) => {
			t.true(isSpecialUseIPv6("2001::1"));
			t.true(isSpecialUseIPv6("2001:1::"));
			t.true(isSpecialUseIPv6("2001:1ff::"));
			t.false(isSpecialUseIPv6("2001:200::"));
		});
		test("blocks 2001:db8::/32 — Documentation (separate entry)", (t) => {
			t.true(isSpecialUseIPv6("2001:db8::1"));
			t.true(isSpecialUseIPv6("2001:db8:85a3::8a2e:370:7334"));
		});
		test("blocks 2002::/16 — 6to4", (t) => {
			t.true(isSpecialUseIPv6("2002::1"));
			t.true(isSpecialUseIPv6("2002:c000:204::"));
		});
		test("blocks fc00::/7 — Unique-Local (fc::/8 and fd::/8)", (t) => {
			t.true(isSpecialUseIPv6("fc00::1"));
			t.true(isSpecialUseIPv6("fd00::1"));
			t.true(isSpecialUseIPv6("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
			t.false(isSpecialUseIPv6("fe00::1"));
		});
		test("blocks fe80::/10 — Link-local Unicast", (t) => {
			t.true(isSpecialUseIPv6("fe80::1"));
			t.true(isSpecialUseIPv6("fe80::dead:beef"));
			t.true(isSpecialUseIPv6("fe8f::1"));
			t.true(isSpecialUseIPv6("fe90::1"));
			t.true(isSpecialUseIPv6("fea0::1"));
			t.true(isSpecialUseIPv6("feb0::1"));
			t.true(isSpecialUseIPv6("febf::1"));
			t.false(isSpecialUseIPv6("fec0::1"));
		});
		test("blocks ff00::/8 — Multicast", (t) => {
			t.true(isSpecialUseIPv6("ff02::1"));
			t.true(isSpecialUseIPv6("ff02::2"));
			t.true(isSpecialUseIPv6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
		});
		test("allows public global unicast addresses", (t) => {
			t.false(isSpecialUseIPv6("2607:f8b0:4004:800::200e"));
			t.false(isSpecialUseIPv6("2a00:1450:4001:81e::200e"));
			t.false(isSpecialUseIPv6("2606:4700:4700::1111"));
			t.false(isSpecialUseIPv6("2001:4860:4860::8888"));
		});
	});
	module("core / isSpecialUseIP", () => {
		test("dispatches to isSpecialUseIPv4 for IPv4 addresses", (t) => {
			t.true(isSpecialUseIP("10.0.0.1"));
			t.false(isSpecialUseIP("8.8.8.8"));
		});
		test("dispatches to isSpecialUseIPv6 for bare IPv6 addresses", (t) => {
			t.true(isSpecialUseIP("::1"));
			t.false(isSpecialUseIP("2607:f8b0:4004:800::200e"));
		});
		test("handles bracketed IPv6 literals from URL hostnames", (t) => {
			t.true(isSpecialUseIP("[::1]"));
			t.true(isSpecialUseIP("[fe80::1]"));
			t.true(isSpecialUseIP("[fc00::1]"));
			t.false(isSpecialUseIP("[2607:f8b0:4004:800::200e]"));
		});
	});
	module("core / validateFetchUrl — IANA special-use IP blocking", () => {
		test("rejects IPv6 loopback literal [::1]", (t) => {
			const r = validateFetchUrl("https://[::1]/.well-known/openid-federation");
			t.true(isErr(r));
			if (isErr(r)) t.true(r.error.description.includes("special-use address"));
		});
		test("rejects IPv6 link-local literal [fe80::1]", (t) => {
			const r = validateFetchUrl("https://[fe80::1]/.well-known/openid-federation");
			t.true(isErr(r));
			if (isErr(r)) t.true(r.error.description.includes("special-use address"));
		});
		test("rejects IPv6 ULA literal [fc00::1]", (t) => {
			t.true(isErr(validateFetchUrl("https://[fc00::1]/.well-known/openid-federation")));
		});
		test("rejects documentation address [2001:db8::1]", (t) => {
			t.true(isErr(validateFetchUrl("https://[2001:db8::1]/.well-known/openid-federation")));
		});
		test("rejects IANA ranges not in old DEFAULT_BLOCKED_CIDRS — 100.64.0.1 (shared space)", (t) => {
			const r = validateFetchUrl("https://100.64.0.1/.well-known/openid-federation");
			t.true(isErr(r));
			if (isErr(r)) t.true(r.error.description.includes("special-use address"));
		});
		test("rejects 192.0.2.1 (TEST-NET-1, not in old blocklist)", (t) => {
			t.true(isErr(validateFetchUrl("https://192.0.2.1/.well-known/openid-federation")));
		});
		test("accepts public IPv6 address", (t) => {
			t.true(
				isOk(validateFetchUrl("https://[2607:f8b0:4004:800::200e]/.well-known/openid-federation")),
			);
		});
		test("user-supplied blockedCIDRs are additive and still reported as blocked CIDR range", (t) => {
			const r = validateFetchUrl("https://203.0.114.1/.well-known/openid-federation", {
				blockedCIDRs: ["203.0.114.0/24"],
			});
			t.true(isErr(r));
			if (isErr(r)) t.true(r.error.description.includes("blocked CIDR range"));
		});
	});
};
