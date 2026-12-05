import type QUnit from "qunit";
import { FederationErrorCode, InternalErrorCode } from "../../../../packages/core/src/constants.js";
import { fetchExtendedSubordinatesList } from "../../../../packages/core/src/federation-api/index.js";
import { toPublicError } from "../../../../packages/core/src/http.js";
import {
	EXTENDED_LIST_SUPPORTED_CLAIMS,
	ExtendedListClaim,
	ExtendedListEntitySchema,
	ExtendedListQuerySchema,
	ExtendedListResponseSchema,
} from "../../../../packages/core/src/schemas/extended-list.js";
import type { HttpClient } from "../../../../packages/core/src/types.js";
import { testEngine } from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── extended subordinate listing — schemas ─────────────────────────
	module("core / ExtendedListClaim", () => {
		test("exposes the documented supported claim set", (t) => {
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.SubordinateStatement));
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.Iss));
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.Sub));
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.Iat));
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.Exp));
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.Jwks));
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.Metadata));
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.MetadataPolicy));
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.Constraints));
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.Crit));
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.MetadataPolicyCrit));
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.TrustMarks));
			t.true(EXTENDED_LIST_SUPPORTED_CLAIMS.has(ExtendedListClaim.SourceEndpoint));
			t.equal(EXTENDED_LIST_SUPPORTED_CLAIMS.size, 13);
		});
	});

	module("core / ExtendedListQuerySchema", () => {
		test("preserves finite decimal NumericDates and rejects malformed values", (t) => {
			for (const raw of ["0", "001500", "1500.5", "-0.5", "1.5005e3", "1E-7"]) {
				const parsed = ExtendedListQuerySchema.safeParse({
					updated_after: raw,
					updated_before: raw,
				});
				t.true(parsed.success, raw);
				if (parsed.success) {
					t.equal(parsed.data.updated_after, Number(raw));
					t.equal(parsed.data.updated_before, Number(raw));
				}
			}
			for (const raw of [
				"",
				" ",
				" 1",
				"1 ",
				"1\n",
				"1\r\n",
				"0x10",
				"1.5junk",
				"NaN",
				"Infinity",
				"-Infinity",
				"1e309",
				"+1",
				".5",
				"1.",
			]) {
				for (const field of ["updated_after", "updated_before"]) {
					t.false(ExtendedListQuerySchema.safeParse({ [field]: raw }).success, `${field}=${raw}`);
				}
			}
		});
		test("preserves opaque cursors and repeated trust mark types", (t) => {
			const query = {
				from: "opaque +/=cursor",
				trust_mark_type: ["https://marks.example/a", "https://marks.example/b"],
			};
			const parsed = ExtendedListQuerySchema.safeParse(query);
			t.true(parsed.success);
			if (parsed.success) t.deepEqual(parsed.data, query);
			t.true(
				ExtendedListQuerySchema.safeParse({ trust_mark_type: "https://marks.example/a" }).success,
			);
		});
		test("accepts an empty query", (t) => {
			const parsed = ExtendedListQuerySchema.safeParse({});
			t.true(parsed.success);
		});
		test("coerces limit to positive integer", (t) => {
			const parsed = ExtendedListQuerySchema.safeParse({ limit: "25" });
			t.true(parsed.success);
			if (parsed.success) t.equal(parsed.data.limit, 25);
		});
		test("rejects zero and negative limit", (t) => {
			t.false(ExtendedListQuerySchema.safeParse({ limit: "0" }).success);
			t.false(ExtendedListQuerySchema.safeParse({ limit: "-3" }).success);
			t.false(ExtendedListQuerySchema.safeParse({ limit: "abc" }).success);
		});
		test("coerces audit_timestamps boolean from string", (t) => {
			const yes = ExtendedListQuerySchema.safeParse({ audit_timestamps: "true" });
			const no = ExtendedListQuerySchema.safeParse({ audit_timestamps: "false" });
			t.true(yes.success);
			t.true(no.success);
			if (yes.success) t.true(yes.data.audit_timestamps);
			if (no.success) t.false(no.data.audit_timestamps);
		});
		test("rejects non-NumericDate updated_after", (t) => {
			t.false(ExtendedListQuerySchema.safeParse({ updated_after: "yesterday" }).success);
		});
		test("accepts a NumericDate updated_after", (t) => {
			const parsed = ExtendedListQuerySchema.safeParse({ updated_after: "1700000000" });
			t.true(parsed.success);
			if (parsed.success) t.equal(parsed.data.updated_after, 1_700_000_000);
		});
		test("accepts repeated entity_type values as array", (t) => {
			const parsed = ExtendedListQuerySchema.safeParse({
				entity_type: ["openid_provider", "openid_relying_party"],
			});
			t.true(parsed.success);
		});
		test("accepts claims as array of strings", (t) => {
			const parsed = ExtendedListQuerySchema.safeParse({
				claims: ["subordinate_statement", "trust_marks"],
			});
			t.true(parsed.success);
		});
	});

	module("core / ExtendedListEntitySchema", () => {
		test("accepts finite fractional and negative audit timestamps", (t) => {
			const entry = { id: "https://a.example.com", registered: -0.5, updated: 1500.5 };
			const parsed = ExtendedListEntitySchema.safeParse(entry);
			t.true(parsed.success);
			if (parsed.success) t.deepEqual<unknown>(parsed.data, entry);
			for (const value of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
				for (const field of ["registered", "updated"]) {
					t.false(ExtendedListEntitySchema.safeParse({ ...entry, [field]: value }).success);
				}
			}
		});
		test("requires id", (t) => {
			t.false(ExtendedListEntitySchema.safeParse({}).success);
		});
		test("accepts id-only entry (subordinate_statement is optional)", (t) => {
			t.true(ExtendedListEntitySchema.safeParse({ id: "https://a.example.com" }).success);
		});
		test("accepts subordinate_statement string", (t) => {
			t.true(
				ExtendedListEntitySchema.safeParse({
					id: "https://a.example.com",
					subordinate_statement: "eyJ.payload.sig",
				}).success,
			);
		});
		test("accepts audit timestamps", (t) => {
			t.true(
				ExtendedListEntitySchema.safeParse({
					id: "https://a.example.com",
					registered: 1_700_000_000,
					updated: 1_700_000_100,
				}).success,
			);
		});
		test("preserves unknown claims (loose object)", (t) => {
			const parsed = ExtendedListEntitySchema.safeParse({
				id: "https://a.example.com",
				trust_marks: [{ id: "x", trust_mark: "y" }],
			});
			t.true(parsed.success);
			if (parsed.success) {
				t.deepEqual((parsed.data as Record<string, unknown>).trust_marks, [
					{ id: "x", trust_mark: "y" },
				]);
			}
		});
	});

	module("core / ExtendedListResponseSchema", () => {
		test("preserves opaque next cursors without Entity Identifier validation", (t) => {
			const response = { immediate_subordinate_entities: [], next: "opaque +/=cursor" };
			const parsed = ExtendedListResponseSchema.safeParse(response);
			t.true(parsed.success);
			if (parsed.success) t.deepEqual(parsed.data, response);
		});
		test("requires immediate_subordinate_entities array", (t) => {
			t.false(ExtendedListResponseSchema.safeParse({}).success);
		});
		test("accepts response without next", (t) => {
			t.true(ExtendedListResponseSchema.safeParse({ immediate_subordinate_entities: [] }).success);
		});
		test("accepts response with next present", (t) => {
			t.true(
				ExtendedListResponseSchema.safeParse({
					immediate_subordinate_entities: [{ id: "https://a.example.com" }],
					next: "https://b.example.com",
				}).success,
			);
		});
		test("rejects non-string next", (t) => {
			t.false(
				ExtendedListResponseSchema.safeParse({
					immediate_subordinate_entities: [],
					next: 123,
				}).success,
			);
		});
	});

	// ── extended subordinate listing — client ──────────────────────────
	module("core / fetchExtendedSubordinatesList", () => {
		test("cancels rejected response bodies and preserves errors when cancellation fails", async (t) => {
			const endpoint = "https://ta.example.com/extended";
			for (const [status, contentType, description] of [
				[500, "application/json", `HTTP 500 from ${endpoint}`],
				[503, "text/plain", `HTTP 503 from ${endpoint}`],
				[
					200,
					"text/plain",
					`Unexpected Content-Type 'text/plain' from ${endpoint}, expected 'application/json'`,
				],
				[
					200,
					undefined,
					`Unexpected Content-Type '<missing>' from ${endpoint}, expected 'application/json'`,
				],
				[
					200,
					"application/json; charset=utf-8",
					`Unexpected Content-Type 'application/json; charset=utf-8' from ${endpoint}, expected 'application/json'`,
				],
			] as const) {
				for (const failCancellation of [false, true]) {
					let cancelled = false;
					let read = false;
					const body = new ReadableStream<Uint8Array>(
						{
							pull() {
								read = true;
							},
							cancel() {
								cancelled = true;
								if (failCancellation) return Promise.reject(new Error("Cancellation failed"));
							},
						},
						{ highWaterMark: 0 },
					);
					const result = await fetchExtendedSubordinatesList(endpoint, undefined, {
						engine: testEngine,
						httpClient: async () =>
							new Response(body, {
								status,
								headers: contentType === undefined ? {} : { "Content-Type": contentType },
							}),
					});
					t.true(cancelled, `${status} ${contentType}: cancel requested`);
					t.false(read, "rejected body is not consumed");
					t.deepEqual(result, {
						ok: false,
						error: { code: InternalErrorCode.Network, description },
					});
					if (!cancelled) await body.cancel().catch(() => {});
				}
			}
		});
		test("preserves early-return errors for responses without a body", async (t) => {
			const endpoint = "https://ta.example.com/extended";
			for (const [status, description] of [
				[500, `HTTP 500 from ${endpoint}`],
				[200, `Unexpected Content-Type '<missing>' from ${endpoint}, expected 'application/json'`],
			] as const) {
				const result = await fetchExtendedSubordinatesList(endpoint, undefined, {
					engine: testEngine,
					httpClient: async () => new Response(null, { status }),
				});
				t.deepEqual(result, { ok: false, error: { code: InternalErrorCode.Network, description } });
			}
		});
		test("round-trips fractional and negative NumericDates", async (t) => {
			const entry = { id: "https://a.example.com", registered: -0.5, updated: 1500.5 };
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/extended",
				{
					updatedAfter: -0.5,
					updatedBefore: 1500.5,
				},
				{
					engine: testEngine,
					httpClient: async (input) => {
						const params = new URL(String(input)).searchParams;
						t.equal(params.get("updated_after"), "-0.5");
						t.equal(params.get("updated_before"), "1500.5");
						return new Response(JSON.stringify({ immediate_subordinate_entities: [entry] }), {
							headers: { "Content-Type": "application/json" },
						});
					},
				},
			);
			t.true(result.ok);
			if (result.ok) t.deepEqual<unknown>(result.value.immediate_subordinate_entities, [entry]);
		});
		test("times out and cancels a stalled JSON 404 body", async (t) => {
			let closeBody = () => {};
			let cancelled = false;
			const body = new ReadableStream<Uint8Array>({
				start(controller) {
					closeBody = () => controller.close();
				},
				cancel() {
					cancelled = true;
				},
			});
			const fallback = setTimeout(closeBody, 200);
			try {
				const result = await fetchExtendedSubordinatesList(
					"https://ta.example.com/extended",
					undefined,
					{
						engine: testEngine,
						httpTimeoutMs: 10,
						httpClient: async () =>
							new Response(body, { status: 404, headers: { "Content-Type": "application/json" } }),
					},
				);
				t.false(result.ok);
				if (!result.ok) t.equal(result.error.code, InternalErrorCode.Timeout);
				t.true(
					cancelled,
					"the pending body is cancelled even when the injected client ignores abort",
				);
			} finally {
				clearTimeout(fallback);
			}
		});

		test("caller cancellation interrupts a stalled JSON 404 body", async (t) => {
			const abort = new AbortController();
			let closeBody = () => {};
			let cancelled = false;
			const body = new ReadableStream<Uint8Array>({
				start(controller) {
					closeBody = () => controller.close();
				},
				cancel() {
					cancelled = true;
				},
			});
			const fallback = setTimeout(closeBody, 200);
			const cancel = setTimeout(() => abort.abort(), 10);
			try {
				const result = await fetchExtendedSubordinatesList(
					"https://ta.example.com/extended",
					undefined,
					{
						engine: testEngine,
						signal: abort.signal,
						httpClient: async () =>
							new Response(body, { status: 404, headers: { "Content-Type": "application/json" } }),
					},
				);
				t.false(result.ok);
				if (!result.ok) t.equal(result.error.code, InternalErrorCode.Timeout);
				t.true(cancelled);
			} finally {
				clearTimeout(cancel);
				clearTimeout(fallback);
			}
		});

		test("rejects and cancels oversized JSON 404 bodies with absent or false lengths", async (t) => {
			const payload = new TextEncoder().encode(
				JSON.stringify({ error: "page_not_found", error_description: "é".repeat(1024) }),
			);
			for (const contentLength of [undefined, "1", String(payload.length)]) {
				let offset = 0;
				let cancelled = false;
				const body = new ReadableStream<Uint8Array>({
					pull(controller) {
						if (offset >= payload.length) {
							controller.close();
							return;
						}
						controller.enqueue(payload.slice(offset, offset + 32));
						offset += 32;
					},
					cancel() {
						cancelled = true;
					},
				});
				const result = await fetchExtendedSubordinatesList(
					"https://ta.example.com/extended",
					undefined,
					{
						engine: testEngine,
						maxResponseBytes: 64,
						httpClient: async () =>
							new Response(body, {
								status: 404,
								headers: {
									"Content-Type": "application/json",
									...(contentLength === undefined ? {} : { "Content-Length": contentLength }),
								},
							}),
					},
				);
				t.false(result.ok);
				if (!result.ok) {
					t.equal(result.error.code, InternalErrorCode.Network);
					t.true(result.error.description.includes("exceeds"));
				}
				t.true(cancelled);
				t.true(offset < payload.length, "the entire oversized payload is not consumed");
			}
		});

		test("accepts JSON 404 bodies exactly at the byte limit", async (t) => {
			const description = "Unknown cursor é";
			const payload = new TextEncoder().encode(
				JSON.stringify({ error: "page_not_found", error_description: description }),
			);
			let offset = 0;
			const body = new ReadableStream<Uint8Array>({
				pull(controller) {
					if (offset === payload.length) controller.close();
					else controller.enqueue(payload.slice(offset, ++offset));
				},
			});
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/extended",
				undefined,
				{
					engine: testEngine,
					maxResponseBytes: payload.length,
					httpClient: async () =>
						new Response(body, { status: 404, headers: { "Content-Type": "application/json" } }),
				},
			);
			t.false(result.ok);
			if (!result.ok) {
				t.equal(result.error.code, FederationErrorCode.PageNotFound);
				t.equal(result.error.description, description);
			}
		});

		test("does not consume a non-JSON 404 body", async (t) => {
			let cancelled = false;
			let read = false;
			const response = new Response(
				new ReadableStream<Uint8Array>(
					{
						pull() {
							read = true;
						},
						cancel() {
							cancelled = true;
						},
					},
					{ highWaterMark: 0 },
				),
				{
					status: 404,
					headers: { "Content-Type": "text/html" },
				},
			);
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/extended",
				undefined,
				{ engine: testEngine, httpTimeoutMs: 10, httpClient: async () => response },
			);
			t.false(result.ok);
			if (!result.ok) t.equal(result.error.code, InternalErrorCode.Network);
			t.false(read);
			t.true(cancelled);
		});

		test("preserves empty claims, repeated mark types and opaque response cursors", async (t) => {
			const types = ["https://marks.example/a", "https://marks.example/b"];
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/extended",
				{ from: "opaque +/=cursor", claims: [], trustMarkType: types },
				{
					engine: testEngine,
					httpClient: async (input) => {
						const url = new URL(String(input));
						t.equal(url.searchParams.get("from"), "opaque +/=cursor");
						t.true(url.searchParams.has("claims"));
						t.equal(url.searchParams.get("claims"), "");
						t.deepEqual(url.searchParams.getAll("trust_mark_type"), types);
						return new Response(
							JSON.stringify({ immediate_subordinate_entities: [], next: "next +/=" }),
							{
								headers: { "Content-Type": "application/json" },
							},
						);
					},
				},
			);
			t.true(result.ok);
			if (result.ok) t.equal(result.value.next, "next +/=");
		});

		test("preserves page_not_found errors from JSON 404 responses", async (t) => {
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/extended",
				{ from: "unknown +/=" },
				{
					engine: testEngine,
					httpClient: async () =>
						new Response(
							JSON.stringify({
								error: "page_not_found",
								error_description: "Unknown continuation cursor",
							}),
							{ status: 404, headers: { "Content-Type": "application/json" } },
						),
				},
			);
			t.false(result.ok);
			if (!result.ok) {
				t.equal(result.error.code, FederationErrorCode.PageNotFound);
				t.equal(result.error.description, "Unknown continuation cursor");
				t.equal(toPublicError(result.error).status, 404);
			}
		});

		test("keeps unrelated or non-JSON 404 responses as network errors", async (t) => {
			for (const [body, contentType] of [
				[JSON.stringify({ error: "not_found" }), "application/json"],
				[JSON.stringify({ error: "page_not_found" }), "text/plain"],
				["not json", "application/json"],
			]) {
				const result = await fetchExtendedSubordinatesList(
					"https://ta.example.com/extended",
					undefined,
					{
						engine: testEngine,
						httpClient: async () =>
							new Response(body, { status: 404, headers: { "Content-Type": contentType! } }),
					},
				);
				t.false(result.ok);
				if (!result.ok) t.equal(result.error.code, InternalErrorCode.Network);
			}
		});
		test("happy path: returns parsed response with entity ids", async (t) => {
			const body = {
				immediate_subordinate_entities: [
					{ id: "https://a.example.com" },
					{ id: "https://b.example.com" },
				],
			};
			const httpClient: HttpClient = async () =>
				new Response(JSON.stringify(body), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				undefined,
				{ engine: testEngine, httpClient },
			);
			t.true(result.ok);
			if (result.ok) {
				t.equal(result.value.immediate_subordinate_entities.length, 2);
				t.equal(result.value.immediate_subordinate_entities[0]?.id, "https://a.example.com");
				t.equal(result.value.next, undefined);
			}
		});

		test("passes all extended params on the URL", async (t) => {
			let capturedUrl = "";
			const httpClient: HttpClient = async (input) => {
				capturedUrl = typeof input === "string" ? input : (input as URL).toString();
				return new Response(JSON.stringify({ immediate_subordinate_entities: [] }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			};
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				{
					from: "opaque +/=cursor",
					limit: 50,
					updatedAfter: 1_700_000_000,
					updatedBefore: 1_700_000_500,
					auditTimestamps: true,
					claims: [ExtendedListClaim.SubordinateStatement, ExtendedListClaim.TrustMarks],
					entityType: ["openid_provider", "openid_relying_party"],
					trustMarked: true,
					trustMarkType: "https://ta.example.com/marks/audited",
					intermediate: false,
				},
				{ engine: testEngine, httpClient },
			);
			t.true(result.ok);
			const url = new URL(capturedUrl);
			t.equal(url.searchParams.get("from"), "opaque +/=cursor");
			t.equal(url.searchParams.get("limit"), "50");
			t.equal(url.searchParams.get("updated_after"), "1700000000");
			t.equal(url.searchParams.get("updated_before"), "1700000500");
			t.equal(url.searchParams.get("audit_timestamps"), "true");
			t.deepEqual(url.searchParams.getAll("claims"), ["subordinate_statement,trust_marks"]);
			t.equal(url.searchParams.get("claims"), "subordinate_statement,trust_marks");
			t.deepEqual(url.searchParams.getAll("entity_type"), [
				"openid_provider",
				"openid_relying_party",
			]);
			t.equal(url.searchParams.get("trust_marked"), "true");
			t.equal(url.searchParams.get("trust_mark_type"), "https://ta.example.com/marks/audited");
			t.equal(url.searchParams.get("intermediate"), "false");
		});

		test("rejects non-positive limit before fetching", async (t) => {
			let called = false;
			const httpClient: HttpClient = async () => {
				called = true;
				return new Response("", { status: 200 });
			};
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				{ limit: 0 },
				{ engine: testEngine, httpClient },
			);
			t.false(called, "did not call httpClient");
			t.false(result.ok);
		});

		test("surfaces entity_id_not_found from 400 application/json body", async (t) => {
			const httpClient: HttpClient = async () =>
				new Response(
					JSON.stringify({
						error: "entity_id_not_found",
						error_description: "no such entity",
					}),
					{ status: 400, headers: { "Content-Type": "application/json" } },
				);
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				{ from: "https://missing.example.com" },
				{ engine: testEngine, httpClient },
			);
			t.false(result.ok);
			if (!result.ok) {
				t.equal(result.error.code, "entity_id_not_found");
				t.equal(result.error.description, "no such entity");
			}
		});

		test("surfaces unsupported_parameter from 400 application/json body", async (t) => {
			const httpClient: HttpClient = async () =>
				new Response(JSON.stringify({ error: "unsupported_parameter" }), {
					status: 400,
					headers: { "Content-Type": "application/json" },
				});
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				{ auditTimestamps: true },
				{ engine: testEngine, httpClient },
			);
			t.false(result.ok);
			if (!result.ok) t.equal(result.error.code, "unsupported_parameter");
		});

		test("rejects http scheme endpoint", async (t) => {
			const result = await fetchExtendedSubordinatesList(
				"http://ta.example.com/federation_extended_list",
				undefined,
				{ engine: testEngine },
			);
			t.false(result.ok);
			if (!result.ok) t.true(result.error.description.toLowerCase().includes("https"));
		});

		test("rejects unexpected Content-Type on 200", async (t) => {
			const httpClient: HttpClient = async () =>
				new Response("not json", {
					status: 200,
					headers: { "Content-Type": "text/plain" },
				});
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				undefined,
				{ engine: testEngine, httpClient },
			);
			t.false(result.ok);
			if (!result.ok) t.true(result.error.description.toLowerCase().includes("content-type"));
		});

		test("rejects missing or parameterized Content-Type on 200", async (t) => {
			const cases: Array<[string, Record<string, string> | undefined]> = [
				["missing", undefined],
				["parameterized", { "Content-Type": "application/json; charset=utf-8" }],
			];

			for (const [name, headers] of cases) {
				const httpClient: HttpClient = async () =>
					new Response(JSON.stringify({ subordinates: [] }), {
						status: 200,
						...(headers ? { headers } : {}),
					});
				const result = await fetchExtendedSubordinatesList(
					"https://ta.example.com/federation_extended_list",
					undefined,
					{ engine: testEngine, httpClient },
				);
				t.false(result.ok, name);
				if (!result.ok)
					t.true(result.error.description.toLowerCase().includes("content-type"), name);
			}
		});

		test("rejects 200 body that fails schema validation", async (t) => {
			const httpClient: HttpClient = async () =>
				new Response(JSON.stringify({ bogus: true }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				undefined,
				{ engine: testEngine, httpClient },
			);
			t.false(result.ok);
		});

		test("returns next when present", async (t) => {
			const httpClient: HttpClient = async () =>
				new Response(
					JSON.stringify({
						immediate_subordinate_entities: [{ id: "https://a.example.com" }],
						next: "https://b.example.com",
					}),
					{ status: 200, headers: { "Content-Type": "application/json" } },
				);
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				{ limit: 1 },
				{ engine: testEngine, httpClient },
			);
			t.true(result.ok);
			if (result.ok) t.equal(result.value.next, "https://b.example.com");
		});

		test("rejects invalid URL string", async (t) => {
			const result = await fetchExtendedSubordinatesList("not a url", undefined, {
				engine: testEngine,
			});
			t.false(result.ok);
			if (!result.ok) {
				t.equal(result.error.code, FederationErrorCode.InvalidRequest);
			}
		});

		test("rejects URL with fragment", async (t) => {
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list#bad",
				undefined,
				{ engine: testEngine },
			);
			t.false(result.ok);
			if (!result.ok) {
				t.true(result.error.description.toLowerCase().includes("fragment"));
			}
		});

		test("supports updated_after / updated_before / entityType array / trust mark params on URL", async (t) => {
			let capturedUrl = "";
			const httpClient: HttpClient = async (input) => {
				capturedUrl = typeof input === "string" ? input : (input as URL).toString();
				return new Response(JSON.stringify({ immediate_subordinate_entities: [] }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			};
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				{
					updatedAfter: 1_700_000_000,
					updatedBefore: 1_700_000_500,
					entityType: ["openid_provider"],
					trustMarked: false,
					trustMarkType: "https://trust.example/mark",
					intermediate: true,
				},
				{ engine: testEngine, httpClient },
			);
			t.true(result.ok);
			const url = new URL(capturedUrl);
			t.equal(url.searchParams.get("updated_after"), "1700000000");
			t.equal(url.searchParams.get("updated_before"), "1700000500");
			t.equal(url.searchParams.get("entity_type"), "openid_provider");
			t.equal(url.searchParams.get("trust_marked"), "false");
			t.equal(url.searchParams.get("trust_mark_type"), "https://trust.example/mark");
			t.equal(url.searchParams.get("intermediate"), "true");
		});

		test("surfaces HTTP 500 as a network error", async (t) => {
			const httpClient: HttpClient = async () =>
				new Response("oops", {
					status: 500,
					headers: { "Content-Type": "text/plain" },
				});
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				undefined,
				{ engine: testEngine, httpClient },
			);
			t.false(result.ok);
			if (!result.ok) t.true(result.error.description.includes("500"));
		});

		test("400 with non-JSON content type falls back to generic invalid_request", async (t) => {
			const httpClient: HttpClient = async () =>
				new Response("not json", {
					status: 400,
					headers: { "Content-Type": "text/plain" },
				});
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				undefined,
				{ engine: testEngine, httpClient },
			);
			t.false(result.ok);
			if (!result.ok) {
				t.equal(result.error.code, FederationErrorCode.InvalidRequest);
			}
		});

		test("400 with unknown error code is normalised to invalid_request", async (t) => {
			const httpClient: HttpClient = async () =>
				new Response(JSON.stringify({ error: "some_other_code" }), {
					status: 400,
					headers: { "Content-Type": "application/json" },
				});
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				undefined,
				{ engine: testEngine, httpClient },
			);
			t.false(result.ok);
			if (!result.ok) {
				t.equal(result.error.code, FederationErrorCode.InvalidRequest);
			}
		});

		test("200 with non-JSON body is rejected as invalid JSON", async (t) => {
			const httpClient: HttpClient = async () =>
				new Response("<html>not json</html>", {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				undefined,
				{ engine: testEngine, httpClient },
			);
			t.false(result.ok);
			if (!result.ok) {
				t.true(result.error.description.toLowerCase().includes("valid json"));
			}
		});

		test("respects an aborted AbortSignal", async (t) => {
			const httpClient: HttpClient = async (_url, init) => {
				if (init?.signal?.aborted) {
					throw new DOMException("aborted", "AbortError");
				}
				return new Response(JSON.stringify({ immediate_subordinate_entities: [] }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			};
			const ctl = new AbortController();
			ctl.abort();
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				undefined,
				{ engine: testEngine, httpClient, signal: ctl.signal },
			);
			t.false(result.ok);
			if (!result.ok) {
				t.equal(result.error.code, InternalErrorCode.Timeout);
			}
		});

		test("propagates network-layer error", async (t) => {
			const httpClient: HttpClient = async () => {
				throw new TypeError("connection refused");
			};
			const result = await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				undefined,
				{ engine: testEngine, httpClient },
			);
			t.false(result.ok);
			if (!result.ok) {
				t.equal(result.error.code, InternalErrorCode.Network);
				t.equal(result.error.description, "connection refused");
			}
		});

		test("uses default page request (no params) without limit set", async (t) => {
			let capturedUrl = "";
			const httpClient: HttpClient = async (input) => {
				capturedUrl = typeof input === "string" ? input : (input as URL).toString();
				return new Response(JSON.stringify({ immediate_subordinate_entities: [] }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			};
			await fetchExtendedSubordinatesList(
				"https://ta.example.com/federation_extended_list",
				undefined,
				{ engine: testEngine, httpClient },
			);
			const url = new URL(capturedUrl);
			t.equal(url.searchParams.get("limit"), null);
			t.equal(url.searchParams.get("from"), null);
		});
	});
};
