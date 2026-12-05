import type { SubordinateRecord } from "@oidfed/core";
import type QUnit from "qunit";
import type { HandlerContext } from "../../../../packages/authority/src/endpoints/context.js";
import { createEntityConfigurationHandler } from "../../../../packages/authority/src/endpoints/entity-configuration.js";
import { createFetchHandler } from "../../../../packages/authority/src/endpoints/fetch.js";
import {
	decodeEntityStatement,
	entityId,
	isOk,
	verifyEntityStatement,
} from "../../../../packages/core/src/index.js";
import { generateSigningKey, testEngine } from "../../fixtures/software-crypto.js";
import { createTestContext, ENTITY_ID, testPublicJwk } from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// endpoints/entity-configuration
	// -------------------------------------------------------------------------
	module("authority / createEntityConfigurationHandler", () => {
		test("rejects orphan endpoint authentication added by a publication callback", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createEntityConfigurationHandler({
				...ctx,
				roles: [
					{
						type: "federation_entity",
						metadata: {},
						publicationMetadata: async () => ({
							federation_historical_keys_endpoint_auth_methods: ["none"],
						}),
					},
				],
			});
			const response = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			t.equal(response.status, 500);
			t.deepEqual(await response.json(), {
				error: "server_error",
				error_description: "Failed to build entity configuration",
			});
		});

		test("returns a signed JWT with entity-statement+jwt content type", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			t.equal(res.status, 200);
			t.equal(res.headers.get("Content-Type"), "application/entity-statement+jwt");
		});

		test("includes security headers", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			t.equal(res.headers.get("Cache-Control"), "no-store");
			t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
		});

		test("JWT has iss === sub === entityId", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			t.equal(decoded.value.payload.iss, ENTITY_ID);
			t.equal(decoded.value.payload.sub, ENTITY_ID);
		});

		test("JWT contains jwks", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			const payload = decoded.value.payload as Record<string, unknown>;
			t.ok(payload.jwks);
			t.true((payload.jwks as { keys: unknown[] }).keys.length > 0);
		});

		test("JWT contains metadata", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			t.ok((decoded.value.payload as Record<string, unknown>).metadata);
		});

		test("entity configuration response metadata includes federation_entity", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			t.equal(res.status, 200);
			const decoded = decodeEntityStatement(await res.text());
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			const metadata = (decoded.value.payload as Record<string, unknown>).metadata as
				| Record<string, unknown>
				| undefined;
			t.ok(metadata, "metadata claim is present");
			t.ok(metadata?.federation_entity, "metadata.federation_entity is present");
		});

		test("includes authority_hints for intermediates", async (t) => {
			const superiorId = entityId("https://ta.example.com");
			const { ctx } = await createTestContext({ authorityHints: [superiorId] });
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			t.deepEqual((decoded.value.payload as Record<string, unknown>).authority_hints, [superiorId]);
		});

		test("includes trust_anchor_hints for intermediates when configured", async (t) => {
			const superiorId = entityId("https://ta.example.com");
			const trustAnchorHint = entityId("https://preferred-ta.example.com");
			const { ctx } = await createTestContext({
				authorityHints: [superiorId],
				trustAnchorHints: [trustAnchorHint],
			});
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			t.deepEqual((decoded.value.payload as Record<string, unknown>).trust_anchor_hints, [
				trustAnchorHint,
			]);
		});

		test("includes trust_mark_issuers when configured", async (t) => {
			const issuers = { "https://trust.example.com/mark-a": ["https://issuer.example.com"] };
			const { ctx } = await createTestContext({ trustMarkIssuers: issuers });
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			t.deepEqual((decoded.value.payload as Record<string, unknown>).trust_mark_issuers, issuers);
		});

		test("includes trust_mark_owners when configured", async (t) => {
			const { publicKey } = await generateSigningKey("ES256");
			const owners = {
				"https://trust.example.com/mark-a": {
					sub: entityId("https://owner.example.com"),
					jwks: { keys: [{ ...publicKey, kid: "owner-key-1" }] },
				},
			} satisfies HandlerContext["trustMarkOwners"];
			const { ctx } = await createTestContext({ trustMarkOwners: owners });
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			t.deepEqual(
				JSON.parse(
					JSON.stringify((decoded.value.payload as Record<string, unknown>).trust_mark_owners),
				),
				JSON.parse(JSON.stringify(owners)),
			);
		});

		test("uses custom entityConfigurationTtlSeconds for exp", async (t) => {
			const { ctx } = await createTestContext({ entityConfigurationTtlSeconds: 3600 });
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			const payload = decoded.value.payload as Record<string, unknown>;
			t.equal((payload.exp as number) - (payload.iat as number), 3600);
		});

		test("defaults to 86400s TTL when entityConfigurationTtlSeconds is not set", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(isOk(decoded));
			if (!isOk(decoded)) return;
			const payload = decoded.value.payload as Record<string, unknown>;
			t.equal((payload.exp as number) - (payload.iat as number), 86400);
		});

		test("returns 500 when no active keys are available", async (t) => {
			const { ctx, crypto } = await createTestContext();
			await crypto.keyring.revoke("federation", "test-key-1", "test");
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			t.equal(res.status, 500);
		});

		test("returns 405 for POST", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation", {
					method: "POST",
				}),
			);
			t.equal(res.status, 405);
			t.equal(res.headers.get("Allow"), "GET");
		});

		test("JWT can be verified with the active keys", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createEntityConfigurationHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/.well-known/openid-federation"),
			);
			const jwt = await res.text();
			const keySet = await ctx.crypto.keyring.entry("federation");
			const result = await verifyEntityStatement(jwt, keySet.publishedJwks, { engine: testEngine });
			t.true(isOk(result));
		});
	});

	// -------------------------------------------------------------------------
	// endpoints/fetch
	// -------------------------------------------------------------------------
	{
		const FETCH_SUB1 = entityId("https://sub1.example.com");

		function makeFetchRecord(
			id: ReturnType<typeof entityId>,
			overrides?: Partial<SubordinateRecord>,
		): SubordinateRecord {
			return {
				entityId: id,
				jwks: { keys: [testPublicJwk()] },
				createdAt: Date.now(),
				updatedAt: Date.now(),
				...overrides,
			};
		}

		module("authority / createFetchHandler", () => {
			test("returns 400 when sub is missing", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createFetchHandler(ctx);
				const res = await handler(new Request("https://authority.example.com/federation_fetch"));
				t.equal(res.status, 400);
				t.equal(((await res.json()) as Record<string, string>).error, "invalid_request");
			});

			test("returns 400 when sub is invalid", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createFetchHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_fetch?sub=not-a-url"),
				);
				t.equal(res.status, 400);
			});

			test("returns 404 when sub is unknown", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createFetchHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_fetch?sub=${encodeURIComponent(FETCH_SUB1)}`,
					),
				);
				t.equal(res.status, 404);
				t.equal(((await res.json()) as Record<string, string>).error, "not_found");
			});

			test("returns 400 when sub === entityId", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createFetchHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_fetch?sub=${encodeURIComponent(ENTITY_ID)}`,
					),
				);
				t.equal(res.status, 400);
				t.equal(((await res.json()) as Record<string, string>).error, "invalid_request");
			});

			test("returns signed subordinate statement for known sub", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(
					makeFetchRecord(FETCH_SUB1, {
						metadata: { openid_provider: { issuer: "https://sub1.example.com" } },
						sourceEndpoint: "https://sub1.example.com/federation_fetch",
					}),
				);
				const handler = createFetchHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_fetch?sub=${encodeURIComponent(FETCH_SUB1)}`,
					),
				);
				t.equal(res.status, 200);
				t.equal(res.headers.get("Content-Type"), "application/entity-statement+jwt");
				const jwt = await res.text();
				const decoded = decodeEntityStatement(jwt);
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				t.equal(decoded.value.payload.iss, ENTITY_ID);
				t.equal(decoded.value.payload.sub, FETCH_SUB1);
				const payload = decoded.value.payload as Record<string, unknown>;
				t.ok(payload.metadata);
				t.equal(payload.source_endpoint, "https://sub1.example.com/federation_fetch");
			});

			test("includes security headers", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeFetchRecord(FETCH_SUB1));
				const handler = createFetchHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_fetch?sub=${encodeURIComponent(FETCH_SUB1)}`,
					),
				);
				t.equal(res.headers.get("Cache-Control"), "no-store");
				t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
			});

			test("uses custom subordinateStatementTtlSeconds for exp", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext({
					subordinateStatementTtlSeconds: 1800,
				});
				await subordinates.register(makeFetchRecord(FETCH_SUB1));
				const handler = createFetchHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_fetch?sub=${encodeURIComponent(FETCH_SUB1)}`,
					),
				);
				t.equal(res.status, 200);
				const jwt = await res.text();
				const decoded = decodeEntityStatement(jwt);
				t.true(isOk(decoded));
				if (!isOk(decoded)) return;
				const payload = decoded.value.payload as Record<string, unknown>;
				t.equal((payload.exp as number) - (payload.iat as number), 1800);
			});

			test("returns 405 for POST", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createFetchHandler(ctx);
				const res = await handler(
					new Request("https://authority.example.com/federation_fetch?sub=https%3A%2F%2Ffoo.com", {
						method: "POST",
					}),
				);
				t.equal(res.status, 405);
			});

			test("ignores unknown query parameters", async (t) => {
				const { ctx, subordinate: subordinates } = await createTestContext();
				await subordinates.register(makeFetchRecord(FETCH_SUB1));
				const handler = createFetchHandler(ctx);
				const res = await handler(
					new Request(
						`https://authority.example.com/federation_fetch?sub=${encodeURIComponent(FETCH_SUB1)}&unknown_param=foo&another=bar`,
					),
				);
				t.equal(res.status, 200);
				t.equal(res.headers.get("Content-Type"), "application/entity-statement+jwt");
			});

			test("error response uses application/json content-type", async (t) => {
				const { ctx } = await createTestContext();
				const handler = createFetchHandler(ctx);
				const res = await handler(new Request("https://authority.example.com/federation_fetch"));
				t.equal(res.status, 400);
				const ct = res.headers.get("Content-Type") ?? "";
				t.true(
					ct.startsWith("application/json"),
					`expected application/json content-type, got '${ct}'`,
				);
			});
		});
	}
};
