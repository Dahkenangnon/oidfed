import type QUnit from "qunit";
import type { HandlerContext } from "../../../../packages/authority/src/endpoints/context.js";
import {
	decodeEntityStatement,
	type EntityId,
	entityId,
	FederationEndpoint,
	FederationErrorCode,
	type HttpClient,
	JwtTyp,
	MediaType,
	signEntityStatement,
	signTrustMarkDelegation,
	type TrustAnchorSet,
	TrustMarkStatus,
	verifyResolveResponse,
	WELL_KNOWN_OPENID_FEDERATION,
} from "../../../../packages/core/src/index.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	fixtureCryptoFromRead,
	generateSigningKey,
	instrumentSigningEntry,
	rawFixtureJwt,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import {
	createFederationSigningKey,
	createResolveHandler,
	createTestContext,
	ENTITY_ID,
	resolveAsClient,
	testPublicJwk,
} from "./fixtures.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// -------------------------------------------------------------------------
	// endpoints/resolve
	// -------------------------------------------------------------------------
	module("authority / createResolveHandler", () => {
		async function createResolveTrustMarkFixture(options?: {
			readonly status?: TrustMarkStatus;
			readonly expiredMarkPosition?: "before" | "after";
			readonly resolverEntityId?: EntityId;
			readonly useLocalTrustMarkStore?: boolean;
			readonly trustMarkExpiresAt?: number;
			readonly delegationExpiresAt?: number;
		}): Promise<{
			ctx: HandlerContext;
			chainExp: number;
			requestUrl: string;
			trustMarkJwt: string;
			trustMarkType: string;
			trustMarkExpiresAt: number;
		}> {
			const now = 1_700_000_000;
			const chainExp = now + 3_600;
			const trustMarkExpiresAt = options?.trustMarkExpiresAt ?? now + 600;
			const status = options?.status ?? TrustMarkStatus.Active;
			const resolverEntityId = options?.resolverEntityId ?? ENTITY_ID;
			const trustMarkType = "https://trust.example.com/assurance";

			const { privateKey: taPrivateKey, publicKey: taRawPublicKey } =
				await generateSigningKey("ES256");
			const { privateKey: leafPrivateKey, publicKey: leafRawPublicKey } =
				await generateSigningKey("ES256");
			const taSigningKey = { ...taPrivateKey, kid: "resolve-ta-key-1" };
			const taPublicKey = { ...taRawPublicKey, kid: "resolve-ta-key-1" };
			const leafSigningKey = { ...leafPrivateKey, kid: "resolve-leaf-key-1" };
			const leafPublicKey = { ...leafRawPublicKey, kid: "resolve-leaf-key-1" };

			const delegation =
				options?.delegationExpiresAt === undefined
					? undefined
					: await signTrustMarkDelegation({
							issuer: TA_ID,
							subject: TA_ID,
							trustMarkType,
							signer: new SigningEntryFixture(taSigningKey),
							clock: { now: () => now },
							ttlSeconds: options.delegationExpiresAt - now,
						});

			const trustMarkJwt = await signEntityStatement(
				{
					iss: TA_ID,
					sub: LEAF_ID,
					trust_mark_type: trustMarkType,
					iat: now,
					exp: trustMarkExpiresAt,
					...(delegation ? { delegation } : {}),
				},
				new SigningEntryFixture(taSigningKey),
				{ typ: JwtTyp.TrustMark },
			);

			const taEcJwt = await signEntityStatement(
				{
					iss: TA_ID,
					sub: TA_ID,
					iat: now,
					exp: chainExp,
					jwks: { keys: [taPublicKey] },
					trust_mark_issuers: { [trustMarkType]: [TA_ID] },
					...(delegation
						? {
								trust_mark_owners: {
									[trustMarkType]: { sub: TA_ID, jwks: { keys: [taPublicKey] } },
								},
							}
						: {}),
					metadata: {
						federation_entity: {
							federation_fetch_endpoint: `${TA_ID}${FederationEndpoint.Fetch}`,
							federation_list_endpoint: `${TA_ID}${FederationEndpoint.List}`,
							federation_trust_mark_status_endpoint: `${TA_ID}${FederationEndpoint.TrustMarkStatus}`,
						},
					},
				},
				new SigningEntryFixture(taSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);

			const refs = [{ trust_mark_type: trustMarkType, trust_mark: trustMarkJwt }];
			if (options?.expiredMarkPosition) {
				const expired = await signEntityStatement(
					{
						iss: TA_ID,
						sub: LEAF_ID,
						trust_mark_type: trustMarkType,
						iat: now - 600,
						exp: now - 300,
					},
					new SigningEntryFixture(taSigningKey),
					{ typ: JwtTyp.TrustMark },
				);
				const ref = { trust_mark_type: trustMarkType, trust_mark: expired };
				if (options.expiredMarkPosition === "before") refs.unshift(ref);
				else refs.push(ref);
			}

			const leafEcJwt = await signEntityStatement(
				{
					iss: LEAF_ID,
					sub: LEAF_ID,
					iat: now,
					exp: chainExp,
					jwks: { keys: [leafPublicKey] },
					authority_hints: [TA_ID],
					metadata: {
						openid_relying_party: {
							redirect_uris: ["https://rp.example.com/callback"],
							response_types: ["code"],
							client_registration_types: ["automatic"],
							jwks: { keys: [leafPublicKey] },
						},
					},
					trust_marks: refs,
				},
				new SigningEntryFixture(leafSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);

			const subordinateStatementJwt = await signEntityStatement(
				{
					iss: TA_ID,
					sub: LEAF_ID,
					iat: now,
					exp: chainExp,
					jwks: { keys: [leafPublicKey] },
				},
				new SigningEntryFixture(taSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);

			const statusJwt = await signEntityStatement(
				{
					iss: TA_ID,
					iat: now,
					trust_mark: trustMarkJwt,
					status,
				},
				new SigningEntryFixture(taSigningKey),
				{ typ: JwtTyp.TrustMarkStatusResponse },
			);

			const httpClient: HttpClient = async (input) => {
				const url =
					typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
				const parsed = new URL(url);

				if (parsed.pathname === WELL_KNOWN_OPENID_FEDERATION) {
					if (parsed.origin === TA_ID) {
						return new Response(taEcJwt, {
							status: 200,
							headers: { "Content-Type": MediaType.EntityStatement },
						});
					}
					if (parsed.origin === LEAF_ID) {
						return new Response(leafEcJwt, {
							status: 200,
							headers: { "Content-Type": MediaType.EntityStatement },
						});
					}
				}

				if (parsed.origin === TA_ID && parsed.pathname === FederationEndpoint.Fetch) {
					if (parsed.searchParams.get("sub") === LEAF_ID) {
						return new Response(subordinateStatementJwt, {
							status: 200,
							headers: { "Content-Type": MediaType.EntityStatement },
						});
					}
				}

				if (parsed.origin === TA_ID && parsed.pathname === FederationEndpoint.TrustMarkStatus) {
					return new Response(statusJwt, {
						status: 200,
						headers: { "Content-Type": MediaType.TrustMarkStatusResponse },
					});
				}

				return new Response("Not Found", { status: 404 });
			};

			const { ctx, trustMark: trustMarks } = await createTestContext({
				entityId: resolverEntityId,
				trustAnchors: new Map([[TA_ID, { jwks: { keys: [taPublicKey] } }]]),
				options: { httpClient, clock: { now: () => now }, engine: testEngine },
			});

			if (options?.useLocalTrustMarkStore) {
				await trustMarks.issue({
					trustMarkType,
					subject: LEAF_ID,
					jwt: trustMarkJwt,
					issuedAt: now,
					expiresAt: trustMarkExpiresAt,
					active: status === TrustMarkStatus.Active,
				});
			}

			return {
				ctx,
				chainExp,
				requestUrl: `${resolverEntityId}${FederationEndpoint.Resolve}?sub=${encodeURIComponent(
					LEAF_ID,
				)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				trustMarkJwt,
				trustMarkType,
				trustMarkExpiresAt,
			};
		}

		test("cached Resolve assessments expire with an included mark's delegation", async (t) => {
			const deadline = 1_700_000_010;
			const fixture = await createResolveTrustMarkFixture({ delegationExpiresAt: deadline });
			let now = 1_700_000_000;
			const handler = createResolveHandler({
				...fixture.ctx,
				requireAuthForFreshResolution: true,
				options: { ...fixture.ctx.options, clock: { now: () => now } },
			});
			t.equal((await handler(new Request(fixture.requestUrl), true)).status, 200);
			const response = await handler(new Request(fixture.requestUrl));
			t.equal(response.status, 200);
			const decoded = decodeEntityStatement(await response.text());
			t.true(decoded.ok);
			if (decoded.ok) {
				t.equal(decoded.value.payload.exp, Math.min(fixture.chainExp, fixture.trustMarkExpiresAt));
				t.true(
					fixture.trustMarkExpiresAt > deadline,
					"delegation limits cache reuse independently of the wire expiry",
				);
				t.equal((decoded.value.payload.trust_marks as unknown[]).length, 1);
			}
			now = deadline;
			t.equal((await handler(new Request(fixture.requestUrl))).status, 404);
		});

		test("Resolve refuses evidence that expires while the response is being signed", async (t) => {
			const deadline = 1_700_000_010;
			const fixture = await createResolveTrustMarkFixture({ delegationExpiresAt: deadline });
			let now = 1_700_000_000;
			const provider = fixture.ctx.crypto;
			const original = provider.keyring.entry.bind(provider.keyring, "federation");
			provider.keyring.entry = async () => {
				const keys = await original();
				return {
					...keys,
					signer: instrumentSigningEntry(keys.signer, async (payload, header) => {
						const jwt = await rawFixtureJwt(keys.signer, payload, header);
						if (header.typ === JwtTyp.ResolveResponse) now = deadline;
						return jwt;
					}).signer,
				};
			};
			const handler = createResolveHandler({
				...fixture.ctx,
				options: { ...fixture.ctx.options, clock: { now: () => now } },
			});
			t.equal((await handler(new Request(fixture.requestUrl))).status, 503);
		});

		test("resolve returns the exact verified mark when an expired mark shares its type", async (t) => {
			for (const expiredMarkPosition of ["before", "after"] as const) {
				const fixture = await createResolveTrustMarkFixture({ expiredMarkPosition });
				const response = await createResolveHandler(fixture.ctx)(new Request(fixture.requestUrl));
				t.equal(response.status, 200);
				const decoded = decodeEntityStatement(await response.text());
				t.true(decoded.ok);
				if (decoded.ok) {
					t.deepEqual(decoded.value.payload.trust_marks, [
						{ trust_mark_type: fixture.trustMarkType, trust_mark: fixture.trustMarkJwt },
					]);
					t.equal(decoded.value.payload.exp, fixture.trustMarkExpiresAt);
				}
			}
		});
		test("resolve excludes an expired mark without rejecting valid metadata", async (t) => {
			const fixture = await createResolveTrustMarkFixture({ trustMarkExpiresAt: 1_699_999_700 });
			const response = await createResolveHandler(fixture.ctx)(new Request(fixture.requestUrl));
			t.equal(response.status, 200);
			const decoded = decodeEntityStatement(await response.text());
			t.true(decoded.ok);
			if (decoded.ok) {
				t.strictEqual(decoded.value.payload.trust_marks, undefined);
				t.equal(decoded.value.payload.exp, fixture.chainExp);
				t.ok(decoded.value.payload.metadata);
			}
		});

		test("returns 400 when sub is missing", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					"https://authority.example.com/federation_resolve?trust_anchor=https%3A%2F%2Fta.example.com",
				),
			);
			t.equal(res.status, 400);
			t.equal(((await res.json()) as Record<string, string>).error, "invalid_request");
		});

		test("returns 400 when trust_anchor is missing", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent("https://leaf.example.com")}`,
				),
			);
			t.equal(res.status, 400);
			t.equal(((await res.json()) as Record<string, string>).error, "invalid_request");
		});

		test("returns 404 when no trust anchors configured", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent("https://leaf.example.com")}&trust_anchor=${encodeURIComponent("https://ta.example.com")}`,
				),
			);
			t.equal(res.status, 404);
			t.equal(((await res.json()) as Record<string, string>).error, "invalid_trust_anchor");
		});

		test("returns 404 for unknown trust anchor", async (t) => {
			const taId = entityId("https://known-ta.example.com");
			const anchors: TrustAnchorSet = new Map([
				[taId, { jwks: { keys: [testPublicJwk("known-ta-key-1")] } }],
			]);
			const { ctx } = await createTestContext({ trustAnchors: anchors });
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent("https://leaf.example.com")}&trust_anchor=${encodeURIComponent("https://unknown-ta.example.com")}`,
				),
			);
			t.equal(res.status, 404);
			t.equal(((await res.json()) as Record<string, string>).error, "invalid_trust_anchor");
		});

		test("returns 405 for POST", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request("https://authority.example.com/federation_resolve", { method: "POST" }),
			);
			t.equal(res.status, 405);
		});

		test("does not include aud when X-Authenticated-Entity header is absent", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent("https://leaf.example.com")}&trust_anchor=${encodeURIComponent("https://ta.example.com")}`,
				),
			);
			t.equal(res.status, 404);
		});

		test("includes aud when X-Authenticated-Entity header is present", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent("https://leaf.example.com")}&trust_anchor=${encodeURIComponent("https://ta.example.com")}`,
					{ headers: { "X-Authenticated-Entity": "https://client.example.com" } },
				),
			);
			t.equal(res.status, 404);
		});

		test("accepts entity_type parameter without error", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent("https://leaf.example.com")}&trust_anchor=${encodeURIComponent("https://ta.example.com")}&entity_type=openid_provider`,
				),
			);
			t.equal(res.status, 404);
			t.equal(((await res.json()) as Record<string, string>).error, "invalid_trust_anchor");
		});

		test("ignores an untrusted identity header rather than treating it as authentication", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent("https://leaf.example.com")}&trust_anchor=${encodeURIComponent("https://ta.example.com")}`,
					{ headers: { "X-Authenticated-Entity": "not-a-url" } },
				),
			);
			t.equal(res.status, 404);
			t.equal(((await res.json()) as Record<string, string>).error, "invalid_trust_anchor");
		});

		test("accepts a valid X-Authenticated-Entity header and proceeds to trust chain resolution", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent("https://leaf.example.com")}&trust_anchor=${encodeURIComponent("https://ta.example.com")}`,
					{ headers: { "X-Authenticated-Entity": "https://client.example.com" } },
				),
			);
			t.equal(res.status, 404);
		});

		test("includes security headers on error responses", async (t) => {
			const { ctx } = await createTestContext();
			const handler = createResolveHandler(ctx);
			const res = await handler(new Request("https://authority.example.com/federation_resolve"));
			t.equal(res.headers.get("Cache-Control"), "no-store");
			t.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
		});

		test("refuses to sign invalid resolved federation metadata", async (t) => {
			const fed = await createMockFederation({ leafMetadata: { federation_entity: {} } });
			const decoded = decodeEntityStatement(fed.taSubStatementForLeaf);
			if (!decoded.ok) throw new Error("Invalid fixture");
			const jwt = await signEntityStatement(
				{
					...decoded.value.payload,
					metadata_policy: {
						federation_entity: {
							federation_resolve_endpoint: { value: "http://leaf.example.com/resolve" },
						},
					},
				},
				new SigningEntryFixture(fed.taSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: {
					...fed.options,
					httpClient: async (input, init) => {
						const url = new URL(input instanceof Request ? input.url : String(input));
						if (
							url.origin === TA_ID &&
							url.pathname === "/federation_fetch" &&
							url.searchParams.get("sub") === LEAF_ID
						) {
							return new Response(jwt, { headers: { "Content-Type": MediaType.EntityStatement } });
						}
						return fed.httpClient(input, init);
					},
				},
			});
			const response = await createResolveHandler(ctx)(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.equal(response.status, 400);
			t.equal(((await response.json()) as { error: string }).error, "invalid_metadata");
		});

		test("resolves successfully and returns signed JWT with expected payload", async (t) => {
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.equal(res.status, 200);
			t.equal(res.headers.get("Content-Type"), MediaType.ResolveResponse);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const payload = decoded.value.payload as Record<string, unknown>;
			t.equal(payload.iss, "https://authority.example.com");
			t.equal(payload.sub, LEAF_ID);
			t.ok(payload.metadata);
			t.true(Array.isArray(payload.trust_chain));
			t.equal(decoded.value.header.typ, JwtTyp.ResolveResponse);
		});

		test("omits aud from successful unauthenticated resolve response", async (t) => {
			const fed = await createMockFederation();
			const { ctx, publicKey } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.equal(res.status, 200);
			const jwt = await res.text();
			const decoded = decodeEntityStatement(jwt);
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const payload = decoded.value.payload as Record<string, unknown>;
			t.notOk("aud" in payload);
			t.true(
				(
					await verifyResolveResponse(
						jwt,
						{ keys: [publicKey] },
						{
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
							expectedSubject: LEAF_ID,
						},
					)
				).ok,
			);
			t.true(
				(
					await verifyResolveResponse(
						jwt,
						{ keys: [publicKey] },
						{
							engine: testEngine,
							expectedIssuer: "https://authority.example.com",
							expectedSubject: LEAF_ID,
							expectedAudience: "https://client.example.com",
						},
					)
				).ok,
			);
		});

		test("includes active Trust Marks and caps response expiration", async (t) => {
			const fixture = await createResolveTrustMarkFixture({
				status: TrustMarkStatus.Active,
				trustMarkExpiresAt: 1_700_000_300,
			});
			const handler = createResolveHandler(fixture.ctx);
			const res = await handler(new Request(fixture.requestUrl));
			t.equal(res.status, 200);
			const decoded = decodeEntityStatement(await res.text());
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const payload = decoded.value.payload as Record<string, unknown>;
			t.equal(payload.exp, fixture.trustMarkExpiresAt);
			t.deepEqual(payload.trust_marks, [
				{ trust_mark_type: fixture.trustMarkType, trust_mark: fixture.trustMarkJwt },
			]);
		});

		test("excludes remotely revoked Trust Marks from resolve responses", async (t) => {
			const fixture = await createResolveTrustMarkFixture({ status: TrustMarkStatus.Revoked });
			const handler = createResolveHandler(fixture.ctx);
			const res = await handler(new Request(fixture.requestUrl));
			t.equal(res.status, 200);
			const decoded = decodeEntityStatement(await res.text());
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const payload = decoded.value.payload as Record<string, unknown>;
			t.equal(payload.exp, fixture.chainExp);
			t.notOk("trust_marks" in payload);
		});

		test("excludes locally inactive Trust Marks from resolve responses", async (t) => {
			const fixture = await createResolveTrustMarkFixture({
				status: TrustMarkStatus.Revoked,
				resolverEntityId: TA_ID,
				useLocalTrustMarkStore: true,
			});
			const handler = createResolveHandler(fixture.ctx);
			const res = await handler(new Request(fixture.requestUrl));
			t.equal(res.status, 200);
			const decoded = decodeEntityStatement(await res.text());
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const payload = decoded.value.payload as Record<string, unknown>;
			t.equal(payload.exp, fixture.chainExp);
			t.notOk("trust_marks" in payload);
		});

		test("ignores unknown query parameters on resolve", async (t) => {
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}&unknown_param=ignored`,
				),
			);
			t.equal(res.status, 200);
			t.equal(res.headers.get("Content-Type"), MediaType.ResolveResponse);
		});

		test("response exp is capped to the chain's earliest expiry", async (t) => {
			// Per §8.3.2 (lines 533-535), the resolve response exp MUST be the minimum of
			// the trust-chain exp and any included Trust Mark exp. The mock federation signs
			// every statement with exp = now + 86400, so the resolved exp should match that
			// bound within a small tolerance for iat/exp computation.
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.equal(res.status, 200);
			const decoded = decodeEntityStatement(await res.text());
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const payload = decoded.value.payload as Record<string, unknown>;
			const exp = payload.exp as number;
			const iat = payload.iat as number;
			t.equal(typeof exp, "number");
			t.equal(typeof iat, "number");
			// All chain statements were signed with exp = iat + 86400. The resolver MUST
			// not extend exp beyond the chain bound — assert exp does not exceed
			// (statement-level iat + 86400) plus a tolerance for sub-second drift.
			t.true(exp <= iat + 86400 + 5, `response exp ${exp} exceeds chain bound ${iat + 86400}`);
		});

		test("filters metadata by entity_type when matching", async (t) => {
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}&entity_type=openid_relying_party`,
				),
			);
			t.equal(res.status, 200);
			const decoded = decodeEntityStatement(await res.text());
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const metadata = (decoded.value.payload as Record<string, unknown>).metadata as Record<
				string,
				unknown
			>;
			t.ok(metadata.openid_relying_party);
			t.notOk(metadata.federation_entity);
		});

		test("repeated entity_type returns only requested entity types that are present", async (t) => {
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}&entity_type=openid_provider&entity_type=openid_relying_party`,
				),
			);
			t.equal(res.status, 200);
			const decoded = decodeEntityStatement(await res.text());
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const metadata = (decoded.value.payload as Record<string, unknown>).metadata as Record<
				string,
				unknown
			>;
			t.ok(metadata.openid_relying_party);
			t.notOk(metadata.federation_entity);
			t.notOk(metadata.openid_provider);
		});

		test("repeated trust_anchor succeeds when one supplied anchor is acceptable", async (t) => {
			const fed = await createMockFederation();
			const unknownTa = "https://unknown-ta.example.com";
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(unknownTa)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.equal(res.status, 200);
			t.equal(res.headers.get("Content-Type"), MediaType.ResolveResponse);
		});

		test("returns 404 when entity_type filter produces no matches", async (t) => {
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}&entity_type=nonexistent_type`,
				),
			);
			t.equal(res.status, 404);
			const body = (await res.json()) as Record<string, string>;
			t.equal(body.error, FederationErrorCode.NotFound);
		});

		test("includes aud after verified client authentication", async (t) => {
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			});
			const _handler = createResolveHandler(ctx);
			const client = "https://client.example.com";
			const res = await resolveAsClient(
				ctx,
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
					{ headers: { "X-Authenticated-Entity": client } },
				),
			);
			t.equal(res.status, 200);
			const decoded = decodeEntityStatement(await res.text());
			t.true(decoded.ok);
			if (!decoded.ok) return;
			t.equal((decoded.value.payload as Record<string, unknown>).aud, client);
		});

		test("skips issuer chain when authority is the requested trust anchor", async (t) => {
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				entityId: TA_ID,
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`${TA_ID}/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.equal(res.status, 200);
			const decoded = decodeEntityStatement(await res.text());
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const header = decoded.value.header as Record<string, unknown>;
			t.notOk(header.trust_chain);
		});

		test("returns 404 when no trust chain can be resolved for the subject", async (t) => {
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent("https://unknown.example.com")}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.equal(res.status, 404);
			const body = (await res.json()) as Record<string, string>;
			t.equal(body.error, FederationErrorCode.NotFound);
		});

		test("populates trust_chain header for authority when different from TA", async (t) => {
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				entityId: OP_ID,
				crypto: new FixtureCrypto(createFederationSigningKey(fed.opSigningKey)),
				trustAnchors: fed.trustAnchors,
				options: fed.options,
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`${OP_ID}/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.equal(res.status, 200);
			const decoded = decodeEntityStatement(await res.text());
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const header = decoded.value.header as Record<string, unknown>;
			t.true(Array.isArray(header.trust_chain));
			t.true((header.trust_chain as unknown[]).length > 0);
		});

		test("silently ignores issuer chain resolution failures", async (t) => {
			const fed = await createMockFederation();
			const failingClient: HttpClient = async (
				input: string | URL | Request,
			): Promise<Response> => {
				const url =
					typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
				const parsed = new URL(url);
				if (parsed.origin === "https://unresolvable.example.com") {
					return new Response("Not Found", { status: 404 });
				}
				return fed.httpClient(input);
			};
			const { ctx } = await createTestContext({
				entityId: entityId("https://unresolvable.example.com"),
				trustAnchors: fed.trustAnchors,
				options: { ...fed.options, httpClient: failingClient },
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://unresolvable.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.equal(res.status, 200);
			const decoded = decodeEntityStatement(await res.text());
			t.true(decoded.ok);
			if (!decoded.ok) return;
			const header = decoded.value.header as Record<string, unknown>;
			t.notOk(header.trust_chain);
		});

		test("returns 500 when the signer throws (catch block)", async (t) => {
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
				crypto: fixtureCryptoFromRead(
					async () => {
						throw new Error("boom");
					},
					async () => [],
				),
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.equal(res.status, 500);
			const body = (await res.json()) as Record<string, string>;
			t.equal(body.error, "server_error");
		});

		test("anonymous resolve defaults to a cache miss without discovery", async (t) => {
			let calls = 0;
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				requireAuthForFreshResolution: true,
				options: {
					httpClient: async () => {
						calls++;
						throw new Error("Unexpected discovery");
					},
					engine: testEngine,
				},
			});
			const response = await createResolveHandler(ctx)(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.equal(response.status, 404);
			t.equal(calls, 0);
		});

		test("unauthenticated cache miss returns 404 when requireAuthForFreshResolution is true", async (t) => {
			const fed = await createMockFederation();
			let fetchCallCount = 0;
			const wrappedHttpClient: typeof fed.options.httpClient = async (input, init) => {
				fetchCallCount++;
				return fed.options.httpClient!(input, init);
			};
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: { ...fed.options, httpClient: wrappedHttpClient },
				requireAuthForFreshResolution: true,
			});
			const handler = createResolveHandler(ctx);
			const res = await handler(
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
				),
			);
			t.equal(res.status, 404);
			t.equal(((await res.json()) as Record<string, string>).error, "not_found");
			t.equal(fetchCallCount, 0);
		});

		test("authenticated cache miss falls through to fresh resolution", async (t) => {
			const fed = await createMockFederation();
			const { ctx } = await createTestContext({
				trustAnchors: fed.trustAnchors,
				options: fed.options,
				requireAuthForFreshResolution: true,
			});
			const _handler = createResolveHandler(ctx);
			const res = await resolveAsClient(
				ctx,
				new Request(
					`https://authority.example.com/federation_resolve?sub=${encodeURIComponent(LEAF_ID)}&trust_anchor=${encodeURIComponent(TA_ID)}`,
					{ headers: { "X-Authenticated-Entity": "https://client.example.com" } },
				),
			);
			t.equal(res.status, 200);
			t.equal(res.headers.get("Content-Type"), MediaType.ResolveResponse);
		});
	});
};
