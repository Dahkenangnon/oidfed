import type QUnit from "qunit";
import { JwtTyp, MediaType } from "../../../../packages/core/src/constants.js";
import { err, ok } from "../../../../packages/core/src/errors.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { decodeEntityStatement } from "../../../../packages/core/src/jose/verify.js";
import { validateTrustMarkWithIssuer } from "../../../../packages/core/src/trust-marks/evidence.js";
import {
	fetchTrustMarkStatus,
	signTrustMark,
	signTrustMarkDelegation,
} from "../../../../packages/core/src/trust-marks/index.js";
import type { HttpClient } from "../../../../packages/core/src/types.js";
import { memoryStorage } from "../../../storage-fixtures.js";
import {
	FixedCryptoFixture,
	fixtureCryptoFromRead,
	generateSigningKey,
	instrumentSigningEntry,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import { trustChainPaths } from "../../fixtures/trust-chain-paths.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("core / Trust Mark operation boundaries", () => {
		const c = CorePublic;
		const issuer = "https://issuer.example",
			subject = "https://holder.example",
			type = "type";
		test("transport evidence supports sync, async and thenable results and contains failures", async (t) => {
			for (const transportEvidence of [
				() => ({ peer: issuer }),
				async () => ({ peer: issuer }),
				() => ({
					// biome-ignore lint/suspicious/noThenProperty: exercise host-provided thenables
					then: (resolve: (v: unknown) => void) => resolve({ peer: issuer }),
				}),
			]) {
				let calls = 0;
				const handler = c.createEndpointAuthenticatedHandler(
					{ receiverEntityId: issuer, methods: ["none"], extensions: { transportEvidence } },
					async () => {
						calls++;
						return new Response("ok");
					},
					{ engine: testEngine },
				);
				t.equal((await handler(new Request(issuer))).status, 200);
				t.equal(calls, 1);
			}
			for (const transportEvidence of [
				() => {
					throw Error("sync");
				},
				async () => {
					throw Error("async");
				},
				() => ({
					// biome-ignore lint/suspicious/noThenProperty: exercise rejecting host-provided thenables
					then: (_resolve: unknown, reject: (e: Error) => void) => reject(Error("thenable")),
				}),
				() => () => undefined,
			]) {
				let calls = 0;
				const handler = c.createEndpointAuthenticatedHandler(
					{ receiverEntityId: issuer, methods: ["none"], extensions: { transportEvidence } },
					async () => {
						calls++;
						return new Response("unexpected");
					},
					{ engine: testEngine },
				);
				t.equal((await handler(new Request(issuer))).status, 401);
				t.equal(calls, 0);
			}
			await new Promise((resolve) => setTimeout(resolve, 0));
		});
		for (const phase of ["callback", "keys", "signing", "revocation", "policy"] as const) {
			for (const delegated of [false, true]) {
				test(`${delegated ? "delegation" : "mark"} validity is preserved across status ${phase}`, async (t) => {
					const key = await generateSigningKey("ES256"),
						signer = new SigningEntryFixture(key.privateKey);
					let now = 1000,
						pending = false,
						policyCalls = 0;
					const clock = { now: () => now },
						storage = memoryStorage({ trustMarks: true });
					const delegation = delegated
						? await c.signTrustMarkDelegation({
								issuer,
								subject: issuer,
								trustMarkType: type,
								signer,
								clock,
								ttlSeconds: 10,
							})
						: undefined;
					const service = new c.TrustMarkIssuerService({
						issuer,
						storage,
						options: { engine: testEngine, clock },
						...(delegation
							? {
									trustMarkOwners: { [type]: { sub: issuer, jwks: { keys: [key.publicKey] } } },
									delegations: { [type]: delegation },
								}
							: {}),
						crypto: fixtureCryptoFromRead(async () => {
							if (pending && phase === "keys") now = 1011;
							return {
								jwks: { keys: [key.publicKey] },
								signer: instrumentSigningEntry(signer, async (payload, header) => {
									const jwt = await signer.signJwt(payload, header);
									if (pending && phase === "signing") now = 1011;
									return jwt;
								}),
							};
						}),
						trustMarkStatusPolicy: async ({ baseStatus }) => {
							policyCalls++;
							if (pending && phase === "callback") now = 1011;
							if (pending && phase === "revocation") await service.revokeTrustMark(type, subject);
							if (pending && phase === "policy") service.updatePolicy({});
							return { status: baseStatus };
						},
					});
					const jwt = await service.issueTrustMark(subject, type, {
						ttlSeconds: delegated ? 100 : 10,
					});
					const before = c.decodeEntityStatement((await service.statusResponse(jwt))!);
					t.true(before.ok && before.value.payload.status === "active");
					pending = true;
					policyCalls = 0;
					try {
						const after = c.decodeEntityStatement((await service.statusResponse(jwt))!);
						t.true(
							after.ok && after.value.payload.status !== "active",
							"no stale active response escapes",
						);
					} catch (error) {
						t.true(error instanceof Error, "stale assessment rejected");
					}
					t.true(policyCalls <= 1, "host policy is not retried");
				});
			}
		}
		test("replacing an already attached mark removes its older siblings and rolls back publication failure", async (t) => {
			const key = await generateSigningKey("ES256"),
				signer = new SigningEntryFixture(key.privateKey);
			const sign = (iat: number, trustMarkType = type) =>
				c.signTrustMark({ issuer, subject, trustMarkType, signer, clock: { now: () => iat } });
			const old = await sign(1000),
				latest = await sign(1001),
				unrelated = await sign(1000, "other");
			let publications = 0,
				fail = true;
			const holder = new c.TrustMarkHolder(
				subject,
				[
					{ trust_mark: old, trust_mark_type: type },
					{ trust_mark: unrelated, trust_mark_type: "other" },
					{ trust_mark: latest, trust_mark_type: type },
				],
				async () => {
					if (fail) throw Error("publication failed");
					publications++;
				},
			);
			const options: CorePublic.AttachTrustMarkOptions = {
				engine: testEngine,
				issuerEvidence: {
					kind: "out-of-band",
					issuer,
					allowedTrustMarkTypes: [type],
					keys: { keys: [key.publicKey] },
				},
				expectedTrustMarkType: type,
				clock: { now: () => 1002 },
				replacement: "same-issuer-and-type",
			};
			await t.rejects(holder.attachTrustMark(latest, options));
			t.equal(holder.getTrustMarks().length, 3);
			fail = false;
			await holder.attachTrustMark(latest, options);
			t.deepEqual(
				holder.getTrustMarks().map((r) => r.trust_mark),
				[unrelated, latest],
			);
			await holder.attachTrustMark(latest, options);
			t.equal(publications, 1);
		});
		test("status cannot remain active when issuer keys change during assessment", async (t) => {
			const key = await generateSigningKey("ES256"),
				replacement = await generateSigningKey("ES256");
			let pending = false,
				reads = 0;
			const service = new c.TrustMarkIssuerService({
				issuer,
				storage: memoryStorage({ trustMarks: true }),
				options: { engine: testEngine, clock: { now: () => 1000 } },
				crypto: fixtureCryptoFromRead(async () => {
					const selected = pending && ++reads >= 3 ? replacement : key;
					return {
						jwks: { keys: [selected.publicKey] },
						signer: new SigningEntryFixture(selected.privateKey),
					};
				}),
			});
			const jwt = await service.issueTrustMark(subject, type);
			t.ok(await service.statusResponse(jwt));
			pending = true;
			await t.rejects(service.statusResponse(jwt), /no longer active/);
		});
		test("historical request sharing isolates credentials and extension parameters", async (t) => {
			const { trustMarkOperation, fetchTrustMarkHistoricalResponse } = await import(
				"../../../../packages/core/src/trust-marks/operation.js"
			);
			let calls = 0;
			const scoped = trustMarkOperation({
				engine: testEngine,
				maxTotalFetches: 6,
				httpClient: async () => {
					calls++;
					return new Response("signed-history", {
						headers: { "content-type": c.MediaType.JwkSet },
					});
				},
			});
			const authA = {
				method: "example",
				audience: issuer,
				prepare: async () => ({ headers: { authorization: "A" } }),
			};
			const authB = {
				method: "example",
				audience: issuer,
				prepare: async () => ({ headers: { authorization: "B" } }),
			};
			const fetchA = () =>
				fetchTrustMarkHistoricalResponse(`${issuer}/history`, issuer, {
					...scoped,
					authentication: authA,
				});
			const results = await Promise.all([fetchA(), fetchA()]);
			t.true(results.every((r) => r.ok));
			t.equal(calls, 1, "concurrent consumers share the pending request");
			t.true(
				(
					await fetchTrustMarkHistoricalResponse(`${issuer}/history`, issuer, {
						...scoped,
						authentication: authB,
					})
				).ok,
			);
			t.equal(calls, 2, "different credentials require their own response");
			t.true(
				(
					await fetchTrustMarkHistoricalResponse(`${issuer}/history`, issuer, {
						...scoped,
						authentication: authA,
						additionalParameters: { view: "other" },
					})
				).ok,
			);
			t.equal(calls, 3, "different extension selectors require their own response");
			for (const auth of [authA, authB]) {
				const getEndpointAuthentication: CorePublic.EndpointAuthenticationProvider = () => auth;
				const results = await Promise.all(
					[1, 2].map(() =>
						fetchTrustMarkHistoricalResponse(`${issuer}/history`, issuer, {
							...scoped,
							getEndpointAuthentication,
						}),
					),
				);
				t.true(results.every((result) => result.ok));
				t.false(
					(
						await fetchTrustMarkHistoricalResponse(`${issuer}/history`, issuer, {
							...scoped,
							getEndpointAuthentication,
							authentication: auth,
						})
					).ok,
					"a shared response cannot hide conflicting authentication inputs",
				);
			}
			t.equal(calls, 5, "different selectors cannot share authenticated historical responses");
		});
		test("historical evidence shares one fetch within a chain but not across operations", async (t) => {
			const old = await generateSigningKey("ES256"),
				key = await generateSigningKey("ES256"),
				leaf = await generateSigningKey("ES256");
			const signer = new SigningEntryFixture(key.privateKey),
				clock = { now: () => 1050 };
			const marks = await Promise.all(
				[1000, 1001].map((iat) =>
					c.signTrustMark({
						issuer,
						subject,
						trustMarkType: type,
						signer: new SigningEntryFixture(old.privateKey),
						clock: { now: () => iat },
						ttlSeconds: 200,
					}),
				),
			);
			const history = await c.signEntityStatement(
				{ iss: issuer, iat: 1040, keys: [{ ...old.publicKey, iat: 900, exp: 1020 }] },
				signer,
				{ typ: c.JwtTyp.JwkSet },
			);
			const chain = [
				await c.signEntityStatement(
					{
						iss: subject,
						sub: subject,
						iat: 1000,
						exp: 2000,
						jwks: { keys: [leaf.publicKey] },
						authority_hints: [issuer],
						metadata: { federation_entity: {} },
						trust_marks: marks.map((jwt) => ({ trust_mark: jwt, trust_mark_type: type })),
					},
					new SigningEntryFixture(leaf.privateKey),
				),
				await c.signEntityStatement(
					{ iss: issuer, sub: subject, iat: 1000, exp: 2000, jwks: { keys: [leaf.publicKey] } },
					signer,
				),
				await c.signEntityStatement(
					{
						iss: issuer,
						sub: issuer,
						iat: 1000,
						exp: 2000,
						jwks: { keys: [key.publicKey] },
						trust_mark_issuers: { [type]: [issuer] },
						metadata: {
							federation_entity: {
								federation_fetch_endpoint: `${issuer}/fetch`,
								federation_list_endpoint: `${issuer}/list`,
							},
						},
					},
					signer,
				),
			];
			const anchors = c.createTrustAnchorSet([
				{ entityId: issuer, jwks: { keys: [key.publicKey] } },
			]);
			let calls = 0;
			const options: CorePublic.FederationOptions = {
				engine: testEngine,
				clock,
				maxTotalFetches: 1,
				httpClient: async () => {
					calls++;
					return new Response(history, { headers: { "content-type": c.MediaType.JwkSet } });
				},
				trustMarkVerification: {
					issuerEvidence: [
						{
							kind: "out-of-band",
							issuer,
							allowedTrustMarkTypes: [type],
							keys: { keys: [key.publicKey] },
							metadata: { federation_historical_keys_endpoint: `${issuer}/history` },
						},
					],
					historicalKeys: { mode: "on-missing-kid", maxAgeSeconds: 30 },
				},
			};
			for (let run = 1; run <= 2; run++) {
				const result = await c.validateTrustChain(chain, anchors, options);
				t.true(result.valid);
				if (result.valid) t.equal(result.chain.trustMarks.length, 2);
				t.equal(calls, run);
			}
			const stale = await c.validateTrustChain(chain, anchors, {
				...options,
				clock: { now: () => 1071 },
			});
			t.true(
				stale.valid && stale.chain.trustMarks.length === 0,
				"shared transport never bypasses freshness",
			);
		});
	});

	module("core / shared endpoint authentication", () => {
		test("contains asynchronous detectors and rejects protocol-selector credentials", async (t) => {
			t.throws(
				() =>
					CorePublic.validateEndpointAuthentication({
						receiverEntityId: "https://issuer.example",
						methods: ["custom"],
						extensions: {
							methods: {
								custom: {
									parameters: ["sub"],
									authenticate: () => CorePublic.ok({ entityId: "https://client.example" }),
								},
							},
						},
					}),
				/selectors/,
			);
			let accepted = 0;
			const handler = CorePublic.createEndpointAuthenticatedHandler(
				{
					receiverEntityId: "https://issuer.example",
					methods: ["none", "custom"],
					extensions: {
						methods: {
							custom: {
								detect: (() => Promise.reject(new Error("sink"))) as unknown as () => boolean,
								authenticate: () => {
									accepted++;
									return CorePublic.ok({ entityId: "https://client.example" });
								},
							},
						},
					},
				},
				async () => new Response("accepted"),
				{ engine: testEngine },
			);
			const result = await handler(new Request("https://issuer.example/list"));
			t.equal(result.status, 401);
			t.equal(accepted, 0);
			await Promise.resolve();
		});
		test("inherited names cannot select authentication or request extensions", async (t) => {
			const handler = CorePublic.createEndpointAuthenticatedHandler(
				{ receiverEntityId: "https://issuer.example", methods: ["none"] },
				async () => new Response("accepted"),
				{ engine: testEngine },
			);
			t.equal(
				(await handler(new Request("https://issuer.example/list?constructor=x&toString=y"))).status,
				200,
			);
			t.equal(
				(
					await handler(
						new Request("https://issuer.example/list", {
							headers: { authorization: "Bearer unrecognized" },
						}),
					)
				).status,
				401,
			);
		});
	});
	module("core / managed Trust Mark lifecycle", () => {
		test("concurrent reuse, renewal, revocation and detached records share one eligibility service", async (t) => {
			let now = 1000;
			const key = await generateSigningKey("ES256");
			const storage = memoryStorage({ trustMarks: true });
			const service = new CorePublic.TrustMarkIssuerService({
				issuer: "https://issuer.example",
				storage,
				crypto: new FixedCryptoFixture({
					signer: new SigningEntryFixture(key.privateKey),
					jwks: { keys: [key.publicKey] },
				}),
				options: { engine: testEngine, clock: { now: () => now } },
				trustMarkDefaults: { type: { ttlSeconds: 100 } },
			});
			const subject = "https://holder.example";
			const tokens = await Promise.all(
				Array.from({ length: 5 }, () => service.issueTrustMark(subject, "type")),
			);
			t.equal(new Set(tokens).size, 1);
			await t.rejects(service.issueTrustMark(subject, "type", { ttlSeconds: 200 }), /conflict/);
			await t.rejects(
				service.issueTrustMark(subject, "type", {
					additionalClaims: { iss: "https://issuer.example" },
				}),
				/Reserved/,
			);
			now++;
			const replacement = await service.issueTrustMark(subject, "type", {
				renewal: "renew",
				noExpiry: true,
			});
			t.notEqual(replacement, tokens[0]);
			t.equal((await service.listTrustMarksForSubject(subject)).length, 2);
			const detached = await service.listTrustMarksForSubject(subject);
			detached.pop();
			t.equal((await service.listTrustMarksForSubject(subject)).length, 2);
			await service.revokeTrustMark("type", subject);
			t.deepEqual(await service.listTrustMarksForSubject(subject), []);
			for (const jwt of [tokens[0]!, replacement]) {
				const status = decodeEntityStatement((await service.statusResponse(jwt))!);
				t.true(status.ok);
				if (status.ok) t.equal(status.value.payload.status, "revoked");
			}
		});
		test("expired delegation excludes the newest token while an older eligible token keeps its holder listed", async (t) => {
			let now = 1000;
			const clock = { now: () => now },
				issuer = "https://issuer.example",
				owner = "https://owner.example",
				subject = "https://holder.example",
				type = "type";
			const ownerKey = await generateSigningKey("ES256"),
				issuerKey = await generateSigningKey("ES256");
			const delegation = (ttlSeconds: number) =>
				signTrustMarkDelegation({
					issuer: owner,
					subject: issuer,
					trustMarkType: type,
					signer: new SigningEntryFixture(ownerKey.privateKey),
					clock,
					ttlSeconds,
				});
			const long = await delegation(100),
				storage = memoryStorage({ trustMarks: true });
			const service = new CorePublic.TrustMarkIssuerService({
				issuer,
				storage,
				options: { engine: testEngine, clock },
				crypto: new FixedCryptoFixture({
					signer: new SigningEntryFixture(issuerKey.privateKey),
					jwks: { keys: [issuerKey.publicKey] },
				}),
				trustMarkOwners: { [type]: { sub: owner, jwks: { keys: [ownerKey.publicKey] } } },
				delegations: { [type]: long },
			});
			const older = await service.issueTrustMark(subject, type);
			now++;
			await service.setDelegations({ [type]: await delegation(5) });
			const newer = await service.issueTrustMark(subject, type, { renewal: "renew" });
			now = 1006;
			t.equal(await service.getTrustMark(subject, type), older);
			t.deepEqual(await service.listTrustMarkedEntities(type), [subject]);
			const status = decodeEntityStatement((await service.statusResponse(newer))!);
			t.true(status.ok);
			if (status.ok) t.equal(status.value.payload.status, "invalid");
			now = 1100;
			t.deepEqual(await service.listTrustMarkedEntities(type), []);
		});
		test("failed signer, status hooks and unregistered profile cannot create valid records", async (t) => {
			const key = await generateSigningKey("ES256"),
				wrong = await generateSigningKey("ES256");
			const profiles: CorePublic.TrustMarkProfile[] = [
				{
					typ: "example-mark+jwt",
					trustMarkTypes: ["type"],
					validateClaims: (claims: Readonly<Record<string, unknown>>) =>
						claims.approved === true
							? ok(undefined)
							: err({ code: "invalid_request", description: "missing approval" }),
				},
			];
			const storage = memoryStorage({ trustMarks: true, trustMarkProfiles: profiles }),
				issuer = "https://issuer.example",
				subject = "https://holder.example";
			const base = {
				issuer,
				storage,
				crypto: new FixedCryptoFixture({
					signer: new SigningEntryFixture(key.privateKey),
					jwks: { keys: [key.publicKey] },
				}),
			};
			const wrongSigner = new CorePublic.TrustMarkIssuerService({
				...base,
				crypto: {
					...base.crypto,
					keyring: {
						async entry() {
							return {
								signer: new SigningEntryFixture(wrong.privateKey).signer,
								publishedJwks: { keys: [key.publicKey] },
							};
						},
					},
				},
				options: { engine: testEngine },
			});
			await t.rejects(wrongSigner.issueTrustMark(subject, "type"));
			t.equal((await storage.trustMark!.candidates({ issuer })).length, 0);
			const service = new CorePublic.TrustMarkIssuerService({
				...base,
				options: { engine: testEngine, trustMarkProfiles: profiles },
				trustMarkStatusPolicy: () => ({ status: "active" }),
			});
			await t.rejects(service.issueTrustMark(subject, "type", { typ: "unknown+jwt" }));
			const jwt = await service.issueTrustMark(subject, "type", {
				typ: "example-mark+jwt",
				additionalClaims: { approved: true },
			});
			t.equal(await service.getTrustMark(subject, "type"), jwt);
			await service.revokeTrustMark("type", subject);
			await t.rejects(service.statusResponse(jwt), /status policy/);
			t.strictEqual(await service.statusResponse("unknown.jwt.value"), undefined);
		});
	});
	module("core / Trust Mark evidence workflows", () => {
		test("issuer evidence ignores foreign registration context without weakening issuer statements", async (t) => {
			const f = await trustChainPaths();
			const type = "https://marks.example/approved";
			const ec = await f.sign("anchor", "anchor", {
				trust_mark_issuers: { [type]: [f.ids.anchor] },
			});
			let calls = 0;
			const options = {
				...f.options,
				explicitRegistrationAudience: f.ids.a,
				explicitRegistrationRequest: { jwt: "foreign-request", audience: f.ids.a },
				entityConfigurationJwt: "foreign-configuration",
				httpClient: (async (input) => {
					calls++;
					t.equal(String(input), `${f.ids.anchor}/.well-known/openid-federation`);
					return new Response(ec, { headers: { "content-type": MediaType.EntityStatement } });
				}) satisfies HttpClient,
			};
			const proof = await CorePublic.establishTrustMarkIssuerTrust({
				issuer: f.ids.anchor,
				trustMarkType: type,
				trustAnchors: f.anchors,
				options: { ...options },
			});
			t.true(proof.ok, JSON.stringify(proof));
			t.equal(calls, 1);
			t.equal(options.entityConfigurationJwt, "foreign-configuration");
			t.equal(options.explicitRegistrationRequest.jwt, "foreign-request");
			t.equal(options.explicitRegistrationAudience, f.ids.a);
			const invalidEc = await f.sign("anchor", "anchor", {
				aud: f.ids.a,
				trust_mark_issuers: { [type]: [f.ids.anchor] },
			});
			const invalid = await CorePublic.establishTrustMarkIssuerTrust({
				issuer: f.ids.anchor,
				trustMarkType: type,
				trustAnchors: f.anchors,
				trustChain: [invalidEc],
				options: { ...options },
			});
			t.false(invalid.ok, "issuer ECs do not inherit a registration audience exception");
		});
		const issuer = "https://accreditor.example";
		const subject = "https://member.example";
		const trustMarkType = "https://accreditor.example/type";
		test("issuer proof authenticates a separate chain and can be restored offline from evidence", async (t) => {
			const f = await trustChainPaths();
			const type = "https://framework.example/accreditation";
			const statements = await f.chain(["subject", "a", "anchor"], {
				anchorClaims: { trust_mark_issuers: { [type]: [f.ids.subject] } },
			});
			const established = await CorePublic.establishTrustMarkIssuerTrust({
				issuer: f.ids.subject,
				trustMarkType: type,
				trustAnchors: f.anchors,
				trustChain: statements,
				entityConfigurations: f.options.entityConfigurations,
				options: { ...f.options, offline: true },
			});
			t.true(
				established.ok,
				established.ok ? "independent issuer chain accepted" : established.error.description,
			);
			if (!established.ok) return;
			const jwt = await CorePublic.signTrustMark({
				issuer: f.ids.subject,
				subject: "https://holder.example",
				trustMarkType: type,
				signer: new SigningEntryFixture(f.keys.subject.privateKey),
				clock: f.options.clock,
			});
			const opts = {
				...f.options,
				expectedSubject: "https://holder.example",
				expectedTrustMarkType: type,
				offline: true,
			};
			t.true(
				(
					await CorePublic.validateTrustMarkWithIssuer(jwt, established.value, {
						...opts,
					})
				).ok,
			);
			const serialized = JSON.parse(JSON.stringify(established.value)) as typeof established.value;
			t.false(
				(
					await CorePublic.validateTrustMarkWithIssuer(jwt, serialized, {
						...opts,
					})
				).ok,
				"serialized evidence must be authenticated again",
			);
			const restored = await CorePublic.establishTrustMarkIssuerTrust({
				issuer: serialized.issuer,
				trustMarkType: type,
				trustAnchors: f.anchors,
				trustChain: serialized.statements,
				entityConfigurations: new Map(Object.entries(serialized.entityConfigurations)),
				options: { ...f.options, offline: true },
			});
			t.true(restored.ok);
			t.false(
				(
					await CorePublic.validateTrustMarkWithIssuer(jwt, established.value, {
						...opts,
						clock: { now: () => 5000 },
					})
				).ok,
				"issuer proof cannot outlive its chain",
			);
		});
		test("standalone signing retains fractional dates, extension claims and explicit no-expiry", async (t) => {
			const key = await generateSigningKey("ES256");
			const signer = new SigningEntryFixture(key.privateKey);
			const clock = { now: () => 1000.5 };
			const jwt = await signTrustMark({
				issuer,
				subject,
				trustMarkType,
				signer,
				clock,
				noExpiry: true,
				additionalClaims: JSON.parse('{"constructor":"extension","__proto__":{"safe":true}}'),
			});
			const checked = await validateTrustMarkWithIssuer(
				jwt,
				{
					kind: "out-of-band",
					issuer,
					allowedTrustMarkTypes: [trustMarkType],
					keys: { keys: [key.publicKey] },
				},
				{
					engine: testEngine,
					clock,
					expectedSubject: subject,
					expectedTrustMarkType: trustMarkType,
				},
			);
			t.true(checked.ok);
			if (checked.ok) {
				t.equal(checked.value.jwt, jwt);
				t.equal(checked.value.issuedAt, 1000.5);
				t.strictEqual(checked.value.expiresAt, undefined);
				t.true(Object.hasOwn(checked.value.claims, "__proto__"));
				t.true(Object.isFrozen(checked.value.claims));
			}
			t.false(Object.hasOwn(Object.prototype, "safe"));
			await t.rejects(
				signTrustMark({
					issuer,
					subject,
					trustMarkType,
					signer,
					additionalClaims: { iss: issuer },
				}),
			);
			await t.rejects(
				signTrustMark({ issuer, subject, trustMarkType, signer, noExpiry: true, ttlSeconds: 60 }),
			);
		});
		test("historical proof is authenticated, fresh, and rejects conflicting revocation evidence", async (t) => {
			const old = await generateSigningKey("ES256"),
				current = await generateSigningKey("ES256");
			const clock = { now: () => 1050 };
			const jwt = await signTrustMark({
				issuer,
				subject,
				trustMarkType,
				signer: new SigningEntryFixture(old.privateKey),
				clock: { now: () => 1000 },
				ttlSeconds: 200,
			});
			const context = {
				kind: "out-of-band" as const,
				issuer,
				allowedTrustMarkTypes: [trustMarkType],
				keys: { keys: [current.publicKey] },
			};
			const history = async (revoked = false) =>
				signEntityStatement(
					{
						iss: issuer,
						iat: 1040,
						keys: [
							{
								...old.publicKey,
								exp: 1020,
								...(revoked ? { revoked: { revoked_at: 1010, reason: "compromised" } } : {}),
							},
						],
					},
					new SigningEntryFixture(current.privateKey),
					{ typ: JwtTyp.JwkSet },
				);
			const response = await history();
			const options = {
				clock,
				expectedSubject: subject,
				expectedTrustMarkType: trustMarkType,
				offline: true,
				historicalKeys: {
					mode: "supplied-only" as const,
					responses: [response],
					maxAgeSeconds: 30,
				},
			};
			const result = await validateTrustMarkWithIssuer(jwt, context, {
				...options,
				engine: testEngine,
			});
			t.true(result.ok);
			if (result.ok) {
				t.equal(result.value.verificationExpiresAt, 1070);
				t.equal(result.value.verificationKey.source, "historical");
			}
			t.false(
				(
					await validateTrustMarkWithIssuer(jwt, context, {
						engine: testEngine,
						...options,
						clock: { now: () => 1070 },
					})
				).ok,
			);
			t.false(
				(
					await validateTrustMarkWithIssuer(jwt, context, {
						engine: testEngine,
						...options,
						historicalKeys: {
							...options.historicalKeys,
							responses: [response, await history(true)],
						},
					})
				).ok,
			);
			const forged = {
				...context,
				kind: "federation" as const,
				trustMarkType,
				expiresAt: 2000,
				trustAnchorId: issuer,
				statements: [],
				entityConfigurations: {},
				trustMarkIssuers: {},
				trustMarkOwners: {},
			};
			t.false(
				(await validateTrustMarkWithIssuer(jwt, forged, { ...options, engine: testEngine })).ok,
			);
		});
		test("status rejects future issuance without requiring a maximum age policy", async (t) => {
			const key = await generateSigningKey("ES256"),
				signer = new SigningEntryFixture(key.privateKey);
			const jwt = await signTrustMark({
				issuer,
				subject,
				trustMarkType,
				signer,
				clock: { now: () => 0 },
			});
			let iat = 1001;
			const options = {
				jwt,
				issuerEvidence: {
					kind: "out-of-band" as const,
					issuer,
					allowedTrustMarkTypes: [trustMarkType],
					keys: { keys: [key.publicKey] },
					metadata: { federation_trust_mark_status_endpoint: `${issuer}/status` },
				},
				expectedSubject: subject,
				expectedTrustMarkType: trustMarkType,
				clock: { now: () => 1000 },
				clockSkewSeconds: 0,
				httpClient: async () =>
					new Response(
						await signEntityStatement(
							{ iss: issuer, iat, trust_mark: jwt, status: "active" },
							signer,
							{ typ: JwtTyp.TrustMarkStatusResponse },
						),
						{ headers: { "content-type": MediaType.TrustMarkStatusResponse } },
					),
			};
			const future = await fetchTrustMarkStatus({ ...options, engine: testEngine });
			t.false(future.ok, "future issuance is rejected without freshness");
			if (!future.ok) t.true(future.error.description.includes("future"));
			iat = 1005;
			t.true(
				(await fetchTrustMarkStatus({ ...options, clockSkewSeconds: 5, engine: testEngine })).ok,
				"clock tolerance includes its boundary",
			);
			iat = 1006;
			t.false(
				(await fetchTrustMarkStatus({ ...options, clockSkewSeconds: 5, engine: testEngine })).ok,
			);
			iat = 10;
			const old = await fetchTrustMarkStatus({ ...options, engine: testEngine });
			t.true(old.ok, "omitting freshness does not impose a maximum age");
			if (old.ok) t.strictEqual(old.value.verificationExpiresAt, undefined);
			t.false(
				(
					await fetchTrustMarkStatus({
						...options,
						freshness: { maxAgeSeconds: 60 },
						engine: testEngine,
					})
				).ok,
				"the explicit age policy rejects the same old response",
			);
			iat = 990;
			t.true(
				(
					await fetchTrustMarkStatus({
						...options,
						freshness: { maxAgeSeconds: 60 },
						engine: testEngine,
					})
				).ok,
			);
		});
		test("status alternative preserves custom status and binds response age, issuer, subject and token", async (t) => {
			const key = await generateSigningKey("ES256");
			const signer = new SigningEntryFixture(key.privateKey),
				clock = { now: () => 1000 };
			const jwt = await signTrustMark({ issuer, subject, trustMarkType, signer, clock });
			const context = {
				kind: "out-of-band" as const,
				issuer,
				allowedTrustMarkTypes: [trustMarkType],
				keys: { keys: [key.publicKey] },
				metadata: { federation_trust_mark_status_endpoint: `${issuer}/status` },
			};
			let iat = 990,
				token = jwt,
				requests = 0;
			const httpClient: HttpClient = async () => {
				requests++;
				return new Response(
					await signEntityStatement(
						{ iss: issuer, iat, trust_mark: token, status: "suspended", detail: "review" },
						signer,
						{ typ: JwtTyp.TrustMarkStatusResponse },
					),
					{ headers: { "content-type": MediaType.TrustMarkStatusResponse } },
				);
			};
			const options = {
				jwt,
				issuerEvidence: context,
				expectedSubject: subject,
				expectedTrustMarkType: trustMarkType,
				freshness: { maxAgeSeconds: 20 },
				clockSkewSeconds: 0,
				clock,
				httpClient,
			};
			const checked = await fetchTrustMarkStatus({ ...options, engine: testEngine });
			t.true(checked.ok);
			if (checked.ok) {
				t.equal(checked.value.status, "suspended");
				t.equal(checked.value.claims.detail, "review");
				t.equal(checked.value.verificationExpiresAt, 1010);
			}
			iat = 980;
			t.false((await fetchTrustMarkStatus({ ...options, engine: testEngine })).ok);
			iat = 1001;
			t.false((await fetchTrustMarkStatus({ ...options, engine: testEngine })).ok);
			iat = 990;
			token = "different";
			t.false((await fetchTrustMarkStatus({ ...options, engine: testEngine })).ok);
			const before = requests;
			t.false(
				(await fetchTrustMarkStatus({ ...options, expectedSubject: issuer, engine: testEngine }))
					.ok,
			);
			t.false((await fetchTrustMarkStatus({ ...options, offline: true, engine: testEngine })).ok);
			t.equal(requests, before);
		});
	});
};
