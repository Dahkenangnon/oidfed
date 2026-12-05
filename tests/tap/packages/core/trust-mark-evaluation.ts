import type QUnit from "qunit";
import { InternalErrorCode, JwtTyp, MediaType } from "../../../../packages/core/src/constants.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import { EntityCollectionService } from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { decodeEntityStatement } from "../../../../packages/core/src/jose/verify.js";
import { validateTrustChain } from "../../../../packages/core/src/trust-chain/validate.js";
import { signTrustMarkDelegation } from "../../../../packages/core/src/trust-marks/index.js";
import { validateTrustMark } from "../../../../packages/core/src/trust-marks/validate.js";
import { collectionOptions } from "../../../storage-fixtures.js";
import { createCollectionFederation } from "../../fixtures/collection-federation.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	module("core / Trust Mark registry properties", () => {
		const types = [
			"toString",
			"valueOf",
			"__proto__",
			"constructor",
			"hasOwnProperty",
			"https://marks.example/custom",
		];
		async function markFixture(type: string) {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const jwt = await signEntityStatement(
				{ iss: LEAF_ID, sub: LEAF_ID, trust_mark_type: type, iat: now, exp: now + 300 },
				new SigningEntryFixture(fed.leafSigningKey),
				{ typ: JwtTyp.TrustMark },
			);
			return { fed, jwt, keys: { keys: [fed.leafPublicKey] } };
		}
		for (const type of types) {
			test(`registry properties: ${type} requires an explicit issuer entry`, async (t) => {
				const { jwt, keys } = await markFixture(type);
				for (const registry of [{}, Object.create(null), Object.create({ [type]: [] })]) {
					const result = await validateTrustMark(jwt, registry, keys, {
						engine: testEngine,
						expectedSubject: LEAF_ID,
					});
					t.false(result.ok, "inherited and missing entries confer no authorization");
					if (!result.ok) t.equal(result.error.description, "Trust mark type not recognized");
				}
				for (const issuers of [[], [LEAF_ID], [TA_ID]]) {
					const registry = Object.fromEntries([[type, issuers]]);
					const result = await validateTrustMark(jwt, registry, keys, {
						engine: testEngine,
						expectedSubject: LEAF_ID,
					});
					t.equal(result.ok, issuers.length === 0 || issuers.includes(LEAF_ID));
				}
			});
			test(`registry properties: signed chain leaves undeclared marks unevaluated for ${type}`, async (t) => {
				const { fed, jwt } = await markFixture(type);
				const decoded = decodeEntityStatement(fed.leafEcJwt);
				if (!decoded.ok) throw new Error(decoded.error.description);
				const ec = await signEntityStatement(
					{ ...decoded.value.payload, trust_marks: [{ trust_mark_type: type, trust_mark: jwt }] },
					new SigningEntryFixture(fed.leafSigningKey),
				);
				const result = await validateTrustChain(
					[ec, fed.taSubStatementForLeaf, fed.taEcJwt],
					fed.trustAnchors,
					{ engine: testEngine, verboseErrors: true },
				);
				t.true(result.valid);
				if (result.valid) {
					t.deepEqual(result.chain.trustMarks, []);
					t.equal(result.chain.trustMarkEvaluations[0]?.status, "unevaluated");
					t.false(
						CorePublic.checkTrustMarkRequirements(result.chain, { requireAllPublished: true }).ok,
					);
				}
			});
		}
		test("registry properties: malformed issuer entries return validation errors", async (t) => {
			const type = "https://marks.example/custom";
			const { jwt, keys } = await markFixture(type);
			for (const value of [null, undefined, false, LEAF_ID, {}, { length: 0 }, [7], () => {}]) {
				const result = await validateTrustMark(
					jwt,
					{ [type]: value } as unknown as Record<string, string[]>,
					keys,
					{ engine: testEngine, expectedSubject: LEAF_ID },
				);
				t.false(result.ok, String(value));
				if (!result.ok) t.equal(result.error.code, InternalErrorCode.TrustMarkInvalid);
			}
		});
		test("registry properties: only explicit valid owners require delegation", async (t) => {
			for (const type of ["toString", "__proto__", "https://marks.example/custom"]) {
				const { jwt, keys, fed } = await markFixture(type);
				const ownerKeys = await generateSigningKey("ES256");
				const owner = { sub: TA_ID, jwks: { keys: [ownerKeys.publicKey] } };
				for (const owners of [{}, Object.create(null), Object.create({ [type]: owner })]) {
					t.true(
						(
							await validateTrustMark(jwt, { [type]: [] }, keys, {
								engine: testEngine,
								expectedSubject: LEAF_ID,
								trustMarkOwners: owners,
							})
						).ok,
					);
				}
				const owners = Object.fromEntries([[type, owner]]);
				t.false(
					(
						await validateTrustMark(jwt, { [type]: [] }, keys, {
							engine: testEngine,
							expectedSubject: LEAF_ID,
							trustMarkOwners: owners,
						})
					).ok,
				);
				const delegation = await signTrustMarkDelegation({
					issuer: TA_ID,
					subject: LEAF_ID,
					trustMarkType: type,
					signer: new SigningEntryFixture(ownerKeys.privateKey),
				});
				const parsed = decodeEntityStatement(jwt);
				if (!parsed.ok) throw new Error(parsed.error.description);
				const delegated = await signEntityStatement(
					{ ...parsed.value.payload, delegation },
					new SigningEntryFixture(fed.leafSigningKey),
					{ typ: JwtTyp.TrustMark },
				);
				t.true(
					(
						await validateTrustMark(delegated, { [type]: [] }, keys, {
							engine: testEngine,
							expectedSubject: LEAF_ID,
							trustMarkOwners: owners,
						})
					).ok,
				);
				t.false(
					(
						await validateTrustMark(delegated, { [type]: [] }, keys, {
							engine: testEngine,
							expectedSubject: LEAF_ID,
							trustMarkOwners: Object.create({ [type]: owner }),
						})
					).ok,
				);
				for (const value of [
					null,
					undefined,
					false,
					{},
					{ sub: TA_ID },
					{ sub: TA_ID, jwks: null },
				]) {
					const result = await validateTrustMark(delegated, { [type]: [] }, keys, {
						engine: testEngine,
						expectedSubject: LEAF_ID,
						trustMarkOwners: { [type]: value } as unknown as Record<
							string,
							CorePublic.TrustMarkOwner
						>,
					});
					t.false(result.ok);
				}
			}
		});
		test("registry properties: builders and chains preserve explicit __proto__ entries", async (t) => {
			const { fed, jwt, keys } = await markFixture("__proto__");
			const issuers = Object.fromEntries([["__proto__", [LEAF_ID]]]);
			const payload = CorePublic.buildEntityConfigurationPayload({
				entityId: TA_ID,
				jwks: { keys: [fed.taPublicKey] },
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: `${TA_ID}/fetch`,
						federation_list_endpoint: `${TA_ID}/list`,
					},
				},
				trustMarkIssuers: issuers,
			});
			const registry = payload.trust_mark_issuers as Record<string, string[]>;
			t.true(Object.hasOwn(registry, "__proto__"));
			t.strictEqual(Object.getPrototypeOf(registry), Object.prototype);
			t.deepEqual(JSON.parse(JSON.stringify(registry)), issuers);
			const anchor = await signEntityStatement(payload, new SigningEntryFixture(fed.taSigningKey));
			const leaf = decodeEntityStatement(fed.leafEcJwt);
			if (!leaf.ok) throw new Error(leaf.error.description);
			const ec = await signEntityStatement(
				{ ...leaf.value.payload, trust_marks: [{ trust_mark_type: "__proto__", trust_mark: jwt }] },
				new SigningEntryFixture(fed.leafSigningKey),
			);
			const result = await validateTrustChain(
				[ec, fed.taSubStatementForLeaf, anchor],
				fed.trustAnchors,
				{ engine: testEngine, verboseErrors: true },
			);
			t.true(result.valid, JSON.stringify(result.errors));
			if (result.valid) t.equal(result.chain.trustMarks.length, 1);
			const rejectedAnchor = await signEntityStatement(
				{ ...payload, trust_mark_issuers: Object.fromEntries([["__proto__", [TA_ID]]]) },
				new SigningEntryFixture(fed.taSigningKey),
			);
			const rejected = await validateTrustChain(
				[ec, fed.taSubStatementForLeaf, rejectedAnchor],
				fed.trustAnchors,
				{ engine: testEngine },
			);
			t.true(rejected.valid);
			if (rejected.valid) {
				t.deepEqual(rejected.chain.trustMarks, []);
				t.equal(rejected.chain.trustMarkEvaluations[0]?.status, "invalid");
			}

			t.true(
				(
					await validateTrustMark(jwt, issuers, keys, {
						engine: testEngine,
						expectedSubject: LEAF_ID,
					})
				).ok,
			);
		});
		test("registry properties: collection ignores inherited marks without issuer discovery", async (t) => {
			const graph = await createCollectionFederation({
				edges: [{ issuer: "ta", subject: "leaf" }],
			});
			const types = ["toString", "constructor", "__proto__"];
			const refs = await Promise.all(
				types.map(async (type) => ({
					trust_mark_type: type,
					trust_mark: await signEntityStatement(
						{
							iss: "https://unlisted.example",
							sub: graph.id("leaf"),
							iat: 1000,
							exp: 4000,
							trust_mark_type: type,
						},
						new SigningEntryFixture(graph.keys.get("leaf")!.privateKey),
						{ typ: JwtTyp.TrustMark },
					),
				})),
			);
			const parsed = decodeEntityStatement(graph.configurations.get("leaf")!);
			if (!parsed.ok) throw new Error(parsed.error.description);
			const jwt = await signEntityStatement(
				{ ...parsed.value.payload, trust_marks: refs },
				new SigningEntryFixture(graph.keys.get("leaf")!.privateKey),
			);
			graph.routes.set(
				`${graph.id("leaf")}/.well-known/openid-federation`,
				() => new Response(jwt, { headers: { "Content-Type": MediaType.EntityStatement } }),
			);
			const anchor = decodeEntityStatement(graph.configurations.get("ta")!);
			if (!anchor.ok) throw new Error(anchor.error.description);
			const root = await signEntityStatement(
				{ ...anchor.value.payload, trust_mark_issuers: {} },
				new SigningEntryFixture(graph.keys.get("ta")!.privateKey),
			);
			graph.routes.set(
				`${graph.id("ta")}/.well-known/openid-federation`,
				() => new Response(root, { headers: { "Content-Type": MediaType.EntityStatement } }),
			);
			const service = new EntityCollectionService({
				trustAnchors: graph.trustAnchors,
				options: collectionOptions({
					engine: testEngine,
					clock: { now: () => 1500 },
					httpClient: graph.httpClient,
				}),
			});
			const refreshed = await service.refresh(graph.id("ta"));
			t.true(refreshed.ok, JSON.stringify(refreshed));
			t.false(graph.requests.some((url) => new URL(url).origin === "https://unlisted.example"));
			for (const type of types) {
				const result = await service.query({ trustAnchor: graph.id("ta"), trustMarkType: [type] });
				t.true(result.ok);
				if (result.ok) t.equal(result.value.entities.length, 0);
			}
		});
	});
	module("core / independent Trust Mark evaluation", () => {
		const type = "https://marks.example/accredited";
		async function fixture() {
			const fed = await createMockFederation();
			const now = Math.floor(Date.now() / 1000);
			const decode = (jwt: string) => {
				const result = decodeEntityStatement(jwt);
				if (!result.ok) throw new Error(result.error.description);
				return result.value.payload;
			};
			const mark = (overrides: Record<string, unknown> = {}, key = fed.taSigningKey) =>
				signEntityStatement(
					{
						iss: TA_ID,
						sub: LEAF_ID,
						trust_mark_type: type,
						iat: now - 600,
						exp: now + 300,
						...overrides,
					},
					new SigningEntryFixture(key),
					{ typ: JwtTyp.TrustMark },
				);
			const leaf = (
				marks: { trust_mark_type: string; trust_mark: string }[],
				overrides: Record<string, unknown> = {},
			) =>
				signEntityStatement(
					{ ...decode(fed.leafEcJwt), trust_marks: marks, ...overrides },
					new SigningEntryFixture(fed.leafSigningKey),
				);
			const anchor = await signEntityStatement(
				{ ...decode(fed.taEcJwt), trust_mark_issuers: { [type]: [TA_ID, OP_ID] } },
				new SigningEntryFixture(fed.taSigningKey),
			);
			const options = { clock: { now: () => now }, clockSkewSeconds: 0, verboseErrors: true };
			return { fed, now, decode, mark, leaf, anchor, options };
		}
		test("keeps chain expiry and validity independent of mixed mark outcomes", async (t) => {
			const f = await fixture();
			const jwt = await f.leaf([
				{ trust_mark_type: type, trust_mark: await f.mark({ exp: f.now - 1 }) },
				{ trust_mark_type: type, trust_mark: await f.mark() },
				{ trust_mark_type: type, trust_mark: await f.mark({ iss: OP_ID }, f.fed.opSigningKey) },
			]);
			const result = await validateTrustChain(
				[jwt, f.fed.taSubStatementForLeaf, f.anchor],
				f.fed.trustAnchors,
				{ ...f.options, engine: testEngine },
			);
			t.true(result.valid);
			if (!result.valid) return;
			t.deepEqual(result.errors, []);
			t.deepEqual(
				result.chain.trustMarkEvaluations.map((m) => [m.referenceIndex, m.status]),
				[
					[0, "invalid"],
					[1, "verified"],
					[2, "unevaluated"],
				],
			);
			t.equal(result.chain.trustMarks.length, 1);
			t.equal(result.chain.expiresAt, f.decode(f.fed.taSubStatementForLeaf).exp);
			t.true(
				CorePublic.checkTrustMarkRequirements(result.chain, { requiredTypes: [type] }, f.options)
					.ok,
			);
			t.false(
				CorePublic.checkTrustMarkRequirements(
					result.chain,
					{ requiredTypes: [`${type}/missing`] },
					f.options,
				).ok,
			);
			t.false(
				CorePublic.checkTrustMarkRequirements(
					result.chain,
					{ requireAllPublished: true },
					f.options,
				).ok,
			);
			t.false(
				CorePublic.checkTrustMarkRequirements(
					result.chain,
					{ requiredTypes: [type], requireAllPublished: true },
					f.options,
				).ok,
			);
		});
		test("missing issuer policy and omitted anchor EC leave marks unevaluated", async (t) => {
			const f = await fixture();
			const jwt = await f.leaf([{ trust_mark_type: type, trust_mark: await f.mark() }]);
			for (const ending of [[f.fed.taEcJwt], []]) {
				const result = await validateTrustChain(
					[jwt, f.fed.taSubStatementForLeaf, ...ending],
					f.fed.trustAnchors,
					{ ...f.options, engine: testEngine },
				);
				t.true(result.valid);
				if (!result.valid) continue;
				t.deepEqual(result.chain.trustMarks, []);
				const evaluation = result.chain.trustMarkEvaluations[0];
				t.equal(evaluation?.status, "unevaluated");
				if (evaluation?.status === "unevaluated")
					t.equal(evaluation.reason, "issuer_policy_unavailable");
			}
		});
		test("uses independently trusted external issuer keys without fetching", async (t) => {
			const f = await fixture();
			const jwt = await f.leaf([
				{ trust_mark_type: type, trust_mark: await f.mark({ iss: OP_ID }, f.fed.opSigningKey) },
			]);
			let calls = 0;
			const result = await validateTrustChain(
				[jwt, f.fed.taSubStatementForLeaf, f.anchor],
				f.fed.trustAnchors,
				{
					engine: testEngine,
					...f.options,
					trustMarkIssuerKeys: new Map([[OP_ID, { keys: [f.fed.opPublicKey] }]]),
					httpClient: async () => {
						calls++;
						throw new Error("Unexpected request");
					},
				},
			);
			t.true(result.valid);
			if (result.valid) {
				t.equal(result.chain.trustMarkEvaluations[0]?.status, "verified");
				t.true(
					CorePublic.checkTrustMarkRequirements(
						result.chain,
						{ requireAllPublished: true },
						f.options,
					).ok,
				);
			}
			t.equal(calls, 0);
		});
		test("rejects unsigned and malformed compact JWT references before mark evaluation", async (t) => {
			const f = await fixture();
			const good = await f.mark();
			const [header, payload, signature] = good.split(".") as [string, string, string];
			const encode = (value: unknown) =>
				btoa(JSON.stringify(value)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
			const malformed = [
				`${encode({ alg: "none", typ: JwtTyp.TrustMark })}.${payload}.`,
				`${encode({ alg: "none", typ: JwtTyp.TrustMark })}.${payload}.${signature}`,
				`${encode({ typ: JwtTyp.TrustMark })}.${payload}.${signature}`,
				`${encode({ alg: "", typ: JwtTyp.TrustMark })}.${payload}.${signature}`,
				`${encode({ alg: 42, typ: JwtTyp.TrustMark })}.${payload}.${signature}`,
				`${header}.${payload}.`,
				`${header}.${payload}.%%%`,
				`${header}.${payload}.A`,
				`${header}.${payload}.${signature}=`,
				`${header}.${payload}.${signature}\n`,
				`${header}.${payload}.${signature}.extra`,
				`${header}=.${payload}.${signature}`,
				`${header}.${payload}=.${signature}`,
			];
			for (const mark of malformed) {
				const jwt = await f.leaf([{ trust_mark_type: type, trust_mark: mark }]);
				for (const anchor of [f.anchor, f.fed.taEcJwt]) {
					const result = await validateTrustChain(
						[jwt, f.fed.taSubStatementForLeaf, anchor],
						f.fed.trustAnchors,
						{ ...f.options, engine: testEngine },
					);
					t.false(result.valid, "syntax failure is independent of available issuer policy");
					t.true(
						result.errors.some(
							(error) =>
								error.field === "trust_marks" && error.message.includes("not a signed JWT"),
						),
					);
				}
			}
		});
		test("well-formed marks with failed verification remain separate from chain validity", async (t) => {
			const f = await fixture();
			const good = await f.mark();
			const [header, payload] = good.split(".");
			const wrongSignature = btoa(String.fromCharCode(...new Uint8Array(64))).replace(/=/g, "");
			const unknownAlgorithm = btoa(
				JSON.stringify({
					alg: "custom-signature-algorithm",
					typ: JwtTyp.TrustMark,
					kid: "custom-key",
				}),
			)
				.replace(/=/g, "")
				.replace(/\+/g, "-")
				.replace(/\//g, "_");
			for (const mark of [
				`${header}.${payload}.${wrongSignature}`,
				`${unknownAlgorithm}.${payload}.${wrongSignature}`,
				await f.mark({ exp: f.now - 1 }),
			]) {
				const jwt = await f.leaf([{ trust_mark_type: type, trust_mark: mark }]);
				const result = await validateTrustChain(
					[jwt, f.fed.taSubStatementForLeaf, f.anchor],
					f.fed.trustAnchors,
					{ ...f.options, engine: testEngine },
				);
				t.true(result.valid);
				if (result.valid) {
					t.deepEqual(result.chain.trustMarks, []);
					t.equal(result.chain.trustMarkEvaluations[0]?.status, "invalid");
					t.false(
						CorePublic.checkTrustMarkRequirements(
							result.chain,
							{ requiredTypes: [type] },
							f.options,
						).ok,
					);
				}
			}
		});

		test("reference syntax and chain signatures remain mandatory", async (t) => {
			const f = await fixture();
			for (const ref of [
				{ trust_mark_type: type, trust_mark: "not-a-jwt" },
				{ trust_mark_type: `${type}/wrong`, trust_mark: await f.mark() },
			]) {
				const jwt = await f.leaf([ref]);
				t.false(
					(
						await validateTrustChain(
							[jwt, f.fed.taSubStatementForLeaf, f.anchor],
							f.fed.trustAnchors,
							{ ...f.options, engine: testEngine },
						)
					).valid,
				);
			}
			const jwt = await f.leaf([{ trust_mark_type: type, trust_mark: await f.mark() }]);
			const wrong = await signEntityStatement(
				f.decode(jwt),
				new SigningEntryFixture(f.fed.opSigningKey),
			);
			t.false(
				(
					await validateTrustChain(
						[wrong, f.fed.taSubStatementForLeaf, f.anchor],
						f.fed.trustAnchors,
						{ ...f.options, engine: testEngine },
					)
				).valid,
			);
		});
		test("requirements handle empty publications and recheck mark and chain expiry", async (t) => {
			const f = await fixture();
			const empty = await validateTrustChain(
				[f.fed.leafEcJwt, f.fed.taSubStatementForLeaf, f.anchor],
				f.fed.trustAnchors,
				{ ...f.options, engine: testEngine },
			);
			t.true(empty.valid);
			if (empty.valid) {
				t.true(
					CorePublic.checkTrustMarkRequirements(
						empty.chain,
						{ requireAllPublished: true },
						f.options,
					).ok,
				);
				t.false(
					CorePublic.checkTrustMarkRequirements(empty.chain, { requiredTypes: [type] }, f.options)
						.ok,
				);
			}
			const jwt = await f.leaf([{ trust_mark_type: type, trust_mark: await f.mark() }]);
			const result = await validateTrustChain(
				[jwt, f.fed.taSubStatementForLeaf, f.anchor],
				f.fed.trustAnchors,
				{ ...f.options, engine: testEngine },
			);
			if (!result.valid) throw new Error(JSON.stringify(result.errors));
			t.false(
				CorePublic.checkTrustMarkRequirements(
					result.chain,
					{ requiredTypes: [type] },
					{ clock: { now: () => f.now + 300 }, clockSkewSeconds: 0 },
				).ok,
			);
			t.true(
				CorePublic.checkTrustMarkRequirements(
					result.chain,
					{},
					{ clock: { now: () => f.now + 300 }, clockSkewSeconds: 0 },
				).ok,
			);
			t.false(
				CorePublic.checkTrustMarkRequirements(
					result.chain,
					{},
					{ clock: { now: () => result.chain.expiresAt } },
				).ok,
			);
		});
		test("requirements recheck delegation expiry and future issuance", async (t) => {
			const f = await fixture();
			const delegation = await signTrustMarkDelegation({
				issuer: TA_ID,
				subject: TA_ID,
				trustMarkType: type,
				signer: new SigningEntryFixture(f.fed.taSigningKey),
				clock: f.options.clock,
				ttlSeconds: 100,
			});
			const jwt = await f.leaf([
				{ trust_mark_type: type, trust_mark: await f.mark({ delegation }) },
			]);
			const root = await signEntityStatement(
				{
					...f.decode(f.anchor),
					trust_mark_owners: { [type]: { sub: TA_ID, jwks: { keys: [f.fed.taPublicKey] } } },
				},
				new SigningEntryFixture(f.fed.taSigningKey),
			);
			const result = await validateTrustChain(
				[jwt, f.fed.taSubStatementForLeaf, root],
				f.fed.trustAnchors,
				{ ...f.options, engine: testEngine },
			);
			t.true(result.valid);
			if (!result.valid) return;
			t.equal(result.chain.trustMarkEvaluations[0]?.status, "verified");
			t.true(
				CorePublic.checkTrustMarkRequirements(result.chain, { requiredTypes: [type] }, f.options)
					.ok,
			);
			for (const now of [f.now + 100, f.now - 1]) {
				t.false(
					CorePublic.checkTrustMarkRequirements(
						result.chain,
						{ requiredTypes: [type] },
						{ clock: { now: () => now }, clockSkewSeconds: 0 },
					).ok,
				);
			}
		});

		test("prepared validation reevaluates marks at completion time", async (t) => {
			const f = await fixture();
			const jwt = await f.leaf([{ trust_mark_type: type, trust_mark: await f.mark() }]);
			let now = f.now;
			const prepared = await CorePublic.prepareTrustChainValidation(
				[jwt, f.fed.taSubStatementForLeaf, f.anchor],
				f.fed.trustAnchors,
				{ engine: testEngine, ...f.options, clock: { now: () => now }, deferredClaims: [] },
			);
			t.true(prepared.ok);
			if (!prepared.ok) return;
			now += 301;
			const completed = await CorePublic.completeTrustChainValidation(prepared.value);
			t.true(completed.ok);
			if (completed.ok) {
				t.deepEqual(completed.value.trustMarks, []);
				t.equal(completed.value.trustMarkEvaluations[0]?.status, "invalid");
			}
		});
		test("explicit registration binds the signed request while reporting an invalid mark", async (t) => {
			const f = await fixture();
			const request = await f.leaf(
				[{ trust_mark_type: type, trust_mark: await f.mark({ exp: f.now - 1 }) }],
				{ aud: OP_ID },
			);
			const result = await validateTrustChain(
				[request, f.fed.taSubStatementForLeaf, f.anchor],
				f.fed.trustAnchors,
				{
					engine: testEngine,
					...f.options,
					explicitRegistrationRequest: { jwt: request, audience: OP_ID },
				},
			);
			t.true(result.valid, JSON.stringify(result.errors));
			if (result.valid) t.equal(result.chain.trustMarkEvaluations[0]?.status, "invalid");
			const forged = await signEntityStatement(
				f.decode(request),
				new SigningEntryFixture(f.fed.opSigningKey),
			);
			t.false(
				(
					await validateTrustChain(
						[forged, f.fed.taSubStatementForLeaf, f.anchor],
						f.fed.trustAnchors,
						{
							engine: testEngine,
							...f.options,
							explicitRegistrationRequest: { jwt: forged, audience: OP_ID },
						},
					)
				).valid,
			);
		});
	});
};
