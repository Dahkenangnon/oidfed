import type QUnit from "qunit";
import { InternalErrorCode, JwtTyp, MediaType } from "../../../../packages/core/src/constants.js";
import { buildCollectionSnapshot } from "../../../../packages/core/src/entity-collection/refresh.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	EntityCollectionService,
	fetchSubordinateEvents,
} from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { verifyEntityStatement } from "../../../../packages/core/src/jose/verify.js";
import { JWKSchema } from "../../../../packages/core/src/schemas/jwk.js";
import { MemoryEntityCollectionStore } from "../../../../packages/core/src/storage/collection-memory.js";
import { entityId } from "../../../../packages/core/src/types.js";
import { collectionOptions } from "../../../storage-fixtures.js";
import { LEAF_ID } from "../../fixtures/index.js";
import { signProtocolFixture } from "../../fixtures/protocol-jwt.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";
import * as SubordinateEventsFixture from "../../fixtures/subordinate-events.js";
import { walletFederation } from "../../fixtures/wallet.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("core / publication and collection safeguards", () => {
		test("fragment-free fetchers reject a bare delimiter before requesting", async (t) => {
			let calls = 0;
			const id = entityId("https://entity.example");
			const options = {
				expectedIssuer: id,
				expectedOwner: id,
				httpClient: async () => {
					calls++;
					return new Response("{}", { headers: { "content-type": "application/json" } });
				},
			};
			const url = "https://entity.example/endpoint#";
			const keys = { keys: [] };
			const results = await Promise.all([
				CorePublic.fetchJwkSet(url, { ...options, engine: testEngine }),
				CorePublic.fetchSignedJwkSet(url, keys, { ...options, engine: testEngine }),
				CorePublic.fetchHistoricalKeys(url, keys, { ...options, engine: testEngine }),
				CorePublic.fetchTrustMarkList(
					url,
					{ trustMarkType: "custom" },
					{ ...options, engine: testEngine },
				),
				CorePublic.fetchTrustMark(
					url,
					{ trustMarkType: "custom", sub: id },
					{ ...options, engine: testEngine },
				),
				CorePublic.fetchTrustMarkStatus(url, "signed-trust-mark", keys, {
					...options,
					engine: testEngine,
				}),
			]);
			for (const result of results) {
				t.false(result.ok);
				if (!result.ok) t.true(result.error.description.includes("fragment"));
			}
			t.equal(calls, 0);
		});

		test("event information URLs remain data and trigger no additional retrieval", async (t) => {
			const f = await SubordinateEventsFixture.fixture();
			for (const uri of [
				"https://info.example/",
				"http://info.example/",
				"data:text/plain,event",
				"javascript:alert(1)",
			]) {
				const jwt = await signEntityStatement(
					{
						iss: SubordinateEventsFixture.issuer,
						sub: SubordinateEventsFixture.subject,
						iat: 1500,
						federation_registration_events: [{ iat: 1400, event: "", information_uri: uri }],
					},
					new SigningEntryFixture(f.key.privateKey),
					{ typ: JwtTyp.EntityEventsStatement },
				);
				let calls = 0;
				const result = await fetchSubordinateEvents(
					SubordinateEventsFixture.endpoint,
					SubordinateEventsFixture.subject,
					{
						engine: testEngine,
						...f.options,
						httpClient: async () => {
							calls++;
							return new Response(jwt, {
								headers: {
									"content-type": "application/entity-events-statement+jwt;charset=UTF-8",
								},
							});
						},
					},
				);
				t.true(result.ok, uri);
				t.equal(calls, 1, "only the history endpoint is fetched");
			}
		});

		test("publication rejects conflicting identities and protocol keys on federation metadata", async (t) => {
			const key = await generateSigningKey("ES256");
			const base = {
				entityId: entityId("https://entity.example"),
				jwks: { keys: [key.publicKey] },
				issuedAt: 1500,
			};
			for (const type of ["openid_provider", "oauth_authorization_server"])
				t.throws(
					() =>
						CorePublic.buildEntityConfigurationPayload({
							...base,
							metadata: { [type]: { issuer: "https://other.example" } },
						}),
					/issuer/,
				);
			for (const field of ["jwks", "jwks_uri", "signed_jwks_uri"])
				t.throws(
					() =>
						CorePublic.buildEntityConfigurationPayload({
							...base,
							metadata: {
								federation_entity: {
									[field]: field === "jwks" ? base.jwks : "https://entity.example/keys",
								},
							},
						}),
					/federation_entity/,
				);
			t.ok(
				CorePublic.buildEntityConfigurationPayload({ ...base, metadata: { openid_provider: {} } }),
			);
			t.ok(
				CorePublic.buildSubordinateStatementPayload({
					issuer: base.entityId,
					subject: entityId("https://child.example"),
					jwks: base.jwks,
					metadata: { openid_provider: { issuer: "https://child.example" } },
					issuedAt: 1500,
				}),
			);
		});
		test("identifier delimiters are rejected while encoded delimiters retain exact identity", (t) => {
			for (const suffix of ["?", "#", "?a=1", "#fragment"]) {
				const id = `https://entity.example/${suffix}`;
				t.false(CorePublic.isValidEntityId(id));
				t.false(CorePublic.EntityIdSchema.safeParse(id).success);
				t.throws(() => entityId(id));
			}
			const id = "https://entity.example:8443/path%23part%3F";
			t.equal(entityId(id), id);
			t.true(CorePublic.EntityIdSchema.safeParse(id).success);
		});
		test("optional policy checks preserve absent properties", (t) => {
			for (const operator of [{ essential: false }, { subset_of: ["x"] }, { one_of: ["x"] }]) {
				const result = CorePublic.applyMetadataPolicy(
					{ openid_relying_party: {} },
					{ openid_relying_party: { optional: operator } },
				);
				t.true(result.ok);
				if (result.ok) {
					t.false(Object.hasOwn(result.value.openid_relying_party!, "optional"));
					t.deepEqual(Object.keys(result.value.openid_relying_party!), []);
					t.equal(JSON.stringify(result.value), '{"openid_relying_party":{}}');
				}
			}
		});
		test("malformed display claims do not hide entities or their descendants", async (t) => {
			const f = await walletFederation({
				verifierMetadata: {
					logo_uri: "relative",
					"display_name#en#fr": "bad",
					display_name: "Verifier",
					keywords: [],
				},
			});
			// The verifier also publishes authority endpoints for this traversal fixture.
			const decoded = CorePublic.decodeEntityStatement(f.chains.get(f.ids.verifier)![0]!);
			if (!decoded.ok) throw new Error("fixture");
			const payload = decoded.value.payload;
			const jwt = await signEntityStatement(
				{
					...payload,
					metadata: {
						...payload.metadata,
						federation_entity: {
							federation_fetch_endpoint: `${f.ids.verifier}/fetch`,
							federation_list_endpoint: `${f.ids.verifier}/list`,
						},
					},
				},
				new SigningEntryFixture(f.keys.verifier.privateKey),
			);
			f.routes.set(
				`${f.ids.verifier}/.well-known/openid-federation`,
				() => new Response(jwt, { headers: { "Content-Type": MediaType.EntityStatement } }),
			);
			f.routes.set(`${f.ids.anchor}/list`, () => Response.json([f.ids.verifier]));
			f.routes.set(`${f.ids.verifier}/list`, () => Response.json([f.ids.provider]));
			const childEc = CorePublic.decodeEntityStatement(f.chains.get(f.ids.provider)![0]!);
			if (!childEc.ok) throw new Error("fixture");
			const child = await signEntityStatement(
				{ ...childEc.value.payload, authority_hints: [f.ids.verifier] },
				new SigningEntryFixture(f.keys.provider.privateKey),
			);
			f.routes.set(
				`${f.ids.provider}/.well-known/openid-federation`,
				() => new Response(child, { headers: { "Content-Type": MediaType.EntityStatement } }),
			);
			const childSs = await signEntityStatement(
				{
					iss: f.ids.verifier,
					sub: f.ids.provider,
					iat: 1000,
					exp: 5000,
					jwks: { keys: [f.keys.provider.publicKey] },
				},
				new SigningEntryFixture(f.keys.verifier.privateKey),
			);
			f.routes.set(
				`${f.ids.verifier}/fetch?sub=${encodeURIComponent(f.ids.provider)}`,
				() => new Response(childSs, { headers: { "Content-Type": MediaType.EntityStatement } }),
			);
			const result = await buildCollectionSnapshot(f.ids.anchor, {
				trustAnchors: f.anchors,
				options: { ...f.options },
			});
			t.true(result.ok);
			if (result.ok) {
				t.equal(result.value.entries.length, 2);
				const info = result.value.entries.find(
					(e) => String(e.entity.entity_id) === String(f.ids.verifier),
				)?.entity.entity_infos?.openid_credential_verifier;
				t.deepEqual(info, { display_name: "Verifier" });
			}
		});
		test("cursor pressure preserves continuations and reports temporary capacity errors", async (t) => {
			const f = await walletFederation();
			const store = new MemoryEntityCollectionStore({ maxCursors: 2, clock: f.clock });
			await store.publish({
				id: "test",
				trustAnchor: f.ids.anchor,
				lastUpdated: 1500,
				entries: [f.ids.provider, f.ids.verifier].map((entity_id) => ({
					entity: CorePublic.EntityCollectionEntitySchema.parse({ entity_id }),
					expiresAt: 5000,
					verifiedMarks: [],
				})),
			});
			const service = new EntityCollectionService({
				trustAnchors: f.anchors,

				options: collectionOptions({ engine: testEngine, clock: f.clock }, store),
				cursorTtlSeconds: 10,
			});
			const first = await service.query({ trustAnchor: f.ids.anchor, limit: 1 });
			if (!first.ok || !first.value.next) throw new Error("fixture");
			const from = first.value.next;
			const before = await store.cursor(from);
			for (let i = 0; i < 4; i++) {
				const empty = await service.query({ trustAnchor: f.ids.anchor, limit: 0, from });
				t.true(empty.ok);
				if (empty.ok) t.equal(empty.value.next, from);
			}
			t.deepEqual(await store.cursor(from), before);
			t.true((await service.query({ trustAnchor: f.ids.anchor, limit: 0 })).ok);
			const full = await service.handleRequest(
				new Request(`https://collection.example?trust_anchor=${f.ids.anchor}&limit=0`),
			);
			t.equal(full.status, 503);
			const resumed = await service.query({ trustAnchor: f.ids.anchor, limit: 1, from });
			t.true(resumed.ok);
			if (resumed.ok) t.equal(resumed.value.entities[0]?.entity_id, f.ids.verifier);
			t.false(
				(await service.query({ trustAnchor: f.ids.anchor, limit: 0, from, query: "changed" })).ok,
			);
			f.setTime(1510);
			t.true((await service.query({ trustAnchor: f.ids.anchor, limit: 0 })).ok);
			const expired = await service.query({ trustAnchor: f.ids.anchor, from });
			t.false(expired.ok);
		});
	});

	module("core / protocol key identifiers", () => {
		test("separates protocol metadata keys from federation keys", async (t) => {
			const { publicKey } = await generateSigningKey();
			const anonymous = { ...publicKey };
			delete anonymous.kid;
			for (const keys of [[anonymous], [publicKey, publicKey]]) {
				t.true(CorePublic.MetadataJWKSetSchema.safeParse({ keys }).success);
				t.false(CorePublic.JWKSetSchema.safeParse({ keys }).success);
				t.false(CorePublic.validatePublicJwkSet({ keys }).ok);
			}
			for (const keys of [[{ ...anonymous, d: "secret" }], [{ kty: "oct", k: "secret" }]]) {
				t.false(CorePublic.MetadataJWKSetSchema.safeParse({ keys }).success);
			}
		});

		test("resolves all protocol-key representations with optional identifiers", async (t) => {
			const federation = await generateSigningKey();
			const protocol = await generateSigningKey();
			const anonymous = { ...protocol.publicKey };
			delete anonymous.kid;
			for (const keys of [[anonymous], [protocol.publicKey, protocol.publicKey]]) {
				const jwt = await signEntityStatement(
					{ iss: LEAF_ID, sub: LEAF_ID, keys },
					new SigningEntryFixture(federation.privateKey),
					{ typ: JwtTyp.JwkSet },
				);
				for (const source of ["jwks", "jwks_uri", "signed_jwks_uri"] as const) {
					const result = await CorePublic.resolveEntityKeys(
						{ [source]: source === "jwks" ? { keys } : `${LEAF_ID}/keys` },
						{ keys: [federation.publicKey] },
						{
							engine: testEngine,
							expectedIssuer: LEAF_ID,
							expectedOwner: LEAF_ID,
							httpClient: async () =>
								new Response(source === "signed_jwks_uri" ? jwt : JSON.stringify({ keys }), {
									headers: {
										"content-type":
											source === "signed_jwks_uri" ? "application/jwk-set+jwt" : "application/json",
									},
								}),
						},
					);
					t.true(result.ok, source);
					if (result.ok) {
						t.equal(result.value.source, source);
						t.deepEqual(result.value.keys, keys);
					}
				}
			}
			for (const signer of [federation.privateKey, protocol.privateKey]) {
				const jwt = await signProtocolFixture(
					{ iss: LEAF_ID, sub: LEAF_ID, keys: [anonymous] },
					new SigningEntryFixture(signer),
					{
						typ: JwtTyp.JwkSet,
						...(signer === federation.privateKey ? { extraHeaders: { kid: undefined } } : {}),
					},
				);
				t.false(
					(
						await CorePublic.verifySignedJwkSet(
							jwt,
							{ keys: [federation.publicKey] },
							{ engine: testEngine, expectedIssuer: LEAF_ID, expectedOwner: LEAF_ID },
						)
					).ok,
					"signed metadata still needs its federation envelope identifier and signature",
				);
			}
		});

		test("an absent protocol typ expectation still binds the header and signature", async (t) => {
			const pair = await generateSigningKey();
			const other = await generateSigningKey();
			const options = { expectedTyp: undefined, clock: { now: () => 1500 } };
			const untyped = await signProtocolFixture(
				{ exp: 2000 },
				new SigningEntryFixture(pair.privateKey),
				{
					extraHeaders: { typ: undefined },
				},
			);
			t.true(
				(
					await CorePublic.verifyProtocolJwt(
						untyped,
						{ keys: [pair.publicKey] },
						{ ...options, engine: testEngine },
					)
				).ok,
			);
			t.false(
				(
					await CorePublic.verifyProtocolJwt(
						untyped,
						{ keys: [pair.publicKey] },
						{ engine: testEngine, ...options, expectedTyp: "oauth-authz-req+jwt" },
					)
				).ok,
			);
			t.false(
				(
					await CorePublic.verifyProtocolJwt(
						untyped,
						{ keys: [{ ...other.publicKey, kid: pair.publicKey.kid }] },
						{ ...options, engine: testEngine },
					)
				).ok,
			);
			const typed = await signProtocolFixture(
				{ exp: 2000 },
				new SigningEntryFixture(pair.privateKey),
				{
					typ: "JWT",
				},
			);
			t.false(
				(
					await CorePublic.verifyProtocolJwt(
						typed,
						{ keys: [pair.publicKey] },
						{ ...options, engine: testEngine },
					)
				).ok,
			);
		});

		test("permits an absent header identifier only for a single protocol key", async (t) => {
			const pair = await generateSigningKey();
			const other = await generateSigningKey();
			const anonymous = { ...pair.publicKey };
			delete anonymous.kid;
			const jwt = await signProtocolFixture(
				{ iss: LEAF_ID, exp: 2000 },
				new SigningEntryFixture(pair.privateKey),
				{
					typ: "oauth-authz-req+jwt",
					extraHeaders: { kid: undefined },
				},
			);
			const options = {
				expectedTyp: "oauth-authz-req+jwt",
				clock: { now: () => 1500 },
				clockSkewSeconds: 0,
			};
			for (const key of [anonymous, pair.publicKey]) {
				t.true(
					(
						await CorePublic.verifyProtocolJwt(
							jwt,
							{ keys: [key] },
							{ engine: testEngine, ...options, keyIdPolicy: "single-key" },
						)
					).ok,
				);
				t.false(
					(
						await CorePublic.verifyProtocolJwt(
							jwt,
							{ keys: [key] },
							{ ...options, engine: testEngine },
						)
					).ok,
					"default requires kid",
				);
			}
			t.false(
				(
					await CorePublic.verifyProtocolJwt(
						jwt,
						{ keys: [pair.publicKey, { ...other.publicKey, use: "enc" }] },
						{ engine: testEngine, ...options, keyIdPolicy: "single-key" },
					)
				).ok,
				"count all published keys before signing-key selection",
			);
			t.false(
				(
					await verifyEntityStatement(
						jwt,
						{ keys: [pair.publicKey] },
						{ ...options, engine: testEngine },
					)
				).ok,
				"federation verifier remains strict",
			);
		});

		for (const alg of ["RS256", "PS256"] as const) {
			test(`skips undersized ${alg} candidates without depending on key order`, async (t) => {
				const pair = await generateSigningKey(alg);
				const smallPair = await crypto.subtle.generateKey(
					{
						name: alg === "RS256" ? "RSASSA-PKCS1-v1_5" : "RSA-PSS",
						modulusLength: 1024,
						publicExponent: new Uint8Array([1, 0, 1]),
						hash: "SHA-256",
					},
					true,
					["sign", "verify"],
				);
				const exported = await crypto.subtle.exportKey("jwk", smallPair.publicKey);
				const small = JWKSchema.parse({
					kty: "RSA",
					n: exported.n,
					e: exported.e,
					kid: pair.publicKey.kid,
					alg,
					use: "sig" as const,
				});
				const options = {
					expectedTyp: "oauth-authz-req+jwt",
					clock: { now: () => 1500 },
					clockSkewSeconds: 0,
				};
				const sign = (claims: Record<string, unknown>) =>
					signEntityStatement(claims, new SigningEntryFixture(pair.privateKey), {
						typ: options.expectedTyp,
					});
				const jwt = await sign({ iss: LEAF_ID, exp: 2000 });
				for (const keys of [
					[small, pair.publicKey],
					[pair.publicKey, small],
				]) {
					const verified = await CorePublic.verifyProtocolJwt(
						jwt,
						{ keys },
						{ ...options, engine: testEngine },
					);
					t.true(
						verified.ok,
						verified.ok
							? "valid signature survives either candidate order"
							: String(verified.error.cause),
					);
					for (const claims of [{ exp: 1500 }, { exp: 2000, nbf: 1501 }]) {
						t.false(
							(
								await CorePublic.verifyProtocolJwt(
									await sign(claims),
									{ keys },
									{ ...options, engine: testEngine },
								)
							).ok,
							"JWT time failures remain fatal",
						);
					}
				}
				for (const keys of [[small], [small, small]]) {
					t.false(
						(await CorePublic.verifyProtocolJwt(jwt, { keys }, { ...options, engine: testEngine }))
							.ok,
						"all unusable candidates fail closed",
					);
				}
			});
		}

		test("matches identifiers and signing capabilities before verifying", async (t) => {
			const pair = await generateSigningKey();
			const other = await generateSigningKey();
			const rsa = await generateSigningKey("RS256");
			const options = {
				expectedTyp: "oauth-authz-req+jwt",
				clock: { now: () => 1500 },
				clockSkewSeconds: 0,
			};
			const jwt = await signEntityStatement(
				{ iss: LEAF_ID, exp: 2000 },
				new SigningEntryFixture(pair.privateKey),
				{ typ: options.expectedTyp },
			);
			const shared = { ...rsa.publicKey, kid: pair.publicKey.kid };
			for (const keys of [
				[shared, pair.publicKey],
				[pair.publicKey, shared],
				[{ ...other.publicKey, kid: pair.publicKey.kid }, pair.publicKey],
			]) {
				t.true(
					(await CorePublic.verifyProtocolJwt(jwt, { keys }, { ...options, engine: testEngine }))
						.ok,
					"verifies a compatible candidate with shared kid",
				);
			}
			for (const key of [
				{ ...pair.publicKey, kid: "different" },
				{ ...pair.publicKey, use: "enc" as const },
				{ ...pair.publicKey, key_ops: ["encrypt" as const] },
				{ ...pair.publicKey, alg: "ES384" },
				{ ...pair.publicKey, crv: "P-384" },
				{ ...other.publicKey, kid: pair.publicKey.kid },
			])
				t.false(
					(
						await CorePublic.verifyProtocolJwt(
							jwt,
							{ keys: [key] },
							{ ...options, engine: testEngine },
						)
					).ok,
				);
			for (const header of [{ kid: "unknown" }, { kid: 42 }, { kid: "" }, { typ: "JWT" }]) {
				const invalid = await signProtocolFixture(
					{ iss: LEAF_ID, exp: 2000 },
					new SigningEntryFixture(pair.privateKey),
					{ typ: options.expectedTyp, extraHeaders: header },
				);
				t.false(
					(
						await CorePublic.verifyProtocolJwt(
							invalid,
							{ keys: [pair.publicKey] },
							{ engine: testEngine, ...options, keyIdPolicy: "single-key" },
						)
					).ok,
				);
			}
			for (const claims of [{ exp: 1500 }, { exp: 2000, nbf: 1501 }]) {
				const expired = await signEntityStatement(
					{ iss: LEAF_ID, ...claims },
					new SigningEntryFixture(pair.privateKey),
					{ typ: options.expectedTyp },
				);
				t.false(
					(
						await CorePublic.verifyProtocolJwt(
							expired,
							{ keys: [pair.publicKey] },
							{ ...options, engine: testEngine },
						)
					).ok,
					"JWT time claims remain enforced",
				);
			}
			const { SignJWT } = await import("jose");
			const symmetric = await new SignJWT({})
				.setProtectedHeader({ alg: "HS256", typ: options.expectedTyp })
				.sign(new Uint8Array(32));
			const unsupported = await CorePublic.verifyProtocolJwt(
				symmetric,
				{ keys: [pair.publicKey] },
				{ ...options, engine: testEngine },
			);
			t.false(unsupported.ok);
			if (!unsupported.ok) t.equal(unsupported.error.code, InternalErrorCode.UnsupportedAlg);
		});
	});
};
