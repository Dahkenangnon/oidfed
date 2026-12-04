import { assertStorageView, createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import { TrustAnchor } from "../../../packages/authority/src/index.js";
import {
	decodeEntityStatement,
	entityId,
	FederationEntityMetadataSchema,
	fetchExtendedSubordinatesList,
	fetchSubordinateEvents,
	type HttpClient,
	JWT_BEARER_CLIENT_ASSERTION_TYPE,
	JwtTyp,
	MediaType,
	SubordinateEventSchema,
	signEntityStatement,
	verifySubordinateEventsResponse,
} from "../../../packages/core/src/index.js";
import { Leaf } from "../../../packages/leaf/src/index.js";
import { memoryStorage } from "../../storage-fixtures.js";
import {
	fixtureHostConfig,
	fixtureSigner,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../fixtures/software-crypto.js";
import * as SubordinateEventsFixture from "../fixtures/subordinate-events.js";

export default function integrationTests(QUnit: QUnit): void {
	{
		const { issuer, subject, endpoint, fixture } = SubordinateEventsFixture;
		QUnit.module("Subordinate Events Draft 01", () => {
			for (const intermediate of [false, true]) {
				QUnit.test(
					`${intermediate ? "Intermediate" : "TrustAnchor"} captures changes and retains history`,
					async (assert) => {
						const f = await fixture(intermediate);
						await f.authority.registerSubordinate({
							...f.record,
							metadataPolicy: { openid_relying_party: { organization_name: { value: "Initial" } } },
						});
						assert.deepEqual(await f.storage.subordinateEvent.history(issuer, subject), [
							{ iat: 1500, event: "registration" },
						]);
						await f.authority.updateSubordinate(subject, {
							metadata: { openid_relying_party: { organization_name: "Client" } },
						});
						assert.deepEqual(
							(await f.storage.subordinateEvent?.history(issuer, subject))?.map((e) => e.event),
							["registration"],
							"no-op update has no event",
						);
						const nextKey = await generateSigningKey("ES256");
						await f.authority.updateSubordinate(subject, {
							metadata: { openid_relying_party: { organization_name: "Renamed" } },
							metadataPolicy: { openid_relying_party: { organization_name: { value: "Policy" } } },
							jwks: { keys: [nextKey.publicKey, f.clientKey.publicKey] },
						});
						await f.authority.updateSubordinate(subject, {
							jwks: { keys: [f.clientKey.publicKey, nextKey.publicKey] },
						});
						await f.authority.recordSubordinateEvents(subject, [
							{ iat: -0.5, event: "suspension" },
							{ iat: 1500, event: "operator.custom" },
						]);
						assert.true(
							Boolean(await f.storage.subordinate.fetch(subject)),
							"recording suspension does not remove registration",
						);
						const history = await f.storage.subordinateEvent?.history(issuer, subject);
						assert.deepEqual(
							history?.map((e) => e.event),
							[
								"registration",
								"metadata_update",
								"metadata_policy_update",
								"jwks_update",
								"suspension",
								"operator.custom",
							],
						);
						assert.true(
							history?.slice(0, 4).every((e) => e.iat === 1500),
							"later operations retain legitimate equal timestamps",
						);
						await f.authority.revokeSubordinate(subject);
						assert.strictEqual(await f.storage.subordinate.fetch(subject), undefined);
						f.setNow(1600.5);
						const fetched = await fetchSubordinateEvents(endpoint, subject, {
							...f.options,
							engine: testEngine,
						});
						assert.true(fetched.ok);
						if (fetched.ok) {
							assert.strictEqual(fetched.value.iat, 1600.5);
							assert.strictEqual(fetched.value.exp, undefined);
							assert.strictEqual(fetched.value.federation_registration_events[0]?.iat, 1500);
							assert.strictEqual(
								fetched.value.federation_registration_events.at(-1)?.event,
								"revocation",
							);
						}
						await f.authority.registerSubordinate(f.record);
						assert.strictEqual(
							(await f.storage.subordinateEvent?.history(issuer, subject))?.at(-1)?.event,
							"registration",
						);
					},
				);
			}

			QUnit.test("legacy imported events remain visible after revocation", async (assert) => {
				const f = await fixture();
				const registration = { iat: 1500, event: "registration" };
				const update = { iat: 1500, event: "jwks_update" };
				await f.storage.subordinate.register({ ...f.record, createdAt: 1500, updatedAt: 1500 });
				await f.authority.recordSubordinateEvents(subject, [registration]);
				await f.authority.recordSubordinateEvents(subject, [update]);

				const fetchUrl = new URL(f.config.metadata.federation_entity.federation_fetch_endpoint);
				fetchUrl.searchParams.set("sub", subject);
				assert.strictEqual((await f.options.httpClient(fetchUrl.href)).status, 200);
				f.setNow(1600);
				await f.authority.revokeSubordinate(subject);
				assert.strictEqual((await f.options.httpClient(fetchUrl.href)).status, 404);

				const expected = [registration, update, { iat: 1600, event: "revocation" }];
				assert.deepEqual(await f.storage.subordinateEvent.history(issuer, subject), expected);
				const result = await fetchSubordinateEvents(endpoint, subject, {
					...f.options,
					engine: testEngine,
				});
				assert.true(result.ok);
				if (result.ok) assert.deepEqual(result.value.federation_registration_events, expected);
			});

			QUnit.test("verification retains revocation after equal-time events", async (assert) => {
				const f = await fixture();
				const events = [
					{ iat: 1400, event: "registration" },
					{ iat: 1400, event: "jwks_update" },
					{ iat: 1450, event: "revocation" },
				];
				const jwt = await signEntityStatement(
					{ iss: issuer, sub: subject, iat: 1500, federation_registration_events: events },
					new SigningEntryFixture(f.key.privateKey),
					{ typ: JwtTyp.EntityEventsStatement },
				);
				const result = await verifySubordinateEventsResponse(jwt, f.options.issuerJwks, {
					issuer,
					subject,
					engine: testEngine,
					clock: f.clock,
				});
				assert.true(result.ok);
				if (result.ok) assert.deepEqual(result.value.federation_registration_events, events);
			});

			QUnit.test(
				"authority signer rollover changes response keys without a subordinate update",
				async (assert) => {
					const f = await fixture();
					await f.authority.registerSubordinate(f.record);
					const before = await f.storage.subordinateEvent?.history(issuer, subject);
					const next = await generateSigningKey("ES256");
					const signer = new SigningEntryFixture(next.privateKey);
					await f.crypto.keyring.publish(
						"federation",
						fixtureSigner({ signer, publicJwk: next.publicKey }),
					);
					await f.crypto.keyring.activate("federation", signer.kid);
					const jwt = await f.authority.getSubordinateEvents(subject);
					assert.true(
						(
							await verifySubordinateEventsResponse(
								jwt,
								{ keys: [next.publicKey] },
								{ engine: testEngine, issuer, subject, clock: f.clock },
							)
						).ok,
					);
					assert.false(
						(
							await verifySubordinateEventsResponse(jwt, f.options.issuerJwks, {
								engine: testEngine,
								issuer,
								subject,
								clock: f.clock,
							})
						).ok,
					);
					assert.deepEqual(await f.storage.subordinateEvent?.history(issuer, subject), before);
				},
			);

			QUnit.test(
				"history is detached, issuer scoped, independent of raw writes, and atomic",
				async (assert) => {
					const f = await fixture();
					await f.storage.subordinate.register({ ...f.record, createdAt: 1, updatedAt: 2 });
					let fetched = await fetchSubordinateEvents(endpoint, subject, {
						...f.options,
						engine: testEngine,
					});
					assert.true(fetched.ok);
					if (fetched.ok)
						assert.deepEqual(
							fetched.value.federation_registration_events,
							[],
							"raw writes do not backfill events",
						);
					const events = f.storage.subordinateEvent;
					if (!events) throw new Error("Missing events storage");
					const input = { iat: 5, event: "registration", extra: { nested: 1 } };
					await events.append(issuer, subject, [input, input]);
					input.extra.nested = 999;
					const detached = await events.history(issuer, subject);
					const first = detached[0];
					if (!first) throw new Error("Expected a stored event");
					(first.extra as { nested: number }).nested = 42;
					assert.strictEqual(
						((await events.history(issuer, subject))[0]?.extra as { nested: number } | undefined)
							?.nested,
						1,
					);
					assert.strictEqual(
						(await events.history(issuer, subject)).length,
						2,
						"same timestamp and type are not deduplicated",
					);
					assert.deepEqual(await events.history(entityId("https://another.example"), subject), []);
					assert.deepEqual(await events.history(issuer, entityId("https://another.example")), []);
					await assert.rejects(
						f.storage.transaction(async (tx) => {
							await tx.subordinate.remove(subject);
							assertStorageView(tx, ["subordinateEvent:write"], "Test append");
							await tx.subordinateEvent.append(issuer, subject, [{ iat: 6, event: "revocation" }]);
							throw new Error("rollback");
						}),
					);
					assert.true(Boolean(await f.storage.subordinate.fetch(subject)));
					assert.strictEqual((await events.history(issuer, subject)).length, 2);
					await f.storage.subordinate.remove(subject);
					fetched = await fetchSubordinateEvents(endpoint, subject, {
						...f.options,
						engine: testEngine,
					});
					assert.true(fetched.ok, "history remains queryable after a raw removal");
					const missing = await fetchSubordinateEvents(
						endpoint,
						entityId("https://unknown.example"),
						{ ...f.options, engine: testEngine },
					);
					assert.false(missing.ok);
					if (!missing.ok) assert.strictEqual(missing.error.code, "not_found");
				},
			);

			QUnit.test(
				"authenticated POST uses Federation keys and authority identity as audience",
				async (assert) => {
					const f = await fixture(false, true);
					await f.authority.registerSubordinate(f.record);
					const assertion = (aud: string) =>
						signEntityStatement(
							{
								iss: subject,
								sub: subject,
								aud,
								iat: 1500,
								exp: 1600,
								jti: globalThis.crypto.randomUUID(),
							},
							new SigningEntryFixture(f.clientKey.privateKey),
							{ typ: "JWT" },
						);
					const query = `${endpoint}&sub=${encodeURIComponent(subject)}`;
					const signed = await assertion(issuer);
					const badRequest = await f.authority.handleRequest(
						createFederationRequest(query, {
							method: "POST",
							body: new URLSearchParams({
								client_assertion: signed,
								client_assertion_type: JWT_BEARER_CLIENT_ASSERTION_TYPE,
							}),
						}),
					);
					assert.strictEqual(badRequest.status, 400);
					assert.strictEqual(
						((await badRequest.json()) as { error: string }).error,
						"invalid_request",
					);
					const valid = await fetchSubordinateEvents(query, subject, {
						engine: testEngine,
						...f.options,
						clientAssertion: signed,
					});
					assert.true(valid.ok);
					for (const aud of [endpoint, "https://other.example"]) {
						const invalid = await fetchSubordinateEvents(endpoint, subject, {
							engine: testEngine,
							...f.options,
							clientAssertion: await assertion(aud),
						});
						assert.false(invalid.ok);
						if (!invalid.ok) assert.strictEqual(invalid.error.code, "invalid_client");
					}
					const get = await f.authority.handleRequest(
						new Request(`${endpoint}&sub=${encodeURIComponent(subject)}`),
					);
					assert.strictEqual(get.status, 405);
				},
			);

			QUnit.test(
				"wire validation, advertised capability, leaf role checks, and sanitization",
				async (assert) => {
					const f = await fixture();
					for (const url of ["http://events.example", "https://events.example/#fragment"]) {
						assert.false(
							FederationEntityMetadataSchema.safeParse({
								federation_subordinate_events_endpoint: url,
							}).success,
						);
						await assert.rejects(
							(async () =>
								await TrustAnchor.create(
									fixtureHostConfig({
										...f.config,
										metadata: {
											federation_entity: {
												...f.config.metadata.federation_entity,
												federation_subordinate_events_endpoint: url,
											},
										},
									}),
								))(),
						);
					}
					await assert.rejects(
						(async () =>
							await TrustAnchor.create(
								fixtureHostConfig({
									...f.config,
									storage: memoryStorage({ engine: testEngine }),
								}),
							))(),
						/subordinateEvent:read/,
					);
					await assert.rejects(
						(async () =>
							await TrustAnchor.create(
								fixtureHostConfig({
									...f.config,
									metadata: {
										federation_entity: {
											...f.config.metadata.federation_entity,
											federation_subordinate_events_endpoint: `${issuer}/list`,
										},
									},
								}),
							))(),
						/route path/,
					);
					await assert.rejects(
						(async () =>
							await Leaf.create(
								fixtureHostConfig({
									entityId: subject,
									authorityHints: [issuer],
									crypto: f.crypto,
									metadata: { federation_entity: {} },
									roles: [
										{
											type: "federation_entity",
											metadata: { federation_subordinate_events_endpoint: endpoint },
										},
									],
								}),
							))(),
						/subordinate_events/,
					);
					await f.authority.registerSubordinate({
						...f.record,
						metadata: {
							federation_entity: {
								federation_subordinate_events_endpoint: endpoint,
								federation_subordinate_events_endpoint_auth_methods: ["none"],
							},
						},
					});
					assert.strictEqual(
						(await f.storage.subordinate.fetch(subject))?.metadata,
						undefined,
						"operational-only metadata is omitted",
					);
					for (const query of [
						"",
						"&sub=invalid",
						`&sub=${encodeURIComponent(subject)}&sub=${encodeURIComponent(subject)}`,
					]) {
						const response = await f.authority.handleRequest(new Request(endpoint + query));
						assert.strictEqual(response.status, 400);
						assert.strictEqual(response.headers.get("content-type"), MediaType.Json);
						const error = (await response.json()) as { error: string; error_description: string };
						assert.strictEqual(error.error, "invalid_request");
						assert.strictEqual(typeof error.error_description, "string");
					}
					const ec = decodeEntityStatement(await f.authority.getEntityConfiguration());
					assert.true(ec.ok);
					if (ec.ok)
						assert.strictEqual(
							ec.value.payload.metadata?.federation_entity?.federation_subordinate_events_endpoint,
							endpoint,
						);
					const result = await fetchSubordinateEvents(endpoint, subject, {
						engine: testEngine,
						...f.options,
						httpClient: async (url, init) => {
							const parsed = new URL(String(url));
							assert.strictEqual(parsed.searchParams.get("version"), "1");
							assert.strictEqual(parsed.searchParams.get("sub"), subject);
							const response = await f.options.httpClient(url, init);
							assert.strictEqual(response.status, 200);
							assert.strictEqual(
								response.headers.get("content-type"),
								MediaType.EntityEventsStatement,
							);
							return response;
						},
					});
					assert.true(result.ok);
				},
			);

			QUnit.test(
				"endpoint fragment rejection preserves encoded characters and event information URLs",
				async (assert) => {
					const f = await fixture();
					for (const field of [
						"federation_fetch_endpoint",
						"federation_list_endpoint",
						"federation_extended_list_endpoint",
						"federation_subordinate_events_endpoint",
					] as const) {
						for (const suffix of ["#", "#details"]) {
							const value = `https://history.example/path${suffix}`;
							assert.false(FederationEntityMetadataSchema.safeParse({ [field]: value }).success);
							await assert.rejects(
								(async () =>
									await TrustAnchor.create(
										fixtureHostConfig({
											...f.config,
											metadata: {
												federation_entity: {
													...f.config.metadata.federation_entity,
													[field]: value,
												},
											},
										}),
									))(),
								/without fragment/,
							);
						}
						assert.true(
							FederationEntityMetadataSchema.safeParse({
								[field]: "https://history.example:8443/path%23part?value=%23&tenant=one",
							}).success,
						);
					}
					for (const suffix of ["#", "#details"]) {
						let calls = 0;
						const httpClient: HttpClient = async () => {
							calls++;
							return new Response(null);
						};
						assert.false(
							(
								await fetchSubordinateEvents(endpoint + suffix, subject, {
									engine: testEngine,
									...f.options,
									httpClient,
								})
							).ok,
						);
						assert.false(
							(
								await fetchExtendedSubordinatesList(endpoint + suffix, undefined, {
									engine: testEngine,
									httpClient,
								})
							).ok,
						);
						assert.strictEqual(calls, 0);
					}
					assert.true(
						SubordinateEventSchema.safeParse({
							iat: 1,
							event: "custom",
							information_uri: "http://info.example/#details",
						}).success,
					);
				},
			);
		});
	}
}
