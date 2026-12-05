import type QUnit from "qunit";
import { JwtTyp, MediaType } from "../../../../packages/core/src/constants.js";
import { fetchExtendedSubordinatesList } from "../../../../packages/core/src/federation-api/index.js";
import { performFetch } from "../../../../packages/core/src/http/fetch.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import {
	fetchSubordinateEvents,
	SubordinateEventSchema,
	SubordinateEventsResponseSchema,
	verifySubordinateEventsResponse,
} from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import type { HttpClient } from "../../../../packages/core/src/types.js";
import { entityId } from "../../../../packages/core/src/types.js";
import { SigningEntryFixture, testEngine } from "../../fixtures/software-crypto.js";
import * as SubordinateEventsFixture from "../../fixtures/subordinate-events.js";

export default (QUnit: QUnit) => {
	{
		const { issuer, subject, endpoint, fixture } = SubordinateEventsFixture;
		QUnit.module("Subordinate Events Draft 01", () => {
			QUnit.test(
				"dedicated schemas preserve extension names, optional expiration, and NumericDates",
				(assert) => {
					const event = {
						iat: -0.5,
						event: "operator.custom",
						event_description: "Recorded observation",
						information_uri: "http://docs.example/events#details",
					};
					assert.true(SubordinateEventSchema.safeParse(event).success);
					assert.true(
						SubordinateEventsResponseSchema.safeParse({
							iss: issuer,
							sub: subject,
							iat: 1500.5,
							federation_registration_events: [event],
						}).success,
					);
					for (const invalid of [NaN, Infinity, -Infinity, "1000", null]) {
						assert.false(SubordinateEventSchema.safeParse({ ...event, iat: invalid }).success);
					}
					for (const bad of [
						{},
						{ iat: 1 },
						{ event: "registration" },
						{ iat: 1, event: 2 },
						{ ...event, event_description: 3 },
						{ ...event, information_uri: "relative" },
					]) {
						assert.false(SubordinateEventSchema.safeParse(bad).success);
					}
				},
			);

			QUnit.test(
				"verification binds the issuer, subject, key, JWT type, and expiration",
				async (assert) => {
					const f = await fixture();
					await f.authority.registerSubordinate(f.record);
					const jwt = await f.authority.getSubordinateEvents(subject);
					const opts = { issuer, subject, clock: f.clock, clockSkewSeconds: 0 };
					assert.true(
						(
							await verifySubordinateEventsResponse(jwt, f.options.issuerJwks, {
								...opts,
								engine: testEngine,
							})
						).ok,
					);
					assert.false(
						(
							await verifySubordinateEventsResponse(jwt, f.options.issuerJwks, {
								engine: testEngine,
								...opts,
								issuer: entityId("https://other.example"),
							})
						).ok,
					);
					assert.false(
						(
							await verifySubordinateEventsResponse(jwt, f.options.issuerJwks, {
								engine: testEngine,
								...opts,
								subject: issuer,
							})
						).ok,
					);
					assert.false(
						(
							await verifySubordinateEventsResponse(
								jwt,
								{ keys: [f.clientKey.publicKey] },
								{ ...opts, engine: testEngine },
							)
						).ok,
					);
					const payload = {
						iss: issuer,
						sub: subject,
						iat: 1400,
						federation_registration_events: [
							{ iat: -0.5, event: "custom", information_uri: "http://docs.example/#event" },
						],
					};
					for (const [body, typ, expected] of [
						[payload, JwtTyp.EntityEventsStatement, true],
						[{ ...payload, exp: 1600 }, JwtTyp.EntityEventsStatement, true],
						[{ ...payload, exp: 1499 }, JwtTyp.EntityEventsStatement, false],
						[payload, JwtTyp.EntityStatement, false],
						[
							{ ...payload, federation_registration_events: null },
							JwtTyp.EntityEventsStatement,
							false,
						],
					] as const) {
						const signed = await signEntityStatement(
							body,
							new SigningEntryFixture(f.key.privateKey),
							{
								typ,
							},
						);
						assert.strictEqual(
							(
								await verifySubordinateEventsResponse(signed, f.options.issuerJwks, {
									...opts,
									engine: testEngine,
								})
							).ok,
							expected,
						);
					}
					const parts = jwt.split(".");
					for (const alg of ["none", "HS256"]) {
						const header = btoa(
							JSON.stringify({ alg, typ: JwtTyp.EntityEventsStatement, kid: "untrusted" }),
						)
							.replace(/=/g, "")
							.replace(/\+/g, "-")
							.replace(/\//g, "_");
						assert.false(
							(
								await verifySubordinateEventsResponse(
									`${header}.${parts[1]}.signature`,
									f.options.issuerJwks,
									{ ...opts, engine: testEngine },
								)
							).ok,
						);
					}
					const wrongStatus = await fetchSubordinateEvents(endpoint, subject, {
						engine: testEngine,
						...f.options,
						httpClient: async () =>
							new Response(jwt, {
								status: 201,
								headers: { "content-type": MediaType.EntityEventsStatement },
							}),
					});
					assert.false(wrongStatus.ok, "a valid JWT with a non-200 success status is rejected");
					parts[1] = (parts[1] ?? "").replace(/^./, (c) => (c === "a" ? "b" : "a"));
					assert.false(
						(
							await verifySubordinateEventsResponse(parts.join("."), f.options.issuerJwks, {
								...opts,
								engine: testEngine,
							})
						).ok,
					);
				},
			);

			QUnit.test(
				"endpoint clients reject redirects without changing the generic transport default",
				async (assert) => {
					const f = await fixture();
					for (const clientAssertion of [undefined, "synthetic-assertion"]) {
						let calls = 0;
						const result = await fetchSubordinateEvents(endpoint, subject, {
							...f.options,
							...(clientAssertion === undefined
								? { engine: testEngine }
								: { engine: testEngine, clientAssertion }),
							httpClient: async (_url, init) => {
								calls++;
								assert.strictEqual(init?.redirect, "manual");
								return new Response(null, {
									status: 307,
									headers: { location: "http://127.0.0.1/history" },
								});
							},
						});
						assert.false(result.ok);
						assert.strictEqual(calls, 1);
					}
					const httpClient: HttpClient = async (_url, init) => {
						assert.strictEqual(
							init?.redirect,
							undefined,
							"legacy callers retain Fetch's default redirect policy",
						);
						return new Response("{}", { headers: { "content-type": MediaType.Json } });
					};
					assert.true(
						(
							await performFetch(endpoint, {
								engine: testEngine,
								httpClient,
								accept: MediaType.Json,
							})
						).ok,
					);
					assert.true(
						(
							await fetchExtendedSubordinatesList(endpoint, undefined, {
								engine: testEngine,
								httpClient: async (_url, init) => {
									assert.strictEqual(init?.redirect, "manual");
									return new Response('{"immediate_subordinate_entities":[]}', {
										headers: { "content-type": MediaType.Json },
									});
								},
							})
						).ok,
					);
				},
			);

			QUnit.test(
				"an Entity Statement POST refuses disallowed destinations and invalid limits before transport",
				async (assert) => {
					let requests = 0;
					const controller = new AbortController();
					controller.abort();
					const base = {
						engine: testEngine,
						expectedContentType: MediaType.EntityStatement,
						httpClient: async () => {
							requests++;
							return new Response();
						},
					};
					for (const { url, options, error } of [
						{ url: endpoint, options: { offline: true }, error: /offline/i },
						{ url: endpoint, options: { signal: controller.signal }, error: /aborted/ },
						{ url: `${endpoint}#`, options: {}, error: /fragment/ },
						{
							url: "https://8.8.8.8/register",
							options: { blockedCIDRs: ["8.8.8.0/24"] },
							error: /blocked CIDR/,
						},
						{
							url: endpoint,
							options: { maxResponseBytes: Number.NaN },
							error: /Response byte limit/,
						},
					]) {
						const result = await CorePublic.postFederationEntityStatement(url, "jwt", {
							...base,
							...options,
						});
						assert.false(result.ok);
						if (!result.ok)
							assert.true(error.test(result.error.description), result.error.description);
					}
					assert.strictEqual(requests, 0);
				},
			);

			QUnit.test(
				"shared transport bounds stalled and oversized bodies and cancels discarded responses",
				async (assert) => {
					const f = await fixture();
					for (const throughEvents of [false, true]) {
						let cancelled = 0;
						const httpClient: HttpClient = async () =>
							new Response(
								new ReadableStream({
									cancel() {
										cancelled++;
									},
								}),
								{
									headers: {
										"content-type": throughEvents
											? MediaType.EntityEventsStatement
											: MediaType.EntityStatement,
									},
								},
							);
						const result = throughEvents
							? await fetchSubordinateEvents(endpoint, subject, {
									engine: testEngine,
									...f.options,
									httpClient,
									httpTimeoutMs: 20,
								})
							: await performFetch(endpoint, { engine: testEngine, httpClient, httpTimeoutMs: 20 });
						assert.false(result.ok);
						if (!result.ok) assert.strictEqual(result.error.code, "ERR_TIMEOUT");
						assert.strictEqual(cancelled, 1);
						const tooBig = await performFetch(endpoint, {
							engine: testEngine,
							maxResponseBytes: 2,
							httpClient: async () =>
								new Response("large", { headers: { "content-type": MediaType.EntityStatement } }),
						});
						assert.false(tooBig.ok);
					}
					for (const [status, type] of [
						[500, MediaType.EntityStatement],
						[200, MediaType.Json],
					] as const) {
						let cancelled = false;
						const response = await performFetch(endpoint, {
							engine: testEngine,
							httpClient: async () =>
								new Response(
									new ReadableStream({
										cancel() {
											cancelled = true;
											throw new Error("cancel failed");
										},
									}),
									{ status, headers: { "content-type": type } },
								),
						});
						assert.false(response.ok);
						assert.true(cancelled);
						if (!response.ok) assert.strictEqual(response.error.code, "ERR_NETWORK");
					}
				},
			);
		});
	}
};
