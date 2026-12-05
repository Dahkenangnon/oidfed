import { createFederationRequest } from "@oidfed/core";
import type QUnit from "qunit";
import * as CorePublic from "../../../packages/core/src/index.js";
import { fixtureHostConfig, SigningEntryFixture, testEngine } from "../fixtures/software-crypto.js";
import * as SubordinateEventsFixture from "../fixtures/subordinate-events.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("core / endpoint client authentication", () => {
		test("chain discovery authenticates Fetch requests to an authority requiring private_key_jwt", async (t) => {
			const c = CorePublic,
				f = await SubordinateEventsFixture.fixture();
			const { TrustAnchor } = await import("../../../packages/authority/src/index.js");
			const authority = await TrustAnchor.create(
				fixtureHostConfig({
					...f.config,
					metadata: {
						federation_entity: {
							...f.config.metadata?.federation_entity,
							federation_fetch_endpoint: `${SubordinateEventsFixture.issuer}/fetch`,
							federation_list_endpoint: `${SubordinateEventsFixture.issuer}/list`,
							federation_fetch_endpoint_auth_methods: ["private_key_jwt"],
						},
					},
				}),
			);
			await authority.registerSubordinate(f.record);
			const leaf = await c.signEntityStatement(
				{
					iss: SubordinateEventsFixture.subject,
					sub: SubordinateEventsFixture.subject,
					iat: 1500,
					exp: 2500,
					jwks: { keys: [f.clientKey.publicKey] },
					authority_hints: [SubordinateEventsFixture.issuer],
				},
				new SigningEntryFixture(f.clientKey.privateKey),
			);
			const anchors = c.createTrustAnchorSet([
				{ entityId: SubordinateEventsFixture.issuer, jwks: { keys: [f.key.publicKey] } },
			]);
			const requests: string[] = [];
			const options = {
				clock: f.clock,
				authentication: {
					method: "private_key_jwt" as const,
					clientId: SubordinateEventsFixture.subject,
					audience: SubordinateEventsFixture.issuer,
					signer: new SigningEntryFixture(f.clientKey.privateKey),
				},
				httpClient: async (url: string | URL | Request, init?: RequestInit) => {
					requests.push(`${init?.method} ${new URL(String(url)).pathname}`);
					return authority.handleRequest(createFederationRequest(String(url), init));
				},
			};
			const result = await c.resolveTrustChains(SubordinateEventsFixture.subject, anchors, {
				engine: testEngine,
				...options,
				entityConfigurationJwt: leaf,
			});
			t.equal(result.chains.length, 1);
			t.true(requests.some((request) => request === "POST /tenant/fetch"));
			t.true(requests.some((request) => request === "GET /tenant/.well-known/openid-federation"));
			if (result.chains[0])
				t.true(
					(
						await c.validateTrustChain(result.chains[0].statements, anchors, {
							engine: testEngine,
							...options,
							entityConfigurations: result.chains[0].entityConfigurations,
						})
					).valid,
				);
		});
	});
};
