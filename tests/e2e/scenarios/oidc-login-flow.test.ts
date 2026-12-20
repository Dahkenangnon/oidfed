import { randomUUID } from "node:crypto";
import type { TrustAnchorSet } from "@oidfed/core";
import { entityId } from "@oidfed/core";
import { describe, expect, it } from "vitest";
import { getOidcClientEntity, type OidcClientEntityInstance } from "../helpers/launcher.js";
import { useFederation } from "../helpers/lifecycle.js";
import { hierarchicalTopology, requestUriTopology } from "../helpers/scenarios.js";

/**
 * Perform automatic registration and send auth request to OP.
 * Returns the auth response for further assertion.
 *
 * The OP participant now bridges federation registration into oidc-provider's
 * client adapter, so on success the auth endpoint advances past client lookup.
 * The fixture redirects to its login interaction after it accepts the request.
 */
async function performFederatedAuthRequest(params: {
	rpEntity: OidcClientEntityInstance;
	rpId: string;
	opId: string;
	trustAnchors: TrustAnchorSet;
}) {
	const { rpEntity, rpId, opId, trustAnchors } = params;

	// 2. Automatic registration in GET-query mode — must produce a valid authorization URL
	const regResultVal = await rpEntity.oidcClient.automaticallyRegister(
		{
			opEntityId: entityId(opId),
			redirect_uri: `${rpId}/callback`,
			scope: "openid",
			state: "test-state",
			nonce: "test-nonce",
			requestDelivery: "query",
		},
		{ trustAnchors },
	);

	expect(regResultVal.ok).toBe(true);
	if (!regResultVal.ok) throw new Error("Registration failed");
	const regResult = regResultVal.value;
	expect(regResult).toBeTruthy();
	expect(regResult.delivery).toBe("query");
	if (regResult.delivery !== "query") {
		throw new Error("Expected query-mode registration result");
	}
	expect(regResult.authorizationUrl).toBeTruthy();

	const authUrl = new URL(regResult.authorizationUrl);
	expect(authUrl.searchParams.get("request")).toBeTruthy();

	// 3. Send auth request to OP. The participant pre-registers the client via
	// processAutomaticRegistration, so oidc-provider proceeds past client lookup
	// and redirects to the interaction endpoint.
	const authResponse = await fetch(regResult.authorizationUrl, {
		redirect: "manual",
	});

	expect(authResponse.headers.get("location")).toMatch(/\/interaction\//);
	expect([302, 303]).toContain(authResponse.status);

	return { regResult, authResponse };
}

describe("Full OIDC login flow", () => {
	describe("single-anchor", () => {
		const getTestBed = useFederation(requestUriTopology);

		it("discovers OP and performs automatic registration", async () => {
			const { server, entities, trustAnchors } = getTestBed();
			const port = server.port;

			const rpEntity = getOidcClientEntity(entities, "https://rp.ofed.test");

			const { regResult } = await performFederatedAuthRequest({
				rpEntity,
				rpId: `https://rp.ofed.test:${port}`,
				opId: `https://op.ofed.test:${port}`,
				trustAnchors,
			});

			// Verify the authorization URL contains the request JWT
			expect(regResult.delivery).toBe("query");
			if (regResult.delivery !== "query") return;
			const authUrl = new URL(regResult.authorizationUrl);
			expect(authUrl.searchParams.get("request")).toBeTruthy();
			expect(authUrl.searchParams.get("client_id")).toBe(`https://rp.ofed.test:${port}`);
		});

		it("OP accepts the auth request after federation pre-registration", async () => {
			const { server, entities, trustAnchors } = getTestBed();
			const port = server.port;

			const rpEntity = getOidcClientEntity(entities, "https://rp.ofed.test");

			const { authResponse } = await performFederatedAuthRequest({
				rpEntity,
				rpId: `https://rp.ofed.test:${port}`,
				opId: `https://op.ofed.test:${port}`,
				trustAnchors,
			});

			// Federation pre-registration succeeded; oidc-provider proceeds past client lookup.
			expect(authResponse.headers.get("location")).toMatch(/\/interaction\//);
			expect([302, 303]).toContain(authResponse.status);
		});

		it("OP fetches Request Object from RP via request_uri delivery", async () => {
			const bed = getTestBed();
			const { server, entities, trustAnchors, requestObjectStores } = bed;
			const port = server.port;

			const rpId = `https://rp.ofed.test:${port}`;
			const opId = `https://op.ofed.test:${port}`;
			const rpEntity = getOidcClientEntity(entities, "https://rp.ofed.test");

			const hostedId = randomUUID();
			const hostedUri = `${rpId}/request-object/${hostedId}`;

			const regResultVal = await rpEntity.oidcClient.automaticallyRegister(
				{
					opEntityId: entityId(opId),
					redirect_uri: `${rpId}/callback`,
					scope: "openid",
					state: "test-state",
					nonce: "test-nonce",
					requestDelivery: "request_uri",
					requestUri: hostedUri,
				},
				{ trustAnchors },
			);

			expect(regResultVal.ok).toBe(true);
			if (!regResultVal.ok) throw new Error("Registration failed");
			const regResult = regResultVal.value;

			expect(regResult.delivery).toBe("request_uri");
			if (regResult.delivery !== "request_uri") return;
			expect(regResult.requestUri).toBe(hostedUri);

			const store = requestObjectStores.get("https://rp.ofed.test");
			if (store === undefined) throw new Error("Expected request-object store for rp.ofed.test");
			store.set(hostedId, regResult.requestObjectJwt, 60_000);
			expect(store.has(hostedId)).toBe(true);

			const authResponse = await fetch(regResult.authorizationUrl, { redirect: "manual" });

			// The OP fetched the JWT, pre-registered, and forwarded to node-oidc-provider
			// — which advances past client lookup. Federation-layer rejections would surface as 400.
			expect(authResponse.headers.get("location")).toMatch(/\/interaction\//);
			expect([302, 303]).toContain(authResponse.status);
			// The store entry was consumed by the OP's single-use fetch.
			expect(store.has(hostedId)).toBe(false);
		});
	});

	describe("hierarchical", () => {
		const getTestBed = useFederation(hierarchicalTopology);

		it("discovers OP-Uni and performs automatic registration through IA-Edu", async () => {
			const { server, entities, trustAnchors } = getTestBed();
			const port = server.port;

			const rpEntity = getOidcClientEntity(entities, "https://rp1.ofed.test");

			const { regResult } = await performFederatedAuthRequest({
				rpEntity,
				rpId: `https://rp1.ofed.test:${port}`,
				opId: `https://op-uni.ofed.test:${port}`,
				trustAnchors,
			});

			// Verify the authorization URL targets the correct OP
			expect(regResult.delivery).toBe("query");
			if (regResult.delivery !== "query") return;
			const authUrl = new URL(regResult.authorizationUrl);
			expect(authUrl.hostname).toBe("op-uni.ofed.test");
			expect(authUrl.searchParams.get("request")).toBeTruthy();
		});
	});
});
