import { createFederationRequest } from "@oidfed/core";
import { Intermediate, TrustAnchor } from "../../../packages/authority/src/index.js";
import { entityId, type HttpClient } from "../../../packages/core/src/index.js";
import { memoryStorage } from "../../storage-fixtures.js";
import {
	FixtureCrypto,
	fixtureHostConfig,
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "./software-crypto.js";

export const issuer = entityId("https://authority.example/tenant");

export const subject = entityId("https://subordinate.example:8443/client%20one");

export const endpoint = "https://history.example:8443/events?version=1";

export async function fixture(intermediate = false, authenticated = false) {
	const key = await generateSigningKey("ES256");
	const clientKey = await generateSigningKey("ES256");
	let now = 1500;
	const clock = { now: () => now };
	const storage = memoryStorage({ engine: testEngine, subordinateEvents: true, clock });
	const crypto = new FixtureCrypto({
		signer: new SigningEntryFixture(key.privateKey),
		publicJwk: key.publicKey,
	});
	const config = {
		entityId: issuer,
		storage,
		crypto,
		options: { clock },
		metadata: {
			federation_entity: {
				federation_fetch_endpoint: `${issuer}/fetch`,
				federation_list_endpoint: `${issuer}/list`,
				federation_subordinate_events_endpoint: endpoint,
				...(authenticated
					? { federation_subordinate_events_endpoint_auth_methods: ["private_key_jwt" as const] }
					: {}),
			},
		},
	};
	const authority = intermediate
		? await Intermediate.create(
				fixtureHostConfig({
					...config,
					authorityHints: [entityId("https://superior.example")] as const,
				}),
			)
		: await TrustAnchor.create(fixtureHostConfig(config));
	const record = {
		entityId: subject,
		jwks: { keys: [clientKey.publicKey] },
		metadata: { openid_relying_party: { organization_name: "Client" } },
	};
	const httpClient: HttpClient = async (input, init) =>
		authority.handleRequest(createFederationRequest(String(input), init));
	const options = { issuer, issuerJwks: { keys: [key.publicKey] }, clock, httpClient };
	return {
		authority,
		storage,
		crypto,
		key,
		clientKey,
		record,
		config,
		options,
		clock,
		setNow: (value: number) => {
			now = value;
		},
	};
}
