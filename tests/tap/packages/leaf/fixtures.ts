import {
	type EntityStatementMetadata,
	type JWK,
	stripPrivateFields,
} from "../../../../packages/core/src/index.js";
import type { LeafConfig } from "../../../../packages/leaf/src/index.js";
import { LEAF_ID, TA_ID } from "../../fixtures/index.js";
import {
	FixtureCrypto,
	generateSigningKey,
	SigningEntryFixture,
} from "../../fixtures/software-crypto.js";
export function createFederationSigningKey(signingKey: JWK) {
	return { signer: new SigningEntryFixture(signingKey), publicJwk: stripPrivateFields(signingKey) };
}

export async function createLeafConfig(
	overrides?: Partial<LeafConfig>,
): Promise<{ config: LeafConfig; signingKey: JWK; publicKey: JWK }> {
	const { privateKey, publicKey } = await generateSigningKey("ES256");
	const signingKey = { ...privateKey, kid: privateKey.kid ?? "leaf-key-1" };
	const config: LeafConfig = {
		entityId: LEAF_ID,
		crypto: new FixtureCrypto(createFederationSigningKey(signingKey)),
		authorityHints: [TA_ID],
		metadata: {
			openid_relying_party: {
				redirect_uris: ["https://rp.example.com/callback"],
				response_types: ["code"],
				client_registration_types: ["automatic"],
			},
		} satisfies EntityStatementMetadata,
		...overrides,
	};
	return { config, signingKey, publicKey };
}

export function mockFn<A extends unknown[]>() {
	const calls: A[] = [];
	const fn = (...args: A): void => {
		calls.push(args);
	};
	fn.calls = calls;
	fn.callCount = () => calls.length;
	fn.lastCall = () => calls[calls.length - 1] as A;
	return fn;
}
