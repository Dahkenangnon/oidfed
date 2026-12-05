import type { JWK } from "../../../../packages/core/src/index.js";
import { SigningEntryFixture } from "../../fixtures/software-crypto.js";
import type { walletFederation } from "../../fixtures/wallet.js";
export async function token(
	payload: Record<string, unknown>,
	key: JWK,
	typ: string,
	header: Record<string, unknown> = {},
) {
	return new SigningEntryFixture(key).signJwt(new TextEncoder().encode(JSON.stringify(payload)), {
		alg: key.alg,
		typ,
		...header,
	});
}

export type Fixture = Awaited<ReturnType<typeof walletFederation>>;

export const attestation = (f: Fixture) => ({
	iss: f.ids.provider,
	sub: "shared-wallet-client",
	exp: 4000,
	cnf: { jwk: f.protocol.issuer.publicKey },
});

export const proof = (f: Fixture) => ({
	iss: "shared-wallet-client",
	aud: f.ids.server,
	iat: 1490,
	jti: "unique-proof",
});
