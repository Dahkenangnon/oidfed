import { CryptoError, type Signer } from "@oidfed/crypto";
import { createWebCryptoEngine } from "@oidfed/crypto/web";
export const payload = {
	iss: "https://issuer.example",
	sub: "https://issuer.example",
	iat: 1000,
	exp: 2000,
};

export const engine = createWebCryptoEngine();

export const errorCode = (code: string) => (error: unknown) =>
	error instanceof CryptoError && error.code === code;

export const header = (signer: Signer) => ({
	alg: signer.publicJwk.alg,
	kid: signer.publicJwk.kid,
	typ: "entity-statement+jwt",
});
