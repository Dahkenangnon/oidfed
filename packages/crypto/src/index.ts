/**
 * Use the engine from `@oidfed/crypto/web` or `@oidfed/crypto/jose` to verify signatures.
 * For signing, supply a `Signer` through the host’s keyring. The web subpath includes
 * `SoftwareSigner` for signing with Web Crypto.
 * @packageDocumentation
 */

export * from "./compact.js";
export { assertEcPublicPoint } from "./ec-public-key.js";
export * from "./ecdsa.js";
export * from "./encoding.js";
export * from "./jwk.js";
export * from "./keyring.js";
export {
	createJwsAlgorithmRegistry,
	DEFAULT_JWS_REGISTRY,
	type JwkTypeDefinition,
	type JwsAlgorithmDefinition,
	type JwsAlgorithmRegistry,
	type JwsRegistryExtensions,
	type JwsSignatureFormat,
} from "./registry.js";
export * from "./types.js";
