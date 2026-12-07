/**
 * Fetch a Signed JWK Set from `signed_jwks_uri`. Check the URL, status, and Content-Type,
 * then verify the JWT with `verifySignedJwkSet`.
 */

import { FederationErrorCode, MediaType } from "../constants.js";
import { err, type FederationError, federationError, type Result } from "../errors.js";
import { validateExpectedIssuer } from "../federation-api/verify-issuer.js";
import { performFetch } from "../http/fetch.js";
import { safeLogger } from "../logging.js";
import { parseMetadataUrl } from "../metadata-url.js";
import type { SignedJwkSetPayload } from "../schemas/endpoints.js";
import { EntityIdSchema } from "../schemas/entity-id.js";
import type { JWKSet } from "../schemas/jwk.js";
import type { Clock, FederationOptions } from "../types.js";
import { type VerifySignedJwkSetOptions, verifySignedJwkSet } from "./signed-jwk-set.js";

/** Identity, verification, and transport settings for fetching a signed JWK Set. */
export interface FetchSignedJwkSetOptions extends FederationOptions, VerifySignedJwkSetOptions {
	clockSkewSeconds?: number;
	clock?: Clock;
}

/**
 * Fetch and verify a Signed JWK Set from `signed_jwks_uri`.
 *
 * - URL MUST use https and MUST NOT contain a fragment.
 * - Requires the `application/jwk-set+jwt` response media type and accepts an optional UTF-8 charset.
 * - The returned JWT is then verified via `verifySignedJwkSet`
 *   (typ, signature against `signerJwks`, REQUIRED payload claims).
 */
export async function fetchSignedJwkSet(
	url: string,
	signerJwks: JWKSet,
	options: FetchSignedJwkSetOptions,
): Promise<Result<SignedJwkSetPayload, FederationError>> {
	safeLogger(options?.logger)?.debug("Starting fetch signed jwk set");

	const expectation = validateExpectedIssuer(options);
	if (!expectation.ok) return expectation;
	if (!EntityIdSchema.safeParse(options?.expectedOwner).success)
		return err(
			federationError(FederationErrorCode.InvalidMetadata, "A valid expectedOwner is required"),
		);
	const parsed = parseMetadataUrl(url, FederationErrorCode.InvalidMetadata);
	if (!parsed.ok) return parsed;

	const fetched = await performFetch(url, {
		...options,
		expectedStatus: 200,
		accept: MediaType.JwkSet,
		expectedContentType: MediaType.JwkSet,
	});
	if (!fetched.ok) return fetched;

	const verified = await verifySignedJwkSet(fetched.value, signerJwks, options);
	if (!verified.ok) safeLogger(options.logger)?.warn("Signed JWK Set validation failed");
	return verified;
}
