/** Apply provider signing-key and availability policies when checking attestation status. */

import { ok, type Result } from "@oidfed/core";
import {
	type AttestationStatusClaim,
	type AttestationStatusResult,
	type AttestationStatusValidatorOptions,
	type StatusListRetrieval,
	statusValidatorForSigner,
} from "./attestation-status.js";
import { failure, hasExplicitTransport, type WalletTrustOptions } from "./trust.js";

/** Status List signer, freshness and availability policy for authenticated attestations. */
export type AttestationStatusPolicy = Pick<
	AttestationStatusValidatorOptions,
	| "expectedAudience"
	| "maxListAgeSeconds"
	| "acceptApplicationStatus"
	| "maxDecompressedBytes"
	| "cache"
> & {
	readonly resolveSignerKeys?: AttestationStatusValidatorOptions["resolveSignerKeys"];
	/** Defaults to false. Permit unavailable status evidence only when the Trust Framework allows it.
	 * Invalid lists and revoked or suspended attestations still fail. A usable cached list can be checked locally. An online cache miss without an explicit httpClient is a configuration error, even when allowUnavailable is true.
	 */
	readonly allowUnavailable?: boolean;
};

/** Check status only after the attestation and its provider have been authenticated. */
export async function checkProviderStatus(
	attesterId: string,
	providerKeys: AttestationStatusValidatorOptions["resolveSignerKeys"],
	status: AttestationStatusClaim,
	options: WalletTrustOptions & { readonly expectedAudience?: string },
	statusPolicy?: AttestationStatusPolicy,
	retrieval?: StatusListRetrieval,
): Promise<Result<AttestationStatusResult>> {
	const { httpClient, expectedAudience: _attestationAudience, ...settings } = options;
	const transport = !options.offline && hasExplicitTransport(options) ? httpClient : undefined;
	try {
		const validator = statusValidatorForSigner(
			{
				...settings,
				...statusPolicy,
				...(transport
					? { mode: "online" as const, httpClient: transport }
					: { mode: "cache-only" as const }),
				resolveSignerKeys:
					statusPolicy?.resolveSignerKeys ??
					((context) =>
						context.statusIssuer === undefined || context.statusIssuer === attesterId
							? providerKeys(context)
							: undefined),
			},
			statusPolicy?.resolveSignerKeys ? "allow-missing" : "allow-unidentified-keys",
			retrieval,
		);
		const result = await validator.check({
			attesterId,
			status,
			offline: !transport,
			...(options.signal ? { signal: options.signal } : {}),
		});
		if (
			!options.offline &&
			!transport &&
			result.kind === "unavailable" &&
			result.reason === "cache_miss"
		)
			return failure("An online status check needs an explicit httpClient");
		return ok(result);
	} catch {
		return failure("Invalid attestation status verification configuration");
	}
}
