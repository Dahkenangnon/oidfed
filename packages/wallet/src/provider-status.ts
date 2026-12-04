import { ok, type Result } from "@oidfed/core";
import {
	type AttestationStatusClaim,
	type AttestationStatusResult,
	type AttestationStatusValidatorOptions,
	statusValidatorForSigner,
} from "./attestation-status.js";
import { failure, hasExplicitTransport, type WalletTrustOptions } from "./trust.js";

export type AttestationStatusPolicy = Pick<
	AttestationStatusValidatorOptions,
	| "expectedAudience"
	| "maxListAgeSeconds"
	| "acceptApplicationStatus"
	| "maxDecompressedBytes"
	| "cache"
> & {
	readonly resolveSignerKeys?: AttestationStatusValidatorOptions["resolveSignerKeys"];
	/** Applies only when retrieval or cached evidence is unavailable. */
	readonly allowUnavailable?: boolean;
};

/** Check status only after the attestation and its provider have been authenticated. */
export async function checkProviderStatus(
	attesterId: string,
	providerKeys: AttestationStatusValidatorOptions["resolveSignerKeys"],
	status: AttestationStatusClaim,
	options: WalletTrustOptions & { readonly expectedAudience?: string },
	statusPolicy?: AttestationStatusPolicy,
): Promise<Result<AttestationStatusResult>> {
	const { httpClient, expectedAudience: _attestationAudience, ...settings } = options;
	if (!options.offline && !hasExplicitTransport(options))
		return failure("An online status check needs an explicit httpClient");
	try {
		const validator = statusValidatorForSigner(
			{
				...settings,
				...statusPolicy,
				...(httpClient && !options.offline
					? { mode: "online" as const, httpClient }
					: { mode: "cache-only" as const }),
				resolveSignerKeys:
					statusPolicy?.resolveSignerKeys ??
					((context) =>
						context.statusIssuer === undefined || context.statusIssuer === attesterId
							? providerKeys(context)
							: undefined),
			},
			statusPolicy?.resolveSignerKeys ? "allow-missing" : "allow-unidentified-keys",
		);
		return ok(
			await validator.check({
				attesterId,
				status,
				...(options.offline !== undefined ? { offline: options.offline } : {}),
				...(options.signal ? { signal: options.signal } : {}),
			}),
		);
	} catch {
		return failure("Invalid attestation status verification configuration");
	}
}
