/** Declarative Trust Mark requirements and host policy before registration side effects. */

import {
	checkTrustMarkRequirements,
	cloneData,
	err,
	FederationErrorCode,
	type FederationOptions,
	ok,
	type Result,
	runAsyncOperation,
	type TrustMarkRequirements,
	type ValidatedTrustChain,
} from "@oidfed/core";

/**
 * Validated client-chain evidence and the automatic/explicit flow discriminator supplied to
 * beforeRegistration. The callback receives a detached, recursively frozen copy; it cannot alter the
 * original authentication evidence.
 */
export interface RegistrationAccreditationContext {
	readonly chain: ValidatedTrustChain;
	readonly registrationType: "automatic" | "explicit";
}
/**
 * Optional declarative Trust Mark requirements followed by an application callback. A failing
 * declarative check prevents the callback. beforeRegistration receives detached, recursively frozen
 * client-chain evidence and a cancellation signal; it must return a successful Result to continue. A
 * failure, throw, rejection, timeout, or cancellation rejects registration before acceptance side
 * effects. Status queries and external accreditation policy remain explicit host choices.
 */
export interface RegistrationAccreditationPolicy {
	/** Trust Marks required before invoking the registration policy callback. */
	readonly trustMarkRequirements?: TrustMarkRequirements;
	/**
	 * Evaluate the validated registration context before accepting the client. Return a failed
	 * Result to deny registration.
	 */
	readonly beforeRegistration?: (
		context: Readonly<RegistrationAccreditationContext>,
		signal?: AbortSignal,
	) => Result<void> | Promise<Result<void>>;
}
function freeze<T>(value: T): T {
	if (value !== null && typeof value === "object") {
		for (const item of Object.values(value)) freeze(item);
		Object.freeze(value);
	}
	return value;
}
/**
 * Enforce declarative Trust Mark requirements before invoking the host's registration policy
 * callback.
 */
export async function checkRegistrationAccreditation(
	chain: ValidatedTrustChain,
	registrationType: "automatic" | "explicit",
	policy: RegistrationAccreditationPolicy,
	options: FederationOptions,
): Promise<Result<void>> {
	if (policy.trustMarkRequirements) {
		const checked = checkTrustMarkRequirements(chain, policy.trustMarkRequirements, options);
		if (!checked.ok)
			return err({
				code: FederationErrorCode.InvalidTrustChain,
				description: checked.error.description,
			});
	}
	if (!policy.beforeRegistration) return ok(undefined);
	try {
		const callback = policy.beforeRegistration;
		const checked = await runAsyncOperation(
			(signal) => callback(freeze({ chain: cloneData(chain), registrationType }), signal),
			options ?? {},
		);
		if (checked?.ok !== true)
			return err({
				code: FederationErrorCode.InvalidTrustChain,
				description: "Registration rejected by application accreditation policy",
			});
		const current = checkTrustMarkRequirements(chain, policy.trustMarkRequirements ?? {}, options);
		if (!current.ok)
			return err({
				code: FederationErrorCode.InvalidTrustChain,
				description: current.error.description,
			});
		return ok(undefined);
	} catch {
		return err({
			code: FederationErrorCode.InvalidTrustChain,
			description: "Registration accreditation policy failed",
		});
	}
}
