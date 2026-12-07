/** Run Trust Mark validation for the entity inspector and track the results. */

import {
	fetchEntityConfiguration,
	type ValidatedTrustMark,
	validateEntityId,
	validateTrustMark,
} from "@oidfed/core";
import { useCallback, useEffect, useRef, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { decodeJwtPart } from "@/lib/jwt";
import { engine } from "../../../lib/crypto.js";

type ValidationStatus = "idle" | "verifying" | "valid" | "invalid" | "expired" | "error";

interface UseTrustMarkValidationResult {
	readonly status: ValidationStatus;
	readonly anchors: readonly { entityId: string; message: string }[];
	readonly details: ValidatedTrustMark | null;
	readonly error: string | null;
	readonly verify: () => void;
}

function markStatus(mark: ValidatedTrustMark): "valid" | "expired" {
	return mark.expiresAt !== undefined && mark.expiresAt <= Date.now() / 1000 ? "expired" : "valid";
}

export function useTrustMarkValidation(
	trustMarkJwt: string,
	expectedSubject: string,
	expectedTrustMarkType: string,
): UseTrustMarkValidationResult {
	const [status, setStatus] = useState<ValidationStatus>("idle");
	const [details, setDetails] = useState<ValidatedTrustMark | null>(null);
	const [error, setError] = useState<string | null>(null);
	const [anchors, setAnchors] = useState<UseTrustMarkValidationResult["anchors"]>([]);
	const active = useRef<AbortController | null>(null);
	useEffect(() => () => active.current?.abort(), []);
	const [settings] = useSettings();
	const startLookup = usePublicLookup();

	const verify = useCallback(() => {
		active.current?.abort();
		const controller = new AbortController();
		active.current = controller;
		const { signal } = controller;
		setAnchors([]);
		setStatus("verifying");
		setError(null);
		setDetails(null);

		const run = async () => {
			const payload = decodeJwtPart(trustMarkJwt.split(".")[1] ?? "");
			if (!payload?.iss || typeof payload.iss !== "string") {
				setStatus("error");
				setError("Cannot decode trust mark: missing iss claim");
				return;
			}

			const issEntityId = validateEntityId(payload.iss);
			if (!issEntityId.ok) {
				setStatus("error");
				setError(`Invalid issuer entity ID: ${issEntityId.error.description}`);
				return;
			}
			const httpClient = startLookup(issEntityId.value, verify, undefined, signal);
			const options = { httpTimeoutMs: settings.httpTimeoutMs, httpClient, engine, signal };
			const ec = await fetchEntityConfiguration(issEntityId.value, options);
			if (!ec.ok) throw new Error(ec.error.description);
			const issuer = await verifyConfiguration(ec.value, issEntityId.value);
			if (!issuer.ok) throw new Error(issuer.error.description);
			const { jwks } = issuer.value.payload;
			const checks = { expectedSubject, expectedTrustMarkType, engine };
			if (!settings.trustAnchors.length) {
				// Without an anchor, only check the mark's signature and claims.
				const mark = await validateTrustMark(
					trustMarkJwt,
					{ [expectedTrustMarkType]: [] },
					jwks,
					checks,
				);
				if (signal.aborted) return;
				if (!mark.ok) {
					setStatus(/expired/i.test(mark.error.description) ? "expired" : "invalid");
					setError(mark.error.description);
					return;
				}
				setStatus(markStatus(mark.value));
				setDetails(mark.value);
				return;
			}

			const outcomes: { entityId: string; message: string }[] = [];
			let verified: ValidatedTrustMark | null = null;
			let unavailable = false;
			for (const anchor of settings.trustAnchors) {
				signal.throwIfAborted();
				try {
					const id = validateEntityId(anchor.entityId);
					if (!id.ok) throw new Error(id.error.description);
					const ec = await fetchEntityConfiguration(id.value, options);
					if (!ec.ok) throw new Error(ec.error.description);
					const config = await verifyConfiguration(ec.value, id.value, anchor.jwks);
					if (!config.ok) throw new Error(config.error.description);
					const policy = config.value.payload;
					const mark = await validateTrustMark(
						trustMarkJwt,
						policy.trust_mark_issuers ?? {},
						jwks,
						{
							...checks,
							...(policy.trust_mark_owners && { trustMarkOwners: policy.trust_mark_owners }),
						},
					);
					if (mark.ok) {
						verified ??= mark.value;
						const source = anchor.jwks === undefined ? "HTTPS-discovered" : "pinned";
						outcomes.push({ entityId: id.value, message: `Authorized by the ${source} anchor` });
					} else {
						outcomes.push({ entityId: id.value, message: mark.error.description });
					}
				} catch (cause) {
					unavailable = true;
					outcomes.push({
						entityId: anchor.entityId,
						message: `Anchor policy unavailable: ${cause instanceof Error ? cause.message : "lookup failed"}`,
					});
				}
			}
			if (signal.aborted) return;
			setAnchors(outcomes);
			setDetails(verified);
			if (verified) setStatus(markStatus(verified));
			else setStatus(unavailable ? "error" : "invalid");
		};

		run().catch((err: unknown) => {
			if (signal.aborted) return;
			setStatus("error");
			setError(err instanceof Error ? err.message : "Unknown error");
		});
	}, [
		trustMarkJwt,
		settings.trustAnchors,
		settings.httpTimeoutMs,
		expectedSubject,
		expectedTrustMarkType,
		startLookup,
	]);

	return { status, details, error, anchors, verify };
}
