/** Capture signed federation evidence and repeat its checks using independently configured pins. */
import {
	calculateChainExpiration,
	DEFAULT_MAX_RESPONSE_BYTES,
	decodeApplicationJwt,
	decodeEntityConfiguration,
	decodeSubordinateStatement,
	discoverEntityFromChain,
	type EntityId,
	entityConfigurationUrl,
	establishTrustMarkIssuerTrust,
	type FederationOptions,
	JWKSetSchema,
	nowSeconds,
	readBytesWithLimit,
	resolveTrustChains,
	type TrustAnchorSet,
	validateCriticalClaims,
	validateEntityId,
	validateEntityStatementTimeClaims,
	validateTrustMarkWithIssuer,
	verifyEntityStatement,
	verifyResolveResponse,
} from "@oidfed/core";
import { z } from "zod";
import { pinDescription } from "@/features/settings/lib/anchor-pins";
import { federationCrypto } from "./crypto";
import { verifyConfiguration } from "./entity-configuration";
import { metadataJson } from "./metadata-json";
import type { Settings } from "./settings";
import { anchorPin, requireResult } from "./trust-evidence";

const token = z.string().min(1).max(1_048_576);
const path = z.array(token).max(64);
const id = z.string().refine((v) => validateEntityId(v).ok);
const checkSchema = z.object({
	name: z.string(),
	state: z.enum(["passed", "failed", "unavailable"]),
	detail: z.string(),
});
export type ReportCheck = z.infer<typeof checkSchema>;
const reportFields = z.strictObject({
	kind: z.enum(["chain", "resolve", "relationship"]),
	subject: id,
	anchor: id,
	observedAt: z.string().datetime(),
	pin: z.string(),
	algorithms: z.array(z.string()),
	chain: path,
	configurations: z.record(id, token),
	signer: id.optional(),
	requester: id.optional(),
	signerConfiguration: token.optional(),
	markChains: z.record(id, path).optional(),
	signerChain: path.optional(),
	artifact: token.optional(),
	checks: z.array(checkSchema),
	expiresAt: z.number().optional(),
	metadata: z.record(z.string(), z.unknown()).optional(),
});
const currentReport = reportFields.extend({
	version: z.literal(2),
	entityTypes: z.array(z.string().min(1)).optional(),
});
const legacyReport = reportFields.extend({
	version: z.literal(1),
	entityType: z.string().optional(),
});
export const reportSchema = z.union([
	currentReport,
	legacyReport.transform(({ entityType, ...report }) => ({
		...report,
		version: 2 as const,
		...(entityType && { entityTypes: [entityType] }),
	})),
]);
export type VerificationReport = z.infer<typeof currentReport>;
export type EvidenceInput = Pick<
	VerificationReport,
	| "kind"
	| "subject"
	| "anchor"
	| "chain"
	| "configurations"
	| "requester"
	| "signer"
	| "signerConfiguration"
	| "signerChain"
	| "markChains"
	| "artifact"
	| "entityTypes"
>;
export const offlineTransport = async () => {
	throw new Error("Supporting evidence unavailable offline");
};

/** Find a valid path to this pin and retain the exact statements and intermediate configurations. */
export async function capturePath(
	subject: EntityId,
	pins: TrustAnchorSet,
	options: FederationOptions,
	accepts?: (statements: readonly string[]) => boolean,
) {
	const candidates = await resolveTrustChains(subject, pins, options);
	for (const candidate of candidates.chains) {
		if (accepts && !accepts(candidate.statements)) continue;
		const result = await discoverEntityFromChain(subject, candidate.statements, pins, {
			...options,
			entityConfigurations: candidate.entityConfigurations,
		});
		if (result.ok)
			return {
				chain: [...candidate.statements],
				configurations: Object.fromEntries(candidate.entityConfigurations ?? []),
				verified: result.value,
			};
	}
	throw new Error(
		candidates.incomplete
			? "Discovery incomplete"
			: (candidates.errors[0]?.description ?? "No verified path to the selected pin."),
	);
}

/** Evaluate the signed inputs at the current time. Captured decisions are display-only. */
export async function evaluateEvidence(
	input: EvidenceInput,
	settings: Settings,
	options: FederationOptions,
): Promise<VerificationReport> {
	const checks: ReportCheck[] = [];
	const check = (name: string, state: ReportCheck["state"], detail: string) =>
		checks.push({ name, state, detail });
	const configurations = { ...input.configurations };
	const transport = options.httpClient;
	const opts: FederationOptions = {
		...options,
		entityConfigurations: new Map(Object.entries(configurations)),
		...(transport &&
			!options.offline && {
				httpClient: async (input, init) => {
					const response = await transport(input, init);
					const url = input instanceof Request ? input.url : String(input);
					if (response.ok && url.endsWith("/.well-known/openid-federation")) {
						const bytes = await readBytesWithLimit(
							response.body,
							DEFAULT_MAX_RESPONSE_BYTES,
							options.signal,
						);
						const jwt = new TextDecoder().decode(bytes ?? undefined);
						const decoded = decodeEntityConfiguration(jwt);
						if (decoded.ok && entityConfigurationUrl(decoded.value.payload.sub) === url)
							configurations[decoded.value.payload.sub] = jwt;
						return new Response(bytes, { headers: response.headers, status: response.status });
					}
					return response;
				},
			}),
	};
	const pin = settings.trustAnchors.find((a) => a.entityId === input.anchor)?.jwks;
	const pins = pin ? anchorPin(settings, input.anchor) : undefined;
	const report: VerificationReport = {
		...input,
		configurations,
		version: 2,
		pin: pin ? await pinDescription(pin) : "",
		algorithms: [...(options.allowedFederationAlgorithms ?? [])],
		observedAt: new Date().toISOString(),
		checks,
	};
	const validate = async (subject: string, chain: string[], name: string) => {
		if (!pins || !chain.length) {
			check(
				name,
				"unavailable",
				!pins ? "No independently configured anchor pin." : "No signed path supplied.",
			);
			return;
		}
		const local = await discoverEntityFromChain(
			requireResult(validateEntityId(subject)),
			chain,
			pins,
			opts,
		);
		if (!local.ok) {
			const message = local.error.description;
			check(
				name,
				/unavailable|offline|network|failed to fetch|could not fetch|missing intermediate entity configuration/i.test(
					message,
				)
					? "unavailable"
					: "failed",
				message,
			);
			return;
		}
		check(name, "passed", `Validated to ${input.anchor}`);
		return local.value;
	};
	const subject = input.kind === "relationship" ? input.signer : input.subject;
	const local = subject
		? await validate(
				subject,
				input.chain,
				input.kind === "relationship" ? "Authority path" : "Subject path",
			)
		: undefined;
	if (local) {
		report.expiresAt = local.trustChain.expiresAt;
		report.metadata = local.resolvedMetadata;
	}
	if (input.kind === "relationship" && !local)
		check(
			"Superior statement",
			"unavailable",
			"Validate the authority before trusting its statement.",
		);
	if (input.kind === "relationship" && input.artifact && local && input.signer) {
		const keys = JWKSetSchema.parse(local.trustChain.statements[0]?.payload.jwks);
		const verified = await verifyEntityStatement(input.artifact, keys, {
			...opts,
			artifact: "subordinate-statement",
		});
		const decoded = decodeSubordinateStatement(input.artifact);
		const p =
			verified.ok &&
			decoded.ok &&
			validateCriticalClaims(decoded.value.payload).ok &&
			validateEntityStatementTimeClaims(decoded.value.payload, opts).ok
				? decoded.value.payload
				: undefined;
		const ok = p?.iss === input.signer && p?.sub === input.subject && p.aud === undefined;
		check(
			"Superior statement",
			ok ? "passed" : "failed",
			ok
				? "Subject and authority bound to signed statement."
				: verified.ok
					? "Issuer or subject mismatch."
					: verified.error.description,
		);
		if (ok && typeof p?.exp === "number")
			report.expiresAt = Math.min(p.exp, local.trustChain.expiresAt);
	}
	if (input.kind === "resolve" && input.signer && input.signerConfiguration && input.artifact) {
		const direct = settings.trustAnchors.find((a) => a.entityId === input.signer)?.jwks;
		const issuer = await verifyConfiguration(
			input.signerConfiguration,
			input.signer,
			undefined,
			opts,
		);
		if (!issuer.ok) {
			check("Resolver configuration", "failed", issuer.error.description);
			return report;
		}
		const keys = issuer.value.payload.jwks;
		const signed = await verifyResolveResponse(input.artifact, keys, {
			...opts,
			expectedIssuer: input.signer,
			expectedSubject: input.subject,
			...(input.requester && { expectedAudience: input.requester }),
		});
		check(
			"Response signature",
			signed.ok ? "passed" : "failed",
			signed.ok ? "Verified with resolver Federation Entity Keys." : signed.error.description,
		);
		if (direct) {
			const pinned = await verifyConfiguration(
				input.signerConfiguration,
				input.signer,
				direct,
				opts,
			);
			check(
				"Resolver trust",
				pinned.ok ? "passed" : "failed",
				pinned.ok ? "Direct resolver pin matched." : pinned.error.description,
			);
		} else {
			const trusted = await validate(input.signer, input.signerChain ?? [], "Resolver path");
			if (trusted && signed.ok) {
				report.expiresAt = Math.min(report.expiresAt ?? Infinity, trusted.trustChain.expiresAt);
				const bound = await verifyResolveResponse(
					input.artifact,
					JWKSetSchema.parse(trusted.trustChain.statements[0]?.payload.jwks),
					{
						...opts,
						expectedIssuer: input.signer,
						expectedSubject: input.subject,
						...(input.requester && { expectedAudience: input.requester }),
					},
				);
				check(
					"Resolver signing key on path",
					bound.ok ? "passed" : "failed",
					bound.ok ? "Response verified with path-bound keys." : bound.error.description,
				);
			}
		}
		if (!signed.ok) return report;
		const payload = signed.value;
		report.expiresAt = Math.min(
			report.expiresAt ?? Infinity,
			payload.exp,
			issuer.value.payload.exp,
		);
		if (metadataJson(payload.trust_chain) !== metadataJson(input.chain)) {
			check("Returned chain", "failed", "Captured chain differs from the signed response.");
			return report;
		}
		if (!local) {
			for (const name of ["Effective metadata", "Included Trust Marks", "Response expiry"])
				check(name, "unavailable", "Requires an independently validated subject path.");
			return report;
		}
		const metadata = input.entityTypes?.length
			? Object.fromEntries(
					Object.entries(local.resolvedMetadata).filter(([type]) =>
						input.entityTypes?.includes(type),
					),
				)
			: local.resolvedMetadata;
		const equal = metadataJson(metadata) === metadataJson(payload.metadata);
		check(
			"Effective metadata",
			equal ? "passed" : "failed",
			equal ? "Matches local evaluation." : "Differs from local evaluation.",
		);
		const included = payload.trust_marks ?? [];
		const validated = [];
		const markChains = { ...input.markChains };
		let rejected = false;
		for (const ref of included) {
			const decoded = decodeApplicationJwt(ref.trust_mark, opts);
			const issuer = decoded.ok ? decoded.value.payload.iss : undefined;
			if (typeof issuer !== "string" || !validateEntityId(issuer).ok || !pins) {
				rejected = true;
				continue;
			}
			const chain = markChains[issuer];
			if (opts.offline && !chain) continue;
			const evidence = await establishTrustMarkIssuerTrust({
				issuer,
				trustMarkType: ref.trust_mark_type,
				trustAnchors: pins,
				options: opts,
				...(chain && { trustChain: chain }),
				entityConfigurations: new Map(Object.entries(configurations)),
			});
			if (!evidence.ok) {
				const missing =
					evidence.error.code === "temporarily_unavailable" ||
					/unavailable|incomplete|offline|failed to fetch/i.test(evidence.error.description);
				if (!missing) rejected = true;
				check(
					`Mark issuer ${issuer} · ${ref.trust_mark_type}`,
					missing ? "unavailable" : "failed",
					evidence.error.description,
				);
				continue;
			}
			markChains[issuer] = [...evidence.value.statements];
			Object.assign(configurations, evidence.value.entityConfigurations);
			const mark = await validateTrustMarkWithIssuer(ref.trust_mark, evidence.value, {
				...opts,
				expectedSubject: input.subject,
				expectedTrustMarkType: ref.trust_mark_type,
			});
			if (mark.ok) {
				validated.push(mark.value);
				report.expiresAt = Math.min(
					report.expiresAt ?? Infinity,
					mark.value.verificationExpiresAt ?? evidence.value.expiresAt,
				);
			} else rejected = true;
		}
		report.markChains = markChains;
		const complete = validated.length === included.length;
		check(
			"Included Trust Marks",
			complete ? "passed" : rejected ? "failed" : "unavailable",
			`${validated.length} of ${included.length} independently verified`,
		);
		const deadline = Math.min(
			calculateChainExpiration(local.trustChain.statements),
			...validated.map((m) => m?.expiresAt ?? Infinity),
		);
		check(
			"Response expiry",
			!complete ? "unavailable" : payload.exp === deadline ? "passed" : "failed",
			complete
				? `Signed expiry ${payload.exp}; expected ${deadline}.`
				: "Missing Trust Mark evidence.",
		);
	}
	if (report.expiresAt !== undefined && report.expiresAt <= nowSeconds(options.clock))
		check("Evidence lifetime", "failed", "Evidence expired during verification.");
	return report;
}

export async function replayReport(raw: unknown, settings: Settings) {
	const saved = reportSchema.parse(raw);
	const pin = settings.trustAnchors.find((a) => a.entityId === saved.anchor)?.jwks;
	if (!pin || !saved.pin || (await pinDescription(pin)) !== saved.pin)
		throw new Error("A matching independently configured pin is required for replay.");
	if (
		saved.kind !== "chain" &&
		(!saved.artifact || !saved.signer || (saved.kind === "resolve" && !saved.signerConfiguration))
	)
		throw new Error("Report lacks its signed artifact or signer evidence.");
	const {
		kind,
		subject,
		anchor,
		chain,
		configurations,
		signer,
		requester,
		signerChain,
		markChains,
		signerConfiguration,
		artifact,
		entityTypes,
	} = saved;
	return evaluateEvidence(
		{
			kind,
			subject,
			anchor,
			chain,
			configurations,
			signer,
			requester,
			signerChain,
			markChains,
			signerConfiguration,
			artifact,
			entityTypes,
		},
		settings,
		{ ...federationCrypto(), offline: true, httpClient: offlineTransport },
	);
}
