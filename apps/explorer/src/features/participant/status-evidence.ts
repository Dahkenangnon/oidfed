/** Verify captured status evidence with pinned provider keys before reuse by an offline Wallet operation. */
import { decodeApplicationJwt, JWKSetSchema, nowSeconds, type TrustAnchorSet } from "@oidfed/core";
import {
	type AttestationStatusCache,
	type AttestationStatusCacheEntry,
	CredentialVerifierProviderRole,
	createAttestationStatusValidator,
	WalletProviderRole,
	type WalletTrustOptions,
} from "@oidfed/wallet";
import { z } from "zod";
import { requireResult } from "@/lib/trust-evidence";

export const capturedStatus = z.object({
	attester: z.string().url(),
	uri: z.string().url(),
	jwt: z.string().min(1),
	retrievedAt: z.number().int().nonnegative(),
});
const records = new Map<string, AttestationStatusCacheEntry>();

/** Keep snapshots and rollback history scoped to the approved anchor keys and provider role. */
export function statusCache(verifier: boolean, pins: TrustAnchorSet, options: WalletTrustOptions) {
	const now = () => nowSeconds(options.clock);
	const scope = JSON.stringify([verifier, ...pins]);
	const store: AttestationStatusCache = {
		get: async (key) => records.get(key),
		async transact(key, { signal, deadline: commitDeadline }, select) {
			signal.throwIfAborted();
			if (now() >= commitDeadline) throw new Error("Status evidence expired.");
			const { next, result } = select(records.get(key));
			if (next) {
				for (const [id, r] of records) if (r.version.retainUntil <= now()) records.delete(id);
				if (!records.has(key) && records.size >= 128)
					throw new Error("Status evidence session is full.");
				records.set(key, next);
			}
			return result;
		},
	};
	return { scope, store };
}

/** The public validator writes its own ordering record. Pasting a capture may only shorten its reusable lifetime. */
export async function importStatus(
	capture: z.infer<typeof capturedStatus>,
	verifier: boolean,
	pins: TrustAnchorSet,
	options: WalletTrustOptions,
) {
	const now = () => nowSeconds(options.clock);
	const { jwt, uri, attester, retrievedAt } = capture;
	if (retrievedAt > now()) throw new Error("Status List retrieval time is in the future.");
	const { header, payload } = requireResult(decodeApplicationJwt(jwt, options));
	const ttl = z.number().positive().optional().parse(payload.ttl);
	const deadline = retrievedAt + Math.min(ttl ?? 300, 300);
	if (deadline <= now()) throw new Error("Captured Status List is stale. Supply newer evidence.");
	const provider = requireResult(
		await (verifier ? CredentialVerifierProviderRole : WalletProviderRole).discover(
			attester,
			pins,
			options,
		),
	);
	const keys = JWKSetSchema.parse(provider.metadata.jwks);
	// A provider may publish unlabelled protocol keys. The generic status validator expects
	// a matching kid when the token supplies one. Bind only these unlabelled keys to this check.
	const namedKeys = {
		keys: keys.keys.map((key) =>
			key.kid === undefined && typeof header.kid === "string" ? { ...key, kid: header.kid } : key,
		),
	};
	const { scope, store } = statusCache(verifier, pins, options);
	const validator = createAttestationStatusValidator({
		...options,
		mode: "online",
		// This transport serves only the supplied bytes, without making a network request.
		httpClient: async (input) => {
			if (String(input) !== uri) throw new Error("Unexpected status URI");
			return new Response(jwt, { headers: { "Content-Type": "application/statuslist+jwt" } });
		},
		resolveSignerKeys: ({ attesterId, statusIssuer }) =>
			attesterId === attester && (!statusIssuer || statusIssuer === attester)
				? namedKeys
				: undefined,
		cache: {
			scope,
			store: {
				...store,
				get: async () => undefined,
				transact: (key, context, select) =>
					store.transact(key, context, (current) => {
						const update = select(current);
						if (!update.next?.snapshot) return update;
						const snapshot = update.next.snapshot;
						return {
							...update,
							next: {
								...update.next,
								snapshot: { ...snapshot, usableUntil: Math.min(snapshot.usableUntil, deadline) },
							},
						};
					}),
			},
		},
	});
	// Index zero primes the signed bytes; the integrated verifier checks the referenced index.
	const result = await validator.check({
		attesterId: attester,
		status: { status_list: { idx: 0, uri } },
		...(options.signal && { signal: options.signal }),
	});
	if (result.kind !== "checked")
		throw new Error(
			"Status List import failed: " + ("reason" in result ? result.reason : result.kind),
		);
	return { cache: { scope, store } };
}
