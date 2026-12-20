/** Assemble a scenario from SDK participants and register each child with its immediate superiors. */
import { Intermediate, TrustAnchor } from "@oidfed/authority";
import {
	type EntityType,
	entityId,
	type HttpClient,
	MemoryFederationStorage,
	type TrustAnchorSet,
} from "@oidfed/core";
import { StaticKeyring } from "@oidfed/crypto";
import { createWebCryptoEngine, SoftwareSigner } from "@oidfed/crypto/web";
import { Leaf } from "@oidfed/leaf";
import { OidcRelyingPartyRole } from "@oidfed/oidc";
import express from "express";
import { federationRoute } from "./http.js";
import type { ParticipantKeys } from "./keys.js";
import { openIdProvider } from "./provider.js";
import { LoginFailure, loginApp } from "./relying-party.js";
import { type ResolveLesson, resolveCacheSeconds, warmResolve } from "./resolve-cache.js";
import type { TopologyDefinition } from "./types.js";

/** Run one trust domain with its own pins and bounded set of participant origins. */
export async function assemble(
	topology: TopologyDefinition,
	keys: ReadonlyMap<string, ParticipantKeys>,
	logins: ReadonlyMap<string, string>,
	transport: typeof fetch = fetch,
) {
	const hosts = new Map<string, express.Express>();
	const authorities = new Map<string, TrustAnchor | Intermediate>();
	const handlers = new Map<string, (request: Request) => Promise<Response>>();
	const originIds = new Set(topology.entities.map((entity) => entity.id));
	const httpClient: HttpClient = async (input, options) => {
		const target = new URL(input instanceof Request ? input.url : input);
		if (!originIds.has(target.origin) || target.username || target.password)
			throw new Error("Outside demo federation");
		// Co-hosted federation reads go to the candidate itself, even before public DNS changes.
		const local = handlers.get(target.origin);
		if (
			local &&
			(target.pathname === "/.well-known/openid-federation" ||
				target.pathname === "/federation_fetch")
		)
			return local(new Request(input, options));
		return transport(input, { ...options, redirect: "error" });
	};
	function bindings(id: string) {
		const pair = keys.get(id);
		if (!pair) throw new Error(`Missing key for ${id}`);
		return pair;
	}
	const engine = createWebCryptoEngine();
	const anchors: TrustAnchorSet = new Map(
		topology.entities
			.filter((e) => e.role === "trust-anchor")
			.map((e) => [
				entityId(e.id),
				{ jwks: { keys: [new SoftwareSigner(bindings(e.id).federation).publicJwk] } },
			]),
	);
	// Only ancestor anchors of this participant are trusted. A bridge does not extend an RP's pins.
	function paths(id: string, visited: string[] = []): string[][] {
		const participant = topology.entities.find((e) => e.id === id);
		if (!participant || visited.includes(id)) throw new Error("Invalid superior relationship");
		if (participant.role === "trust-anchor") return [[id]];
		return (participant.authorityHints ?? []).flatMap((parent) =>
			paths(parent, [...visited, id]).map((path) => [id, ...path]),
		);
	}
	function pins(id: string) {
		const selected = topology.entities.find((e) => e.id === id)?.loginAnchor;
		const roots = new Set(selected ? [selected] : paths(id).map((path) => path.at(-1)));
		return new Map([...anchors].filter(([anchor]) => roots.has(anchor)));
	}
	const clients = new Set(
		topology.entities.filter((e) => e.protocolRole === "rp").map((e) => e.id),
	);
	for (const e of topology.entities) {
		const pair = bindings(e.id);
		const federation = new SoftwareSigner(pair.federation);
		if (e.protocolRole && !pair.protocol) throw new Error(`Missing protocol key for ${e.id}`);
		const rpSigner =
			e.protocolRole === "rp" && pair.protocol ? new SoftwareSigner(pair.protocol) : undefined;
		const crypto = {
			engine,
			keyring: new StaticKeyring({
				signers: rpSigner ? { federation, request_object: rpSigner } : { federation },
				...(rpSigner ? { aliases: { client_assertion: "request_object" as const } } : {}),
			}),
			// The demo has no retired federation keys to publish.
			history: { getHistoricalKeys: async () => [] },
		};
		const storage = new MemoryFederationStorage({
			namespace: e.id,
			engine,
			capabilities: [
				"subordinate:read",
				"subordinate:write",
				"trustMark:read",
				"trustMark:write",
				"transaction",
				"snapshot",
				"cache",
				"replay",
			],
		});
		const base = {
			entityId: entityId(e.id),
			crypto,
			storage,
			trustAnchors: pins(e.id),
			options: { httpClient, cacheMaxTtlSeconds: resolveCacheSeconds },
		};
		const app = express();
		app.disable("x-powered-by");
		const raw = express.raw({
			type: [
				"application/entity-statement+jwt",
				"application/trust-chain+json",
				"application/x-www-form-urlencoded",
			],
			limit: "64kb",
		});
		app.use((req, res, next) => {
			if (req.path.startsWith("/federation_") || req.path.startsWith("/.well-known/")) {
				res.set({
					"access-control-allow-origin": "*",
					"access-control-allow-methods": "GET,POST,OPTIONS",
					"access-control-allow-headers": "content-type",
				});
				if (req.method === "OPTIONS") {
					res.sendStatus(204);
					return;
				}
			}
			next();
		});
		if (e.role !== "leaf") {
			const metadata = { federation_entity: e.metadata.federation_entity ?? {} };
			const [first, ...others] = e.authorityHints ?? [];
			const host = first
				? await Intermediate.create({ ...base, metadata, authorityHints: [first, ...others] })
				: await TrustAnchor.create({
						...base,
						metadata,
						...(e.trustMarkIssuers ? { trustMarkIssuers: e.trustMarkIssuers } : {}),
					});
			authorities.set(e.id, host);
			handlers.set(e.id, (r) => host.handleRequest(r));
			app.use(
				raw,
				federationRoute(e.id, (r) => host.handleRequest(r)),
			);
		} else {
			// oidc-provider serves the JWKS and UserInfo routes at these paths.
			const opMetadata = {
				...e.metadata.openid_provider,
				jwks_uri: `${e.id}/jwks`,
				userinfo_endpoint: `${e.id}/me`,
			};
			const op =
				e.protocolRole === "op" ? openIdProvider(e.id, pair, opMetadata, clients) : undefined;
			const rp =
				e.protocolRole === "rp"
					? new OidcRelyingPartyRole({
							metadata: e.metadata.openid_relying_party ?? {},
							trustAnchors: pins(e.id),
							signing: { requestObject: "request_object", clientAssertion: "client_assertion" },
						})
					: undefined;
			const host = await Leaf.create({
				...base,
				authorityHints: e.authorityHints ?? [],
				metadata: {},
				roles: op ? [op.role] : rp ? [rp] : [],
			});
			handlers.set(e.id, (r) => host.handleRequest(r));
			app.get(
				"/.well-known/openid-federation",
				federationRoute(e.id, (r) => host.handleRequest(r)),
			);
			if (op) {
				if (
					(e.metadata.openid_provider?.client_registration_types_supported as string[])?.includes(
						"explicit",
					)
				)
					app.post(
						"/federation_registration",
						raw,
						federationRoute(e.id, (r) => op.role.processExplicitRegistration(r)),
					);
				app.use(op.app);
			}
			const peer = logins.get(e.id);
			if (rp && peer) {
				const modes = e.metadata.openid_relying_party?.client_registration_types;
				app.use(
					loginApp(
						e.id,
						peer,
						Array.isArray(modes) && modes.includes("explicit") ? "explicit" : "automatic",
						rp,
						crypto,
						pins(e.id),
						httpClient,
						{
							offerProfile: topology.name === "policy-operators",
							showAnchor: !!e.loginAnchor,
							untrustedPeer:
								topology.name === "cross-federation"
									? topology.entities.find(
											(candidate) => candidate.protocolRole === "op" && candidate.id !== peer,
										)?.id
									: undefined,
						},
					),
				);
			}
		}
		app.use(
			(err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
				console.error(
					"Demo operation failed",
					e.id,
					_req.method,
					_req.path.split("/")[1],
					err.name,
					err instanceof LoginFailure
						? err.reason
						: "code" in err && typeof err.code === "string" && /^[A-Z_0-9]{1,40}$/.test(err.code)
							? err.code
							: "operation_failed",
				);
				if ("statusCode" in err && err.statusCode === 503)
					res.set("retry-after", "300").status(503).json({ error: "temporarily_unavailable" });
				else res.status(500).json({ error: "operation_failed" });
			},
		);
		hosts.set(new URL(e.id).hostname, app);
	}
	for (const child of topology.entities) {
		for (const parentId of child.authorityHints ?? []) {
			const authority = authorities.get(parentId);
			if (!authority) throw new Error(`Unknown superior ${parentId}`);
			const parent = topology.entities.find((e) => e.id === parentId);
			await authority.registerSubordinate({
				entityId: entityId(child.id),
				jwks: { keys: [new SoftwareSigner(bindings(child.id).federation).publicJwk] },
				metadata: child.metadata,
				...(child.metadataPolicy ? { metadataPolicy: child.metadataPolicy } : {}),
				...(parent?.constraints ? { constraints: parent.constraints } : {}),
				entityTypes: Object.keys(child.metadata) as EntityType[],
				isIntermediate: child.role === "intermediate",
			});
		}
	}
	// The topology identifies candidates; the SDK validates every path.
	const lessons: ResolveLesson[] = [];
	for (const [id, host] of authorities) {
		const principal = topology.entities.find((entity) => entity.id === id);
		if (!principal?.metadata.federation_entity?.federation_resolve_endpoint) continue;
		const trusted = pins(id);
		for (const subject of topology.entities) {
			if (subject.expectInvalidPath) continue; // Negative lesson, never offered for anonymous reuse.
			const roots = new Set(paths(subject.id).map((path) => path.at(-1)));
			const candidates = [...trusted.keys()].filter((anchor) => roots.has(anchor));
			if (!candidates.length) continue;
			const groups = candidates.map((anchor) => [anchor]);
			if (trusted.size > 1) groups.push([...trusted.keys()]);
			for (const trustAnchor of groups) {
				for (const entityTypes of [[], Object.keys(subject.metadata)]) {
					lessons.push({
						resolver: id,
						selector: { subject: subject.id, trustAnchor, entityTypes },
						prime: (input) => host.primeAnonymousResolve(input),
					});
				}
			}
		}
	}
	async function refresh() {
		const failures = await warmResolve(lessons);
		return failures.length === 0 || (await warmResolve(failures)).length === 0;
	}
	if (!(await refresh()))
		throw new Error(`Required Resolve lessons unavailable for ${topology.name}`);
	let closed = false;
	let timer: NodeJS.Timeout;
	function scheduleRefresh(delay = resolveCacheSeconds * 500) {
		if (!closed)
			timer = setTimeout(async () => {
				const ready = await refresh();
				scheduleRefresh(ready ? resolveCacheSeconds * 500 : 30_000);
			}, delay).unref();
	}
	scheduleRefresh();
	return {
		hosts,
		anchors,
		close: () => {
			closed = true;
			clearTimeout(timer);
		},
	};
}
