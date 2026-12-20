import type { AuthorityConfig } from "@oidfed/authority";
import { Intermediate, TrustAnchor } from "@oidfed/authority";
import type { EntityRole, EntityType, JWK, TrustAnchorSet } from "@oidfed/core";
import { entityId, MemoryFederationStorage, stripPrivateFields } from "@oidfed/core";
import { type BuiltinJwsAlgorithm, CLASSICAL_ALGORITHMS } from "@oidfed/crypto";
import { createWebCryptoEngine } from "@oidfed/crypto/web";
import { Leaf } from "@oidfed/leaf";
import { OidcRelyingPartyRole } from "@oidfed/oidc";
import type { Express } from "express";
import {
	FixtureCrypto,
	fixtureHostConfig,
	generateSigningKey,
	PurposeBindingsFixture,
	SigningEntryFixture,
	testEngine,
} from "../../tap/fixtures/software-crypto.js";
import { createAuthorityApp } from "../participants/authority-app.js";
import {
	createLeafApp,
	createRequestObjectStore,
	type RequestObjectStore,
} from "../participants/leaf-app.js";
import { createOpenIDProviderApp } from "../participants/openid-provider-app.js";
import {
	createAndStartFederationTestServer,
	type FederationServerOptions,
	type FederationTestServer,
} from "./federation-server.js";
import { boundScenario, type EntityDefinition, type TopologyDefinition } from "./scenarios.js";

export interface LaunchOptions extends FederationServerOptions {
	/** Explicit federation signing algorithm by entity. Protocol keys remain independent. */
	readonly signingAlgorithms?: ReadonlyMap<string, BuiltinJwsAlgorithm>;
	/** Optional second RP protocol key for client assertions during key rotation. */
	readonly clientAssertionAlgorithms?: ReadonlyMap<string, BuiltinJwsAlgorithm>;
}

export function federationSigningKey(signingKey: JWK) {
	return { signer: new SigningEntryFixture(signingKey), publicJwk: stripPrivateFields(signingKey) };
}

export interface EntityInstance {
	server: TrustAnchor | Intermediate | Leaf;
	keys: {
		signing: JWK;
		public: JWK;
		protocolSigning: JWK;
		protocolPublic: JWK;
		additionalProtocolSigning: JWK[];
		additionalProtocolPublic: JWK[];
	};
	crypto: FixtureCrypto;
	oidcProtocolKeyProvider: PurposeBindingsFixture;
	storage?: MemoryFederationStorage;
	oidcClient?: OidcRelyingPartyRole;
}

export interface OidcClientEntityInstance extends EntityInstance {
	oidcClient: OidcRelyingPartyRole;
}
export interface AuthorityEntityInstance extends EntityInstance {
	server: TrustAnchor | Intermediate;
}

export interface FederationTestBed {
	server: FederationTestServer;
	entities: Map<string, EntityInstance>;
	trustAnchors: TrustAnchorSet;
	/**
	 * Per-RP single-use request-object stores, keyed by the *original* RP
	 * entity id (e.g. `https://rp.ofed.test`). Scenario tests seed these to
	 * exercise the OP's `?request_uri=` fetch path.
	 */
	requestObjectStores: ReadonlyMap<string, RequestObjectStore>;
	close(): Promise<void>;
}

export async function launchFederation(
	topology: TopologyDefinition,
	options?: LaunchOptions,
): Promise<FederationTestBed> {
	const testServer = await createAndStartFederationTestServer(options);
	const port = testServer.port;
	const algorithms = [
		...new Set([...CLASSICAL_ALGORITHMS, ...(options?.signingAlgorithms?.values() ?? [])]),
	];
	const engine = options?.signingAlgorithms
		? createWebCryptoEngine(undefined, { algorithms })
		: testEngine;
	const policy = { allowedFederationAlgorithms: algorithms };

	// Derived test fixtures can add participants or external URIs. Only bind known participant origins.
	const localOrigins = new Map(
		topology.entities.map(({ id }) => {
			const address = new URL(id);
			address.port = String(port);
			return [id, address.href.replace(/\/$/, "")] as const;
		}),
	);
	const rewriteUrl = (value: string): string => {
		if (!value.startsWith("https://")) return value;
		const original = new URL(value);
		const origin = localOrigins.get(original.origin);
		return origin ? origin + value.slice(original.origin.length) : value;
	};
	const bound = boundScenario(topology, port);
	const published = new Map(bound?.entities.map((entity) => [entity.id, entity.metadata]));

	const rewriteMetadata = (
		metadata: Record<string, Record<string, unknown>>,
	): Record<string, Record<string, unknown>> => {
		const result: Record<string, Record<string, unknown>> = {};
		for (const [type, values] of Object.entries(metadata)) {
			const rewritten: Record<string, unknown> = {};
			for (const [k, v] of Object.entries(values)) {
				if (typeof v === "string" && v.startsWith("https://")) {
					rewritten[k] = rewriteUrl(v);
				} else if (Array.isArray(v)) {
					rewritten[k] = v.map((item) =>
						typeof item === "string" && item.startsWith("https://") ? rewriteUrl(item) : item,
					);
				} else {
					rewritten[k] = v;
				}
			}
			result[type] = rewritten;
		}
		return result;
	};

	// 1. Generate keys for all entities. Federation and OIDC protocol keys are distinct.
	const entityKeys = new Map<
		string,
		{
			signing: JWK;
			public: JWK;
			protocolSigning: JWK;
			protocolPublic: JWK;
			additionalProtocolSigning: JWK[];
			additionalProtocolPublic: JWK[];
		}
	>();
	for (const entity of topology.entities) {
		const key = await generateSigningKey(options?.signingAlgorithms?.get(entity.id));
		const protocolKey = await generateSigningKey("ES256");
		const additional = entity.protocolRole === "op" ? [await generateSigningKey("RS256")] : [];
		const assertionAlgorithm = options?.clientAssertionAlgorithms?.get(entity.id);
		if (entity.protocolRole === "rp" && assertionAlgorithm)
			additional.push(await generateSigningKey(assertionAlgorithm));
		entityKeys.set(entity.id, {
			signing: key.privateKey as JWK,
			public: key.publicKey as JWK,
			protocolSigning: protocolKey.privateKey as JWK,
			protocolPublic: protocolKey.publicKey as JWK,
			additionalProtocolSigning: additional.map((key) => key.privateKey as JWK),
			additionalProtocolPublic: additional.map((key) => key.publicKey as JWK),
		});
	}

	const getKeys = (id: string) => {
		const k = entityKeys.get(id);
		if (!k) throw new Error(`No keys for entity ${id}`);
		return k;
	};

	const addProtocolJwks = (
		entity: EntityDefinition,
		metadata: Record<string, Record<string, unknown>>,
		keys: ReturnType<typeof getKeys>,
	): Record<string, Record<string, unknown>> => {
		if (entity.protocolRole === "op" && metadata.openid_provider) {
			const opMetadata = metadata.openid_provider;
			if (opMetadata.jwks || opMetadata.jwks_uri || opMetadata.signed_jwks_uri) return metadata;
			return {
				...metadata,
				openid_provider: {
					...opMetadata,
					jwks: { keys: [keys.protocolPublic, ...keys.additionalProtocolPublic] },
				},
			};
		}
		if (entity.protocolRole !== "rp") return metadata;
		const rpMetadata = metadata.openid_relying_party;
		if (!rpMetadata) return metadata;
		if (rpMetadata.jwks || rpMetadata.jwks_uri || rpMetadata.signed_jwks_uri) return metadata;
		return {
			...metadata,
			openid_relying_party: {
				...rpMetadata,
				jwks: { keys: [keys.protocolPublic, ...keys.additionalProtocolPublic] },
			},
		};
	};

	// 2. Build trust anchor set
	const taEntities = topology.entities.filter((e) => e.role === "trust-anchor");
	const trustAnchors: TrustAnchorSet = new Map(
		taEntities.map((ta) => [
			entityId(rewriteUrl(ta.id)),
			{ jwks: { keys: [getKeys(ta.id).public] } },
		]),
	);

	const entities = new Map<string, EntityInstance>();
	const apps = new Map<string, Express>();
	const requestObjectStores = new Map<string, RequestObjectStore>();

	// Server-controlled allowlist of hostnames the OPs are willing to fetch a
	// by-reference Request Object from. Built from every RP in the topology
	// before any HTTP request is processed.
	const rpEntities = topology.entities.filter((e) => e.role === "leaf" && e.protocolRole === "rp");
	const allowedRequestUriHosts: ReadonlySet<string> = new Set(
		rpEntities.map((rp) => new URL(rewriteUrl(rp.id)).hostname),
	);

	// 3. Create authority entities (TA, intermediate) — OPs are leaves, handled in step 4.
	for (const entity of topology.entities) {
		const isAuthority = entity.role === "trust-anchor" || entity.role === "intermediate";
		if (!isAuthority) continue;

		const eid = rewriteUrl(entity.id);
		const keys = getKeys(entity.id);
		const metadata = addProtocolJwks(
			entity,
			published.get(eid) ?? rewriteMetadata(entity.metadata),
			keys,
		);
		const storage = new MemoryFederationStorage({
			namespace: eid,
			capabilities: [
				"subordinate:read",
				"subordinate:write",
				"trustMark:read",
				"trustMark:write",
				"transaction",
				"snapshot",
				"cache",
				"replay",
				...(typeof metadata.federation_entity?.federation_subordinate_events_endpoint === "string"
					? (["subordinateEvent:read", "subordinateEvent:write"] as const)
					: []),
			],
			engine: testEngine,
		});

		const authorityHints = entity.authorityHints?.map((h) => entityId(rewriteUrl(h)));

		const crypto = new FixtureCrypto(federationSigningKey(keys.signing), { engine });
		const oidcProtocolKeyProvider = new PurposeBindingsFixture({
			requestObjectSigner: new SigningEntryFixture(keys.protocolSigning),
			clientAssertionSigner: new SigningEntryFixture(keys.protocolSigning),
		});

		const authorityConfig: AuthorityConfig = {
			entityId: entityId(eid),
			options: policy,
			crypto,
			metadata: {
				federation_entity:
					(metadata.federation_entity as
						| AuthorityConfig["metadata"]["federation_entity"]
						| undefined) ?? {},
				...Object.fromEntries(Object.entries(metadata).filter(([k]) => k !== "federation_entity")),
			} as AuthorityConfig["metadata"],
			storage,
			trustAnchors,
		};
		if (authorityHints) authorityConfig.authorityHints = authorityHints;
		if (entity.trustMarkIssuers) {
			authorityConfig.trustMarkIssuers = Object.fromEntries(
				Object.entries(entity.trustMarkIssuers).map(([tmType, issuers]) => [
					rewriteUrl(tmType),
					issuers.map(rewriteUrl),
				]),
			);
		}
		if (entity.trustMarks) authorityConfig.trustMarks = entity.trustMarks;
		if (entity.trustMarkOwners) authorityConfig.trustMarkOwners = entity.trustMarkOwners;
		if (entity.trustMarkDelegations)
			authorityConfig.trustMarkDelegations = entity.trustMarkDelegations;
		if (entity.entityConfigurationTtlSeconds !== undefined) {
			authorityConfig.entityConfigurationTtlSeconds = entity.entityConfigurationTtlSeconds;
		}
		const [superior, ...otherSuperiors] = authorityHints ?? [];
		const { trustMarkIssuers, trustMarkOwners, ...common } = authorityConfig;
		if (superior !== undefined && (trustMarkIssuers !== undefined || trustMarkOwners !== undefined))
			throw new Error("Intermediate topology cannot declare Trust Mark anchor policy");
		const authority =
			superior !== undefined
				? await Intermediate.create(
						fixtureHostConfig({
							...common,
							authorityHints: [superior, ...otherSuperiors] as const,
						}),
					)
				: await TrustAnchor.create(fixtureHostConfig(authorityConfig));

		entities.set(entity.id, {
			server: authority,
			keys,
			crypto,
			oidcProtocolKeyProvider,
			storage,
		});
		apps.set(entity.id, createAuthorityApp(authority, eid));
	}

	// 4. Create leaf entities — both RPs and OPs are wired through the leaf phase here.
	for (const entity of topology.entities) {
		if (entity.role !== "leaf") continue;

		const eid = rewriteUrl(entity.id);
		const keys = getKeys(entity.id);
		const metadata = addProtocolJwks(
			entity,
			published.get(eid) ?? rewriteMetadata(entity.metadata),
			keys,
		);
		const crypto = new FixtureCrypto(federationSigningKey(keys.signing), { engine });
		const oidcProtocolKeyProvider = new PurposeBindingsFixture({
			requestObjectSigner: new SigningEntryFixture(keys.protocolSigning),
			clientAssertionSigner: new SigningEntryFixture(
				(entity.protocolRole === "rp" && keys.additionalProtocolSigning[0]) || keys.protocolSigning,
			),
		});

		const authorityHints = entity.authorityHints?.map((h) => entityId(rewriteUrl(h))) ?? [];

		const selectedLoginAnchor = entity.loginAnchor && entityId(rewriteUrl(entity.loginAnchor));
		const leafAnchors = selectedLoginAnchor
			? new Map([...trustAnchors].filter(([id]) => id === selectedLoginAnchor))
			: trustAnchors;
		const roles: EntityRole[] = [];
		let oidcClient: OidcRelyingPartyRole | undefined;
		if (entity.protocolRole === "rp") {
			const assertionAlgorithm = options?.clientAssertionAlgorithms?.get(entity.id);
			oidcClient = new OidcRelyingPartyRole({
				signing: oidcProtocolKeyProvider,
				trustAnchors: leafAnchors,
				...(assertionAlgorithm && {
					options: { allowedAlgorithms: [...CLASSICAL_ALGORITHMS, assertionAlgorithm] },
				}),
				...(metadata.openid_relying_party !== undefined
					? { metadata: metadata.openid_relying_party }
					: {}),
			});
			roles.push(oidcClient);
		}

		const leafConfig: Record<string, unknown> = {
			entityId: entityId(eid),
			options: policy,
			crypto,
			authorityHints,
			metadata: metadata as Record<string, Record<string, unknown>>,
			roles,
			trustAnchors: leafAnchors,
		};
		if (entity.trustMarks) leafConfig.trustMarks = entity.trustMarks;
		if (entity.entityConfigurationTtlSeconds !== undefined) {
			leafConfig.entityConfigurationTtlSeconds = entity.entityConfigurationTtlSeconds;
		}
		const leaf = await Leaf.create(
			fixtureHostConfig(leafConfig as unknown as Parameters<typeof Leaf.create>[0]),
		);

		entities.set(entity.id, {
			server: leaf,
			keys,
			crypto,
			oidcProtocolKeyProvider,
			...(oidcClient !== undefined ? { oidcClient } : {}),
		});

		if (entity.protocolRole === "op") {
			apps.set(
				entity.id,
				await createOpenIDProviderApp({
					leaf,
					entityId: eid,
					trustAnchors,
					federationKeyProvider: crypto,
					allowedFederationAlgorithms: algorithms,
					oidcSigningKey: keys.protocolSigning,
					additionalSigningKeys: keys.additionalProtocolSigning,
					allowedRequestUriHosts,
				}),
			);
		} else {
			const store = createRequestObjectStore();
			requestObjectStores.set(entity.id, store);
			apps.set(entity.id, createLeafApp(leaf, eid, { requestObjectStore: store }));
		}
	}

	// 5. Enroll each participant through its immediate superior’s lifecycle API.
	for (const entity of topology.entities) {
		if (!entity.authorityHints) continue;

		for (const parentId of entity.authorityHints) {
			if (!entities.has(parentId)) continue;
			const parent = getAuthorityEntity(entities, parentId);

			const keys = getKeys(entity.id);
			const eid = rewriteUrl(entity.id);
			const metadata = addProtocolJwks(
				entity,
				published.get(eid) ?? rewriteMetadata(entity.metadata),
				keys,
			);
			// Parent's constraints apply to all subordinate statements it issues
			const parentEntity = topology.entities.find((e) => e.id === parentId);
			const parentConstraints = parentEntity?.constraints;

			await parent.server.registerSubordinate({
				entityId: entityId(eid),
				jwks: { keys: [keys.public] },
				metadata: metadata as Record<string, Record<string, unknown>>,
				...(entity.metadataPolicy !== undefined ? { metadataPolicy: entity.metadataPolicy } : {}),
				...(parentConstraints !== undefined ? { constraints: parentConstraints } : {}),
				entityTypes: getEntityTypes(entity) as EntityType[],
				isIntermediate: entity.role === "intermediate",
			});
		}
	}

	// 6. Add all apps to vhost server
	for (const [id, app] of apps) {
		testServer.addEntity(rewriteUrl(id), app);
	}

	return {
		server: testServer,
		entities,
		trustAnchors,
		requestObjectStores,
		async close() {
			await testServer.close();
		},
	};
}

export function getEntity(entities: Map<string, EntityInstance>, id: string): EntityInstance {
	const entity = entities.get(id);
	if (!entity) throw new Error(`Entity ${id} not found in test bed`);
	return entity;
}
export function getAuthorityEntity(
	entities: Map<string, EntityInstance>,
	id: string,
): AuthorityEntityInstance {
	const entity = getEntity(entities, id);
	if (!(entity.server instanceof TrustAnchor) && !(entity.server instanceof Intermediate)) {
		throw new Error(`Entity ${id} is not an authority in the test bed`);
	}
	return { ...entity, server: entity.server };
}

export function getOidcClientEntity(
	entities: Map<string, EntityInstance>,
	id: string,
): OidcClientEntityInstance {
	const entity = getEntity(entities, id);
	if (entity.oidcClient === undefined) {
		throw new Error(`Entity ${id} has no OIDC client in test bed`);
	}
	return { ...entity, oidcClient: entity.oidcClient };
}

function getEntityTypes(entity: EntityDefinition): string[] {
	return Object.keys(entity.metadata).length > 0
		? Object.keys(entity.metadata)
		: ["federation_entity"];
}
