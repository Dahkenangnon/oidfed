/** Describe federation membership independently of the host running the scenario. */
import type { TrustMarkOwner, TrustMarkRef } from "@oidfed/core";
/** A set of entities and their declared relationships. */
export interface TopologyDefinition {
	name: string;
	description: string;
	entities: EntityDefinition[];
}

/** Membership, metadata, and policy for a single entity. */
export interface EntityDefinition {
	id: string;
	role: "trust-anchor" | "intermediate" | "leaf";
	protocolRole?: "op" | "rp";
	authorityHints?: string[];
	/** Anchor selected by the RP owner for login, independent of published authority hints. */
	loginAnchor?: string;
	/** Negative lesson whose discovered path must fail validation. */
	expectInvalidPath?: boolean;
	metadata: Record<string, Record<string, unknown>>;
	/** Policy attached by the superior to this participant. It restricts effective role metadata lower in the chain. */
	metadataPolicy?: Record<string, Record<string, unknown>>;
	/** Limits this authority places on chains through its subordinates. max_path_length counts intermediate authorities. */
	constraints?: { max_path_length?: number };
	trustMarkIssuers?: Record<string, string[]>;
	trustMarks?: TrustMarkRef[];
	trustMarkOwners?: Record<string, TrustMarkOwner>;
	trustMarkDelegations?: Record<string, string>;
	entityConfigurationTtlSeconds?: number;
}
