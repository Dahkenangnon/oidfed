/** The Explorer explicitly opts into its browser's Web Crypto implementation. */

import type { FederationOptions } from "@oidfed/core";
import { CLASSICAL_ALGORITHMS, type MlDsaAlgorithm } from "@oidfed/crypto";
import { createWebCryptoEngine } from "@oidfed/crypto/web";
import { loadSettings } from "./settings";

export const engine = createWebCryptoEngine();

/** Enable selected ML-DSA variants only for federation statements. */
export function federationCrypto(
	selected: readonly MlDsaAlgorithm[] = loadSettings().mlDsaAlgorithms ?? [],
) {
	const algorithms = [...CLASSICAL_ALGORITHMS, ...new Set(selected)];
	return {
		engine: selected.length ? createWebCryptoEngine(undefined, { algorithms }) : engine,
		allowedFederationAlgorithms: algorithms,
		allowedAlgorithmsForArtifact: (artifact) =>
			artifact === "entity-configuration" || artifact === "subordinate-statement"
				? algorithms
				: CLASSICAL_ALGORITHMS,
	} satisfies FederationOptions;
}
