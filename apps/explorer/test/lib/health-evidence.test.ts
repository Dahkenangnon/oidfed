/** Exercise anonymous probe outcomes and their evidence requirements. */
import { expect, it, vi } from "vitest";
import { federationCrypto } from "@/lib/crypto";
import { metadataJson } from "@/lib/metadata-json";
import { probeEndpoint } from "@/lib/probe-endpoint";

const authority = "https://authority.example",
	url = `${authority}/list`;

it("records restricted operations and missing inputs without dispatch", async () => {
	const read = vi.fn();
	for (const [method, outcome] of [
		[undefined, "Inconclusive"],
		[["private_key_jwt"], "Restricted"],
	] as const) {
		const result = await probeEndpoint(
			"fetch",
			url,
			"application/entity-statement+jwt",
			1000,
			"get-with-sub",
			authority,
			read,
			undefined,
			undefined,
			method,
		);
		expect(result.outcome).toBe(outcome);
	}
	expect(read).not.toHaveBeenCalled();
});
it("validates the list body before confirming a listing", async () => {
	for (const [data, outcome] of [
		[[authority], "Verified"],
		[{}, "Failed"],
	] as const) {
		const result = await probeEndpoint(
			"federation_list_endpoint",
			url,
			"application/json",
			1000,
			"get-bare",
			authority,
			async () => Response.json(data),
		);
		expect(result.outcome).toBe(outcome);
	}
});
it("ignores JSON member order and retains array order in metadata comparisons", () => {
	expect(metadataJson({ role: { b: 2, a: ["x", "y"] } })).toBe(
		metadataJson({ role: { a: ["x", "y"], b: 2 } }),
	);
	expect(metadataJson(["x", "y"])).not.toBe(metadataJson(["y", "x"]));
});
it("limits selected ML-DSA algorithms to federation statements", () => {
	const selected = federationCrypto(["ML-DSA-44"]);
	expect(selected.allowedAlgorithmsForArtifact("entity-configuration")).toContain("ML-DSA-44");
	expect(selected.allowedAlgorithmsForArtifact("subordinate-statement")).not.toContain("ML-DSA-87");
	expect(selected.allowedAlgorithmsForArtifact("trust-mark")).not.toContain("ML-DSA-44");
	expect(federationCrypto([]).allowedFederationAlgorithms).not.toContain("ML-DSA-44");
});
