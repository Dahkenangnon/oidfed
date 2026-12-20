import { entityId, InternalErrorCode, resolveTrustChains, validateTrustChain } from "@oidfed/core";
import { describe, expect, it } from "vitest";
import { testEngine } from "../../tap/fixtures/software-crypto.js";
import { useFederation } from "../helpers/lifecycle.js";
import { policyOperatorsTopology } from "../helpers/scenarios.js";

describe("Metadata policy operators", () => {
	const getTestBed = useFederation(policyOperatorsTopology);

	it("value operator narrows the OP scopes", async () => {
		const { server, trustAnchors } = getTestBed();
		const port = server.port;

		const opId = entityId(`https://op.ofed.test:${port}`);
		const resolved = await resolveTrustChains(opId, trustAnchors, { engine: testEngine });
		expect(resolved.chains).toHaveLength(1);

		const firstChain = resolved.chains[0];
		expect(firstChain).toBeDefined();
		if (!firstChain) return;
		const validation = await validateTrustChain([...firstChain.statements], trustAnchors, {
			engine: testEngine,
		});
		expect(validation.valid).toBe(true);
		if (!validation.valid) return;

		const opMetadata = validation.chain.resolvedMetadata.openid_provider as Record<string, unknown>;

		// `value` operator forces scopes_supported to ["openid"]
		// regardless of the OP's original claim of ["openid", "profile", "email"]
		expect(opMetadata.scopes_supported).toEqual(["openid"]);
	});

	it("add operator appends ES256 to id_token_signing_alg_values_supported", async () => {
		const { server, trustAnchors } = getTestBed();
		const port = server.port;

		const opId = entityId(`https://op.ofed.test:${port}`);
		const resolved = await resolveTrustChains(opId, trustAnchors, { engine: testEngine });
		const firstChain = resolved.chains[0];
		expect(firstChain).toBeDefined();
		if (!firstChain) return;
		const validation = await validateTrustChain([...firstChain.statements], trustAnchors, {
			engine: testEngine,
		});
		expect(validation.valid).toBe(true);
		if (!validation.valid) return;

		const opMetadata = validation.chain.resolvedMetadata.openid_provider as Record<string, unknown>;

		// `add` operator adds "ES256" to the OP's original ["RS256"]
		const algValues = opMetadata.id_token_signing_alg_values_supported as string[];
		expect(algValues).toContain("RS256");
		expect(algValues).toContain("ES256");
	});

	it("subset_of operator intersects grant_types_supported", async () => {
		const { server, trustAnchors } = getTestBed();
		const port = server.port;

		const opId = entityId(`https://op.ofed.test:${port}`);
		const resolved = await resolveTrustChains(opId, trustAnchors, { engine: testEngine });
		const firstChain = resolved.chains[0];
		expect(firstChain).toBeDefined();
		if (!firstChain) return;
		const validation = await validateTrustChain([...firstChain.statements], trustAnchors, {
			engine: testEngine,
		});
		expect(validation.valid).toBe(true);
		if (!validation.valid) return;

		const opMetadata = validation.chain.resolvedMetadata.openid_provider as Record<string, unknown>;

		// subset_of ["authorization_code"] intersected with OP's ["authorization_code"] = ["authorization_code"]
		expect(opMetadata.grant_types_supported).toEqual(["authorization_code"]);
	});

	it("essential operator requires subject_types_supported to be present", async () => {
		const { server, trustAnchors } = getTestBed();
		const port = server.port;

		const opId = entityId(`https://op.ofed.test:${port}`);
		const resolved = await resolveTrustChains(opId, trustAnchors, { engine: testEngine });
		const firstChain = resolved.chains[0];
		expect(firstChain).toBeDefined();
		if (!firstChain) return;
		const validation = await validateTrustChain([...firstChain.statements], trustAnchors, {
			engine: testEngine,
		});
		expect(validation.valid).toBe(true);
		if (!validation.valid) return;

		const opMetadata = validation.chain.resolvedMetadata.openid_provider as Record<string, unknown>;

		// essential: true means the claim must be present — OP declares it as ["public"]
		expect(opMetadata.subject_types_supported).toEqual(["public"]);
	});
});

describe("Missing essential metadata", () => {
	const getTestBed = useFederation({
		...policyOperatorsTopology,
		entities: policyOperatorsTopology.entities.map((entity) => {
			if (!entity.metadata.openid_provider) return entity;
			const metadata = { ...entity.metadata.openid_provider };
			delete metadata.subject_types_supported;
			return { ...entity, metadata: { ...entity.metadata, openid_provider: metadata } };
		}),
	});
	it("rejects the OP when the superior requires an absent claim", async () => {
		const { server, trustAnchors } = getTestBed();
		const options = { engine: testEngine, verboseErrors: true };
		const { chains } = await resolveTrustChains(
			entityId(`https://op.ofed.test:${server.port}`),
			trustAnchors,
			options,
		);
		expect(chains).toHaveLength(1);
		const candidate = chains[0];
		if (!candidate) throw new Error("Expected candidate OP chain");
		const checked = await validateTrustChain([...candidate.statements], trustAnchors, options);
		expect(checked.valid).toBe(false);
		expect(
			checked.errors.some((error) => error.code === InternalErrorCode.MetadataPolicyViolation),
		).toBe(true);
	});
});
