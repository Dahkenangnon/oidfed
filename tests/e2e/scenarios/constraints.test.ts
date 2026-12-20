import { entityId, InternalErrorCode, resolveTrustChains, validateTrustChain } from "@oidfed/core";
import { describe, expect, it } from "vitest";
import { testEngine } from "../../tap/fixtures/software-crypto.js";
import { useFederation } from "../helpers/lifecycle.js";
import { constrainedTopology } from "../helpers/scenarios.js";

describe("Constraint enforcement — maxPathLength", () => {
	const getTestBed = useFederation(constrainedTopology);

	it("direct subordinate resolves successfully (path length = 0 intermediates)", async () => {
		const { server, trustAnchors } = getTestBed();
		const port = server.port;

		const opDirectId = entityId(`https://op-direct.ofed.test:${port}`);
		const result = await resolveTrustChains(opDirectId, trustAnchors, { engine: testEngine });

		expect(result.chains).toHaveLength(1);
		expect(result.errors).toHaveLength(0);

		// Validate the chain
		const firstChain = result.chains[0];
		expect(firstChain).toBeDefined();
		if (!firstChain) return;
		const validation = await validateTrustChain([...firstChain.statements], trustAnchors, {
			engine: testEngine,
		});
		expect(validation.errors).toHaveLength(0);
	});

	it("nested subordinate fails validation (path length exceeds max_path_length=0)", async () => {
		const { server, trustAnchors } = getTestBed();
		const port = server.port;

		// OP-Deep is behind IA-Deep, so chain is: OP-Deep EC → IA-Deep SS → TA SS → TA EC
		// The TA's subordinate statement about IA-Deep has max_path_length=0,
		// meaning 0 intermediates between TA and the subject are allowed.
		// IA-Deep is 1 intermediate between TA and OP-Deep — exceeding max_path_length=0.
		const opDeepId = entityId(`https://op-deep.ofed.test:${port}`);
		const result = await resolveTrustChains(opDeepId, trustAnchors, { engine: testEngine });

		// Chain resolution may succeed but validation should fail due to constraint violation
		const firstChain = result.chains[0];
		expect(firstChain).toBeDefined();
		if (!firstChain) throw new Error("Expected the nested candidate chain");
		const validation = await validateTrustChain([...firstChain.statements], trustAnchors, {
			verboseErrors: true,
			engine: testEngine,
		});
		expect(validation.valid).toBe(false);
		expect(
			validation.errors.some((error) => error.code === InternalErrorCode.ConstraintViolation),
		).toBe(true);
	});
});
