/** Verify that changing the lookup inputs immediately invalidates the displayed evidence. */
import { fetchEntityConfiguration, fetchListSubordinates } from "@oidfed/core";
import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { useSubordinateList } from "@/features/subordinates/hooks/use-subordinate-list";
import { useTrustAnchorSet } from "@/hooks/use-trust-anchor-set";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { SettingsSchema } from "@/lib/settings";

const start = vi.fn();
const settings = SettingsSchema.parse({});
vi.mock("@/hooks/use-public-lookup", () => ({ usePublicLookup: () => start }));
vi.mock("@/hooks/use-settings", () => ({ useSettings: () => [settings] }));
vi.mock("@oidfed/core", async (original) => ({
	...(await original<typeof import("@oidfed/core")>()),
	fetchEntityConfiguration: vi.fn(),
	fetchListSubordinates: vi.fn(),
}));
vi.mock("@/lib/entity-configuration", () => ({
	verifyConfiguration: vi.fn(() => ({
		ok: true,
		value: {
			payload: {
				jwks: { keys: [] },
				metadata: { federation_entity: { federation_list_endpoint: "https://issuer.test/list" } },
			},
		},
	})),
}));
afterEach(() => {
	cleanup();
	vi.clearAllMocks();
	delete settings.mlDsaAlgorithms;
	settings.trustAnchors = [];
});

it("invalidates old anchor keys during render and retries on a change of signing algorithms", async () => {
	const a = "https://a.test",
		b = "https://b.test";
	settings.trustAnchors = [{ entityId: a }, { entityId: b }];
	const pending = Promise.withResolvers<Awaited<ReturnType<typeof fetchEntityConfiguration>>>();
	vi.mocked(fetchEntityConfiguration)
		.mockResolvedValueOnce({ ok: true, value: "a" })
		.mockReturnValueOnce(pending.promise)
		.mockResolvedValueOnce({ ok: true, value: "b-new" });
	const { result, rerender } = renderHook(({ id }) => useTrustAnchorSet(id), {
		initialProps: { id: a },
	});
	await waitFor(() => expect(result.current.trustAnchorSet?.has(a)).toBe(true));
	rerender({ id: b });
	expect(result.current.trustAnchorSet).toBeNull();
	expect(result.current.anchorsWithoutJwks).toEqual([]);
	settings.mlDsaAlgorithms = ["ML-DSA-65"];
	rerender({ id: b });
	await waitFor(() => expect(result.current.trustAnchorSet?.has(b)).toBe(true));
	expect(vi.mocked(verifyConfiguration).mock.lastCall?.[3]?.allowedFederationAlgorithms).toContain(
		"ML-DSA-65",
	);
	await act(async () =>
		pending.resolve({
			ok: false,
			error: { code: "ERR_TRUST_CHAIN_INVALID", description: "superseded" },
		}),
	);
	expect(result.current.failedAnchors).toEqual([]);
	expect(result.current.anchorsWithoutJwks).toEqual([b]);
});

it("captures only a completed directory listing for the displayed filters", async () => {
	const authority = "https://issuer.test",
		member = "https://member.test";
	vi.mocked(fetchEntityConfiguration).mockResolvedValue({ ok: true, value: "ec" });
	const pending = Promise.withResolvers<Awaited<ReturnType<typeof fetchListSubordinates>>>();
	vi.mocked(fetchListSubordinates)
		.mockResolvedValueOnce({ ok: true, value: [member] })
		.mockReturnValueOnce(pending.promise);
	const { result, rerender } = renderHook(
		({ intermediate }) => useSubordinateList(authority, { intermediate }),
		{ initialProps: { intermediate: false } },
	);
	await waitFor(() => expect(result.current.observation?.ids).toEqual([member]));
	rerender({ intermediate: true });
	expect(result.current.observation).toBeUndefined();
	expect(result.current.entityIds).toEqual([]);
	await act(async () => pending.resolve({ ok: true, value: [] }));
	await waitFor(() =>
		expect(result.current.observation).toMatchObject({
			scope: { authority, filters: { intermediate: true } },
			ids: [],
		}),
	);
	expect(Date.parse(result.current.observation?.observedAt ?? "")).toBeGreaterThan(0);
});
