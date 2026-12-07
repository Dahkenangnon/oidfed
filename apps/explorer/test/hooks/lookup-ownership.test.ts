/** Force superseded lookups to settle after the current operation. */
import { fetchEntityConfiguration } from "@oidfed/core";
import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { useExpiryScan } from "@/features/expiry/hooks/use-expiry-scan";
import { useTrustMarkInspect } from "@/features/trust-marks/hooks/use-trust-mark-inspect";

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock("@/hooks/use-public-lookup", () => ({ usePublicLookup: () => () => request }));
vi.mock("@oidfed/core", async (original) => ({
	...(await original<typeof import("@oidfed/core")>()),
	fetchEntityConfiguration: vi.fn(),
}));
vi.mock("@/lib/entity-configuration", () => ({
	verifyConfiguration: () => ({
		ok: true,
		value: {
			payload: {
				metadata: { federation_entity: { federation_list_endpoint: "https://list.test/list" } },
			},
		},
	}),
}));
afterEach(() => {
	cleanup();
	vi.resetAllMocks();
});

it("discards an old expiry total when a second scan is waiting for its listing", async () => {
	vi.mocked(fetchEntityConfiguration).mockResolvedValue({ ok: true, value: "fixture" });
	const first = Promise.withResolvers<string[]>(),
		second = Promise.withResolvers<string[]>();
	request
		.mockImplementationOnce(async () => Response.json(await first.promise))
		.mockImplementationOnce(async () => Response.json(await second.promise));
	const { result } = renderHook(() => useExpiryScan());
	act(() => result.current.scan("https://first.test", new Map()));
	await waitFor(() => expect(request).toHaveBeenCalledTimes(1));
	act(() => result.current.scan("https://second.test", new Map()));
	await waitFor(() => expect(request).toHaveBeenCalledTimes(2));
	await act(async () => first.resolve(["https://old.test"]));
	expect(result.current.progress).toBeNull();
	expect(result.current.loading).toBe(true);
	await act(async () => second.resolve([]));
	expect(result.current.progress).toEqual({ total: 0, done: 0 });
});

it.each([true, false])(
	"only the latest Trust Mark inspection can publish (old finishes first=%s)",
	async (oldFirst) => {
		const issuer = "https://issuer.test",
			subject = "https://subject.test";
		const jwt =
			"e30." +
			btoa(
				JSON.stringify({
					iss: issuer,
					sub: subject,
					trust_mark_type: "https://type.test",
					iat: 1000,
				}),
			) +
			".sig";
		const first = Promise.withResolvers<never>(),
			second = Promise.withResolvers<never>();
		const fetch = vi
			.mocked(fetchEntityConfiguration)
			.mockReturnValueOnce(first.promise)
			.mockReturnValueOnce(second.promise);
		const { result } = renderHook(() => useTrustMarkInspect());
		act(() => result.current.inspect(jwt, subject));
		act(() => result.current.inspect(jwt, subject));
		expect(fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
		if (oldFirst) {
			await act(async () => first.reject(new Error("old lookup")));
			expect(result.current.loading).toBe(true);
			expect(result.current.error).toBeNull();
		}
		await act(async () => second.reject(new Error("new lookup")));
		if (!oldFirst) await act(async () => first.reject(new Error("old lookup")));
		expect(result.current.error).toBe("new lookup");
		expect(result.current.loading).toBe(false);
	},
);
