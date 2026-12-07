/** Check that the listing owns its batch scan results across filter changes. */
import { resolveTrustChains } from "@oidfed/core";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { SubordinateListingPage } from "@/features/subordinates/page";

vi.mock("@oidfed/core", async (original) => ({
	...(await original<typeof import("@oidfed/core")>()),
	resolveTrustChains: vi.fn(),
}));
vi.mock("@/features/subordinates/hooks/use-subordinate-list", () => ({
	useSubordinateList: () => ({
		entityIds: ["https://member.test"],
		listEndpoint: "https://anchor.test/list",
	}),
}));
vi.mock("@/features/subordinates/hooks/use-subordinate-enrichment", () => ({
	useSubordinateEnrichment: () => ({ failures: [], enrichment: new Map() }),
}));
vi.mock("@/hooks/use-trust-anchor-set", () => ({
	useTrustAnchorSet: () => ({ trustAnchorSet: new Map(), hasTrustAnchors: true }),
}));
afterEach(() => {
	cleanup();
	vi.resetAllMocks();
});

it("preserves a listing's failures until filters change and discards a pending scan", async () => {
	const pending = Promise.withResolvers<never>();
	const resolve = vi
		.mocked(resolveTrustChains)
		.mockRejectedValueOnce(new Error("first scan failed"))
		.mockReturnValueOnce(pending.promise);
	render(
		<MemoryRouter initialEntries={["/subordinates?entity=https://anchor.test"]}>
			<SubordinateListingPage />
		</MemoryRouter>,
	);
	const scan = () => fireEvent.click(screen.getByRole("button", { name: "Expiry Scan" }));
	scan();
	await screen.findByText(/first scan failed/);
	const filter = screen.getByLabelText("Entity type");
	fireEvent.change(filter, { target: { value: "openid_provider" } });
	expect(screen.getByText(/first scan failed/)).toBeTruthy();
	fireEvent.click(screen.getByRole("button", { name: "Apply" }));
	expect(screen.queryByText(/first scan failed/)).toBeNull();
	scan();
	await waitFor(() => expect(resolve).toHaveBeenCalledTimes(2));
	fireEvent.click(screen.getByRole("button", { name: "Reset" }));
	expect(resolve.mock.calls[1]?.[2]?.signal?.aborted).toBe(true);
	await act(async () => pending.reject(new Error("late failure")));
	expect(screen.queryByText(/late failure/)).toBeNull();
});
