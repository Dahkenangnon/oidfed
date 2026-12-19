/** Verify that an explicit tool selection takes precedence over a previously saved draft. */
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { DiffForm } from "@/features/diff/components/diff-form";
import { TrustMarkFetchForm } from "@/features/trust-marks/components/trust-mark-fetch-form";
import { TrustMarkListPanel } from "@/features/trust-marks/components/trust-mark-list-panel";

const fetchTrustMark = vi.hoisted(() => vi.fn());
vi.mock("@/features/trust-marks/hooks/use-trust-mark-fetch", () => ({
	useTrustMarkFetch: () => ({ fetchTrustMark }),
}));
vi.mock("@/features/trust-marks/hooks/use-trust-mark-list", () => ({
	useTrustMarkList: () => ({
		items: {
			issuer: "https://issuer.example",
			trustMarkType: "https://marks.example/new",
			entities: ["https://member.example"],
		},
	}),
}));
afterEach(() => {
	cleanup();
	localStorage.clear();
	vi.clearAllMocks();
});

it("submits a listed mark with its original issuer and type and its selected subject", () => {
	for (const field of ["issuer", "type", "sub"])
		localStorage.setItem(
			"oidfed-explorer-trust-mark-fetch-" + field,
			JSON.stringify("https://old.example"),
		);
	const select = vi.fn();
	render(<TrustMarkListPanel onSelect={select} />);
	fireEvent.change(screen.getByLabelText("Issuer Entity ID"), {
		target: { value: "https://edited.example" },
	});
	fireEvent.click(screen.getByRole("button", { name: "https://member.example" }));
	const [issuer, type, subject] = [
		"https://issuer.example",
		"https://marks.example/new",
		"https://member.example",
	] as const;
	expect(select).toHaveBeenCalledWith(issuer, type, subject);
	cleanup();
	render(
		<TrustMarkFetchForm
			initialIssuer={issuer}
			initialTrustMarkType={type}
			initialSub={subject}
			onFetched={vi.fn()}
		/>,
	);
	fireEvent.click(screen.getByRole("button", { name: "Fetch Trust Mark" }));
	expect(fetchTrustMark).toHaveBeenCalledWith(issuer, type, subject);
});

it("opens a fresh linked comparison, submits its displayed values and restores them on direct visits", () => {
	for (const field of ["entityId", "taA", "taB"])
		localStorage.setItem("oidfed-explorer-diff-" + field, JSON.stringify("https://old.example"));
	const onSubmit = vi.fn();
	const open = (url: string) =>
		render(
			<MemoryRouter initialEntries={[url]}>
				<DiffForm onSubmit={onSubmit} />
			</MemoryRouter>,
		);
	open("/diff?entity=https://entity.example&anchor=https://a.example");
	expect(onSubmit).not.toHaveBeenCalled();
	expect((screen.getByLabelText("Trust Anchor B") as HTMLInputElement).value).toBe("");
	fireEvent.change(screen.getByLabelText("Trust Anchor B"), {
		target: { value: "https://b.example" },
	});
	fireEvent.click(screen.getByRole("button", { name: "Compare" }));
	expect(onSubmit).toHaveBeenCalledWith({
		entityId: "https://entity.example",
		taA: "https://a.example",
		taB: "https://b.example",
	});
	cleanup();
	open("/diff");
	expect((screen.getByLabelText("Entity ID") as HTMLInputElement).value).toBe(
		"https://entity.example",
	);
	expect((screen.getByLabelText("Trust Anchor B") as HTMLInputElement).value).toBe(
		"https://b.example",
	);
});
