/** Check that a saved listing retains the time and scope of the actual observation. */
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { DirectoryCapture } from "@/features/subordinates/directory-capture";
import { downloadJson } from "@/lib/download";

vi.mock("@/lib/download", () => ({ downloadJson: vi.fn() }));
afterEach(cleanup);

it("exports an observed empty page even when downloaded later", () => {
	const observedAt = "2025-01-15T12:30:00.000Z";
	const scope = { endpoint: "https://authority.example/list", filters: { intermediate: true } };
	render(<DirectoryCapture scope={scope} ids={[]} observedAt={observedAt} />);
	fireEvent.click(screen.getByText("Compare directory captures"));
	fireEvent.click(screen.getByRole("button", { name: "Save this listing" }));
	const [report, filename] = vi.mocked(downloadJson).mock.calls[0] ?? [];
	expect(filename).toBe("oidfed-directory.json");
	expect(report).toMatchObject({ version: 1, kind: "directory", ids: [], observedAt });
	expect(
		report && typeof report === "object" && "scope" in report && JSON.parse(String(report.scope)),
	).toEqual(scope);
});
