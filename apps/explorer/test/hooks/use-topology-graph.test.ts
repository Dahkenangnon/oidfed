/** Cover partial and cancelled topology walks without relying on a live federation. */

import { signEntityStatement } from "@oidfed/core";
import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { useTopologyGraph } from "@/features/topology/hooks/use-topology-graph";
import { setLookupMode } from "@/lib/lookup-mode";
import {
	generateSigningKey,
	SigningEntryFixture,
} from "../../../../tests/tap/fixtures/software-crypto.js";

const root = "https://authority.example/path";
const child = "https://member.example/child";
afterEach(() => {
	cleanup();
	setLookupMode("browser");
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

it("keeps the root and reports a failed subordinate", async () => {
	vi.stubGlobal("Uint8Array", new TextEncoder().encode("").constructor);
	const { privateKey, publicKey } = await generateSigningKey("ES256");
	const now = Math.floor(Date.now() / 1000);
	const jwt = await signEntityStatement(
		{
			iss: root,
			sub: root,
			iat: now,
			exp: now + 600,
			jwks: { keys: [publicKey] },
			metadata: { federation_entity: { federation_list_endpoint: `${root}/list` } },
		},
		new SigningEntryFixture(privateKey),
		{ typ: "entity-statement+jwt" },
	);
	const calls = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
		if (init?.method === "POST") {
			const read = JSON.parse(String(init.body));
			if (read.operation === "list")
				return Response.json({ status: 200, contentType: "application/json", body: "[]" });
			return Response.json({
				status: 200,
				contentType: "application/entity-statement+jwt",
				body: jwt,
			});
		}
		const url = String(input);
		if (url === `${root}/.well-known/openid-federation`)
			return new Response(jwt, { headers: { "Content-Type": "application/entity-statement+jwt" } });
		if (url === `${root}/list`) return Response.json([child]);
		return new Response("missing", { status: 404 });
	});
	const { result } = renderHook(() => useTopologyGraph());
	act(() => result.current.initGraph([root]));
	await waitFor(() =>
		expect(result.current.issues.join(" ")).toMatch(/member.example.*not found/i),
	);
	expect(result.current.nodes.map((node) => node.id)).toContain(root);
	await waitFor(() => expect(result.current.autoExpandActive).toBe(false));
	for (const mode of ["relay", "browser"] as const) {
		calls.mockClear();
		act(() => setLookupMode(mode));
		act(() => result.current.expandNode(root, {}));
		await waitFor(() =>
			expect(result.current.nodes.find((n) => n.id === root)?.data.subordinateCount).toBe(
				mode === "relay" ? 0 : 1,
			),
		);
		expect(calls.mock.calls.some(([, init]) => init?.method === "POST")).toBe(mode === "relay");
	}
});

it("cancels an outstanding root fetch and ignores its late result", async () => {
	let signal: AbortSignal | null | undefined;
	let complete: ((value: Response) => void) | undefined;
	vi.spyOn(globalThis, "fetch").mockImplementation((_input, init) => {
		signal = init?.signal;
		return new Promise((resolve) => {
			complete = resolve;
		});
	});
	const { result } = renderHook(() => useTopologyGraph());
	act(() => result.current.initGraph([root]));
	await waitFor(() => expect(signal).toBeTruthy());
	act(() => result.current.cancelWalk());
	expect(signal?.aborted).toBe(true);
	await act(async () => complete?.(new Response(null, { status: 404 })));
	expect(result.current.nodes).toEqual([]);
	expect(result.current.issues).toEqual(["Walk cancelled. Completed results are shown."]);
});
