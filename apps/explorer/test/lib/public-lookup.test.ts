/** Verify discovery diagnostics and the relay's protocol and transport boundaries. */

import { DEFAULT_MAX_RESPONSE_BYTES, signEntityStatement } from "@oidfed/core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { lookupClient } from "@/lib/lookup-client";
import { probeEndpoint } from "@/lib/probe-endpoint";
import { advertisedReads } from "@/lib/public-operations";
import {
	generateSigningKey,
	SigningEntryFixture,
} from "../../../../tests/tap/fixtures/software-crypto.js";
import { relay } from "../../relay/worker";

const id = "https://issuer.example/a/b";
const origin = "https://explore.example";
function read(body: unknown, sender = origin) {
	return relay(
		new Request(`${origin}/api/federation/read`, {
			method: "POST",
			headers: { origin: sender, "Content-Type": "application/json" },
			body: JSON.stringify(body),
		}),
	);
}
async function statement(issuer = id) {
	const { privateKey, publicKey } = await generateSigningKey("ES256");
	const now = Math.floor(Date.now() / 1000);
	return signEntityStatement(
		{
			iss: issuer,
			sub: issuer,
			iat: now,
			exp: now + 300,
			jwks: { keys: [publicKey] },
			metadata: { federation_entity: { federation_list_endpoint: `${id}/list?tenant=a` } },
		},
		new SigningEntryFixture(privateKey),
		{ typ: "entity-statement+jwt" },
	);
}
afterEach(() => vi.restoreAllMocks());
describe("public federation lookup", () => {
	it.each([
		"application/entity-statement+jwt",
		'application/entity-statement+jwt; charset="UTF-8"',
	])("reads the listing advertised by %s and preserves its query", async (contentType) => {
		vi.stubGlobal("Uint8Array", new TextEncoder().encode("").constructor);
		try {
			const jwt = await statement();
			const fetcher = vi
				.spyOn(globalThis, "fetch")
				.mockResolvedValueOnce(new Response(jwt, { headers: { "content-type": contentType } }))
				.mockResolvedValueOnce(
					new Response("[]", { headers: { "content-type": "application/json" } }),
				);
			const response = await read({
				entityId: id,
				operation: "list",
				expectedEndpoint: `${id}/list?tenant=a`,
				parameters: [["entity_type", "openid_provider"]],
			});
			expect(await response.json()).toMatchObject({ status: 200, body: "[]" });
			expect(fetcher).toHaveBeenCalledTimes(2);
			expect(String(fetcher.mock.calls[0]?.[0])).toBe(`${id}/.well-known/openid-federation`);
			expect(String(fetcher.mock.calls[1]?.[0])).toBe(
				`${id}/list?tenant=a&entity_type=openid_provider`,
			);
			expect((await verifyConfiguration(jwt, `${id}/different`)).ok).toBe(false);
		} finally {
			vi.unstubAllGlobals();
		}
	});
	it.each([
		"application/entity-statement+jwt;charset=iso-8859-1",
		"application/entity-statement+jwt;charset=UTF-8;extra=yes",
	])("stops before the advertised endpoint for %s", async (contentType) => {
		const upstream = vi
			.spyOn(globalThis, "fetch")
			.mockResolvedValueOnce(
				new Response(await statement(), { headers: { "content-type": contentType } }),
			);
		const result = await read({
			entityId: id,
			operation: "list",
			expectedEndpoint: `${id}/list?tenant=a`,
		});
		expect(result.status).toBe(422);
		expect((await result.json()).error).toMatch(/content-type/i);
		expect(upstream).toHaveBeenCalledTimes(1);
	});
	it("rejects wrong signatures, unrecognized pins, and expired statements", async () => {
		vi.stubGlobal("Uint8Array", new TextEncoder().encode("").constructor);
		try {
			const jwt = await statement();
			const pieces = jwt.split(".");
			const signature = pieces[2] as string;
			pieces[2] = (signature.startsWith("A") ? "B" : "A") + signature.slice(1);
			const upstream = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
				new Response(pieces.join("."), {
					headers: { "content-type": "application/entity-statement+jwt;charset=UTF-8" },
				}),
			);
			const result = await read({
				entityId: id,
				operation: "list",
				expectedEndpoint: `${id}/list?tenant=a`,
			});
			expect(result.status).toBe(422);
			expect((await result.json()).error).toMatch(/signature/i);
			expect(upstream).toHaveBeenCalledTimes(1);
			const other = await generateSigningKey("ES256");
			expect((await verifyConfiguration(jwt, id, { keys: [other.publicKey] })).ok).toBe(false);
			vi.spyOn(Date, "now").mockReturnValue(Date.now() + 3600_000);
			expect((await verifyConfiguration(jwt, id)).ok).toBe(false);
		} finally {
			vi.unstubAllGlobals();
		}
	});
	it("requires the signing key in both published and pinned sets during rotation", async () => {
		vi.stubGlobal("Uint8Array", new TextEncoder().encode("").constructor);
		try {
			const signer = await generateSigningKey();
			const other = await generateSigningKey();
			const wrong = { ...other.publicKey, kid: signer.publicKey.kid };
			const now = Math.floor(Date.now() / 1000);
			const issue = (keys: (typeof signer.publicKey)[]) =>
				signEntityStatement(
					{
						iss: id,
						sub: id,
						iat: now,
						exp: now + 300,
						jwks: { keys },
					},
					new SigningEntryFixture(signer.privateKey),
					{ typ: "entity-statement+jwt" },
				);
			const rotated = await issue([signer.publicKey, other.publicKey]);
			expect(
				(await verifyConfiguration(rotated, id, { keys: [other.publicKey, signer.publicKey] })).ok,
			).toBe(true);
			expect((await verifyConfiguration(rotated, id, { keys: [wrong] })).ok).toBe(false);
			expect(
				(await verifyConfiguration(await issue([wrong]), id, { keys: [signer.publicKey] })).ok,
			).toBe(false);
		} finally {
			vi.unstubAllGlobals();
		}
	});
	it("offers transport recovery only for interrupted relay reads", async () => {
		const broken = () =>
			new ReadableStream({
				start(controller) {
					controller.error(new TypeError("Connection lost"));
				},
			});
		const upstream = vi.spyOn(globalThis, "fetch");
		const configuration = { entityId: id, operation: "configuration" };
		const headers = { "content-type": "application/entity-statement+jwt" };
		upstream.mockResolvedValueOnce(new Response(broken(), { headers }));
		expect(await (await read(configuration)).json()).toMatchObject({ unavailable: true });
		upstream.mockResolvedValueOnce(
			new Response(new Uint8Array(DEFAULT_MAX_RESPONSE_BYTES + 1), { headers }),
		);
		const limit = await (await read(configuration)).json();
		expect(limit.error).toMatch(/maximum size/);
		expect(limit.unavailable).toBeUndefined();

		const url = `${id}/.well-known/openid-federation`;
		const offer = vi.fn();
		const client = lookupClient(true, offer);
		upstream.mockResolvedValueOnce(
			new Response(broken(), { headers: { "content-type": "application/json" } }),
		);
		await expect(client(url)).rejects.toThrow("Connection lost");
		upstream.mockResolvedValueOnce(
			new Response("malformed", { headers: { "content-type": "application/json" } }),
		);
		await expect(client(url)).rejects.toThrow();
		expect(offer.mock.calls).toEqual([[url]]);
	});
	it("rejects private names, cross-origin requests, and arbitrary destinations before fetching", async () => {
		const upstream = vi.spyOn(globalThis, "fetch");
		for (const bad of [
			{ entityId: "https://localhost", operation: "configuration" },
			{ entityId: "https://127.0.0.1", operation: "configuration" },
			{ entityId: "https://[::1]", operation: "configuration" },
			{ entityId: id, operation: "get", url: origin },
			{ entityId: id, operation: "list", url: origin },
		])
			expect((await read(bad)).ok).toBe(false);
		expect(
			(await read({ entityId: id, operation: "configuration" }, "https://elsewhere.example"))
				.status,
		).toBe(403);
		expect(upstream).not.toHaveBeenCalled();
	});
	it("preserves HTTP errors and refuses redirects", async () => {
		const upstream = vi
			.spyOn(globalThis, "fetch")
			.mockResolvedValueOnce(new Response("missing", { status: 404 }))
			.mockResolvedValueOnce(Response.redirect(`${id}/other`));
		expect(await (await read({ entityId: id, operation: "configuration" })).json()).toMatchObject({
			status: 404,
			body: "",
		});
		expect((await read({ entityId: id, operation: "configuration" })).ok).toBe(false);
		expect(upstream).toHaveBeenCalledTimes(2);
	});
	it("limits repeated requests from one caller before upstream access", async () => {
		const upstream = vi
			.spyOn(globalThis, "fetch")
			.mockImplementation(async () => new Response(null, { status: 404 }));
		const request = () =>
			new Request(`${origin}/api/federation/read`, {
				method: "POST",
				headers: {
					origin,
					"content-type": "application/json",
					"cf-connecting-ip": "unit-test-client",
				},
				body: JSON.stringify({ entityId: id, operation: "configuration" }),
			});
		for (let i = 0; i < 90; i++) expect((await relay(request())).status).toBe(200);
		expect((await relay(request())).status).toBe(429);
		expect(upstream).toHaveBeenCalledTimes(90);
	});
	it("announces relay support without making an upstream request", async () => {
		const upstream = vi.spyOn(globalThis, "fetch");
		const reply = await relay(new Request(`${origin}/api/federation/read`, { method: "HEAD" }));
		expect(reply.status).toBe(204);
		expect(reply.headers.get("X-OidFed-Relay")).toBe("1");
		expect(upstream).not.toHaveBeenCalled();
	});
	it("uses direct reads for private names, private subjects and authenticated requests in relay mode", async () => {
		const fetcher = vi
			.spyOn(globalThis, "fetch")
			.mockImplementation(async () => new Response(null, { status: 404 }));
		const http = lookupClient(
			true,
			vi.fn(),
			advertisedReads(id, { federation_entity: { federation_fetch_endpoint: `${id}/fetch` } }),
		);
		for (const url of [
			"https://fed.internal/.well-known/openid-federation",
			"https://dev.home.arpa/.well-known/openid-federation",
			`${id}/fetch?sub=https%3A%2F%2Fissuer.local`,
		]) {
			await http(url);
			expect(http.relayed).toBe(false);
		}
		await http(`${id}/.well-known/openid-federation`, { headers: { Authorization: "fixture" } });
		expect(fetcher.mock.calls.every(([url]) => String(url).startsWith("https://"))).toBe(true);
		expect(http.relayed).toBe(false);
	});
	it("only offers a public retry for an unreadable anonymous read", async () => {
		const offer = vi.fn();
		const http = lookupClient(false, offer);
		vi.spyOn(globalThis, "fetch").mockRejectedValue(new TypeError("Failed to fetch"));
		const url = `${id}/.well-known/openid-federation`;
		await expect(http(url)).rejects.toThrow();
		await expect(http(url, { headers: { Authorization: "fixture" } })).rejects.toThrow();
		await expect(http(`${id}/status`, { method: "POST", body: "fixture" })).rejects.toThrow();
		expect(offer.mock.calls).toEqual([[url]]);
	});
	it("offers a relay retry when a public response stream loses its connection", async () => {
		const offer = vi.fn();
		const url = `${id}/.well-known/openid-federation`;
		const brokenBody = new ReadableStream({
			start(controller) {
				controller.error(new TypeError("Connection closed"));
			},
		});
		vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(brokenBody));
		await expect(lookupClient(false, offer)(url)).rejects.toThrow("Connection closed");
		expect(offer.mock.calls).toEqual([[url]]);
	});
	it("keeps cancelled lookups and readable HTTP failures out of the relay prompt", async () => {
		const offer = vi.fn();
		const owner = new AbortController();
		const url = `${id}/.well-known/openid-federation`;
		const http = lookupClient(false, offer, [], owner.signal);
		const fetcher = vi
			.spyOn(globalThis, "fetch")
			.mockResolvedValueOnce(new Response(null, { status: 404 }));
		expect((await http(url)).status).toBe(404);
		owner.abort();
		fetcher.mockRejectedValueOnce(owner.signal.reason);
		await expect(http(url, { signal: owner.signal })).rejects.toThrow();
		expect(offer).not.toHaveBeenCalled();
	});
	it.each([401, 500])("does not count HTTP %i as a healthy probe", async (status) => {
		const result = await probeEndpoint(
			"resolve",
			id,
			"application/json",
			1000,
			"reachability-only",
			id,
			async () => new Response(null, { status }),
		);
		expect(result).toMatchObject({ ok: false, status });
		expect(result.error).toBeTruthy();
	});
});
