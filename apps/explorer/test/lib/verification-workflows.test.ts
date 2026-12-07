// @vitest-environment node
/** Exercise the Explorer trust boundary using signed artifacts, real Core verification and a fixture transport. */
import { entityId, signEntityStatement, verifyClientAssertion } from "@oidfed/core";
import { WalletProviderRole } from "@oidfed/wallet";
import { afterEach, expect, it, vi } from "vitest";
import { inspectWalletArtifact } from "@/features/participant/inspect-wallet-artifact";
import { parseImportedSettings } from "@/features/settings/lib/anchor-pins";
import { mergeSettings } from "@/features/settings/lib/url-import";
import { engine } from "@/lib/crypto";
import { credentialSession } from "@/lib/endpoint-credentials";
import { lookupClient } from "@/lib/lookup-client";
import { SettingsSchema } from "@/lib/settings";
import { requireResult } from "@/lib/trust-evidence";
import { evaluateEvidence, replayReport } from "@/lib/verification-report";
import {
	generateSigningKey,
	SigningEntryFixture,
} from "../../../../tests/tap/fixtures/software-crypto";
import { walletFederation } from "../../../../tests/tap/fixtures/wallet";
import { relay } from "../../relay/worker";

afterEach(() => {
	credentialSession.forget();
	credentialSession.release("test");
	vi.restoreAllMocks();
	vi.useRealTimers();
});

it("preserves imported pins, refuses private material and keeps an existing pin on merge", async () => {
	const { publicKey, privateKey } = await generateSigningKey("ES256");
	const id = "https://fed.example:8443/anchor";
	const input = { entityId: id, jwks: { keys: [publicKey] } };
	const imported = parseImportedSettings(input),
		base = SettingsSchema.parse({});
	expect(mergeSettings(base, imported).trustAnchors).toEqual([input]);
	const alternate = parseImportedSettings({
		...input,
		jwks: { keys: [(await generateSigningKey("ES256")).publicKey] },
	});
	expect(mergeSettings(imported, alternate).trustAnchors).toEqual([input]);
	expect(() => parseImportedSettings({ ...input, jwks: { keys: [privateKey] } })).toThrow();
});

it("signs only after approval and relays the assertion to the verified responder", async () => {
	const responder = "https://authority.example/fed",
		caller = "https://client.example/test",
		endpoint = responder + "/list?tenant=demo";
	const authority = await generateSigningKey("ES256"),
		client = await generateSigningKey("ES256");
	const now = Math.floor(Date.now() / 1000);
	const jwt = await signEntityStatement(
		{
			iss: responder,
			sub: responder,
			iat: now,
			exp: now + 900,
			jwks: { keys: [authority.publicKey] },
			metadata: {
				federation_entity: {
					federation_list_endpoint: endpoint,
					federation_list_endpoint_auth_methods: ["private_key_jwt"],
				},
			},
		},
		new SigningEntryFixture(authority.privateKey),
		{ typ: "entity-statement+jwt" },
	);
	let posted = 0;
	const envelopes: string[] = [];
	vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
		const url = String(input);
		if (url === "/api/federation/read") {
			envelopes.push(String(init?.body));
			return relay(
				new Request("https://explorer.example" + url, {
					...init,
					headers: { "Content-Type": "application/json", origin: "https://explorer.example" },
				}),
			);
		}
		if (url === responder + "/.well-known/openid-federation")
			return new Response(jwt, { headers: { "Content-Type": "application/entity-statement+jwt" } });
		expect(url).toBe(endpoint);
		expect(init).toMatchObject({ method: "POST", redirect: "manual", credentials: "omit" });
		const form = new URLSearchParams(String(init?.body));
		expect(form.get("entity_type")).toBe("openid_provider");
		const checked = requireResult(
			await verifyClientAssertion(
				form.get("client_assertion") ?? "",
				{ keys: [client.publicKey] },
				responder,
				{ engine },
			),
		);
		expect(checked.clientId).toBe(caller);
		posted++;
		return Response.json([]);
	});
	const retry = vi.fn();
	const http = lookupClient(true, vi.fn(), [], undefined, undefined, {
		owner: "test",
		active: () => true,
		retry,
	});
	await http(responder + "/.well-known/openid-federation");
	const selected = endpoint + "&entity_type=openid_provider";
	await expect(http(selected)).rejects.toThrow(/authentication required/);
	expect(posted).toBe(0);
	await credentialSession.load(caller, JSON.stringify(client.privateKey));
	credentialSession.approve(credentialSession.request());
	expect(retry).toHaveBeenCalledOnce();
	expect(await (await http(selected)).json()).toEqual([]);
	expect(posted).toBe(1);
	expect(envelopes.join(" ")).not.toContain(String(client.privateKey.d));
	await expect(http(endpoint + "&entity_type=openid_relying_party")).rejects.toThrow(
		/authentication required/,
	);
	expect(posted).toBe(1);
});

it("replays signed statements at the current time and ignores a recorded passed verdict", async () => {
	const f = await walletFederation(),
		subject = f.ids.issuer,
		anchor = f.ids.anchor;
	const settings = parseImportedSettings({
		entityId: anchor,
		jwks: { keys: [f.keys.anchor.publicKey] },
	});
	const report = await evaluateEvidence(
		{
			kind: "chain",
			subject,
			anchor,
			chain: [...(f.chains.get(subject) ?? [])],
			configurations: {},
		},
		settings,
		f.options,
	);
	expect(report.checks).toContainEqual(
		expect.objectContaining({ name: "Subject path", state: "passed" }),
	);
	vi.useFakeTimers({ toFake: ["Date"] });
	vi.setSystemTime(1500000);
	const network = vi.spyOn(globalThis, "fetch");
	const replay = await replayReport(report, settings);
	expect(replay.version).toBe(2);
	const migrated = await replayReport(
		{ ...report, version: 1, entityType: "custom_extension" },
		settings,
	);
	expect(migrated.entityTypes).toEqual(["custom_extension"]);
	expect(replay.checks[0]?.state).toBe("passed");
	vi.setSystemTime(6000000);
	expect((await replayReport(report, settings)).checks[0]?.state).toBe("failed");
	expect(network).not.toHaveBeenCalled();
});

it("validates a draft-06 Wallet Attestation from supplied evidence without a network call", async () => {
	const f = await walletFederation(),
		signer = new SigningEntryFixture(f.protocol.provider.privateKey);
	const jwt = requireResult(
		await WalletProviderRole.createWalletAttestation(
			f.ids.provider,
			{ subject: "wallet-client", confirmationKey: f.protocol.issuer.publicKey, expiresAt: 2000 },
			signer,
			{
				...f.options,
				walletProfile: "draft-06",
				offline: true,
				trustAnchors: f.anchors,
				entityChains: f.chains,
				trustChain: f.chains.get(f.ids.provider),
			},
		),
	);
	const data = new FormData();
	data.set("kind", "attestation");
	data.set("jwt", jwt);
	data.set("evidence", JSON.stringify({ chains: Object.fromEntries(f.chains) }));
	const network = vi.spyOn(globalThis, "fetch");
	expect(await inspectWalletArtifact(data, f.anchors, f.options)).toMatchObject({
		signer: f.ids.provider,
		role: "openid_wallet_provider",
		anchor: f.ids.anchor,
	});
	await expect(
		inspectWalletArtifact(
			data,
			new Map([[entityId("https://other.example"), { jwks: { keys: [f.keys.anchor.publicKey] } }]]),
			f.options,
		),
	).rejects.toThrow();
	expect(network).not.toHaveBeenCalled();
});

it("binds a signed verifier request to its outer client and a signed DC API request to the platform origin", async () => {
	const f = await walletFederation();
	const signer = new SigningEntryFixture(f.protocol.verifier.privateKey);
	const jwt = (payload: Record<string, unknown>) =>
		signer.signJwt(new TextEncoder().encode(JSON.stringify(payload)), {
			typ: "oauth-authz-req+jwt",
			alg: "ES256",
		});
	const data = new FormData();
	data.set("kind", "request");
	data.set("client", f.requestPayload.client_id);
	data.set("evidence", JSON.stringify({ chains: Object.fromEntries(f.chains) }));
	data.set("jwt", await jwt(f.requestPayload));
	expect(await inspectWalletArtifact(data, f.anchors, f.options)).toMatchObject({
		verifier: f.ids.verifier,
	});
	data.set("client", "openid_federation:https://unrelated.example");
	await expect(inspectWalletArtifact(data, f.anchors, f.options)).rejects.toThrow();
	const { response_uri: _, ...base } = f.requestPayload;
	data.set("kind", "dc");
	data.set("origin", "https://terminal.example");
	data.set(
		"jwt",
		await jwt({ ...base, response_mode: "dc_api", expected_origins: ["https://terminal.example"] }),
	);
	expect(await inspectWalletArtifact(data, f.anchors, f.options)).toMatchObject({
		verifier: f.ids.verifier,
	});
	data.set("origin", "https://different.example");
	await expect(inspectWalletArtifact(data, f.anchors, f.options)).rejects.toThrow();
	expect(f.requests).toHaveLength(0);
});

it("distinguishes the Resolve signature, resolver trust, subject path and metadata disagreement", async () => {
	const f = await walletFederation(),
		anchor = f.ids.anchor,
		subject = f.ids.issuer;
	const chain = [...(f.chains.get(subject) ?? [])],
		signerConfiguration = chain.at(-1);
	if (!signerConfiguration) throw new Error("Fixture has no anchor configuration");
	const signer = new SigningEntryFixture(f.keys.anchor.privateKey);
	const artifact = await signEntityStatement(
		{
			iss: anchor,
			sub: subject,
			iat: 1400,
			exp: 5000,
			metadata: { openid_credential_issuer: { credential_issuer: "https://unexpected.example" } },
			trust_chain: chain,
		},
		signer,
		{ typ: "resolve-response+jwt" },
	);
	const settings = parseImportedSettings({
		entityId: anchor,
		jwks: { keys: [f.keys.anchor.publicKey] },
	});
	const report = await evaluateEvidence(
		{
			kind: "resolve",
			subject,
			anchor,
			signer: anchor,
			signerConfiguration,
			chain,
			artifact,
			configurations: {},
		},
		settings,
		f.options,
	);
	const states = Object.fromEntries(report.checks.map((check) => [check.name, check.state]));
	expect(states).toMatchObject({
		"Response signature": "passed",
		"Resolver trust": "passed",
		"Subject path": "passed",
		"Effective metadata": "failed",
		"Response expiry": "passed",
	});
});

it.each(["header", "form"])(
	"binds one browser-only extension approval to the exact request (%s)",
	async (carrier) => {
		const responder = "https://authority.example",
			endpoint = responder + "/list",
			caller = "https://client.example",
			secret = "test-token";
		const { privateKey, publicKey } = await generateSigningKey("ES256"),
			now = Math.floor(Date.now() / 1000);
		const jwt = await signEntityStatement(
			{
				iss: responder,
				sub: responder,
				iat: now,
				exp: now + 600,
				jwks: { keys: [publicKey] },
				metadata: {
					federation_entity: {
						federation_list_endpoint: endpoint,
						federation_list_endpoint_auth_methods: ["test_token"],
					},
				},
			},
			new SigningEntryFixture(privateKey),
			{ typ: "entity-statement+jwt" },
		);
		const responderCalls: string[] = [];
		vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
			const url = String(input);
			if (url.endsWith("/.well-known/openid-federation"))
				return new Response(jwt, {
					headers: { "Content-Type": "application/entity-statement+jwt" },
				});
			expect(url).toBe(endpoint);
			expect(init).toMatchObject({
				method: "POST",
				redirect: "error",
				credentials: "omit",
				cache: "no-store",
			});
			const body = new URLSearchParams(String(init?.body));
			expect(body.get("entity_type")).toBe("custom");
			expect(
				carrier === "form" ? body.get("test_token") : new Headers(init?.headers).get("X-Api-Key"),
			).toBe(secret);
			responderCalls.push(url);
			return Response.json([]);
		});
		const auth = { owner: "test", active: () => true, retry: vi.fn() };
		const direct = lookupClient(false, vi.fn(), [], undefined, undefined, auth);
		await direct(responder + "/.well-known/openid-federation");
		const selected = endpoint + "?entity_type=custom";
		await expect(direct(selected)).rejects.toThrow(/authentication required/);
		const intent = credentialSession.request();
		if (!intent) throw new Error("Expected a credential prompt");
		expect(() =>
			credentialSession.approveExtension(intent, "other", caller, carrier, "{}"),
		).toThrow();
		expect(() =>
			credentialSession.approveExtension(intent, "test_token", caller, "form", '{"sub":"x"}'),
		).toThrow();
		credentialSession.approveExtension(
			intent,
			"test_token",
			caller,
			carrier,
			JSON.stringify(carrier === "form" ? { test_token: secret } : { "X-Api-Key": secret }),
		);
		// A different selector cannot consume or receive this approval.
		await expect(direct(endpoint + "?entity_type=other")).rejects.toThrow(
			/authentication required/,
		);
		await direct(selected);
		await expect(direct(selected)).rejects.toThrow(/authentication required/);
		expect(responderCalls).toEqual([endpoint]);
		const relayHttp = lookupClient(
			true,
			vi.fn(),
			[
				{
					url: new URL(endpoint),
					read: { entityId: responder, operation: "list" },
					methods: ["test_token"],
				},
			],
			undefined,
			undefined,
			auth,
		);
		await expect(relayHttp(selected)).rejects.toThrow(/authentication required/);
		const relayIntent = credentialSession.request();
		if (!relayIntent) throw new Error("Expected a relay credential prompt");
		expect(() =>
			credentialSession.approveExtension(
				relayIntent,
				"test_token",
				caller,
				"header",
				'{"X-Api-Key":"x"}',
			),
		).toThrow(/Browser only/);
	},
);

it("retains the HTTP challenge when verified metadata gives no credential method", async () => {
	vi.spyOn(globalThis, "fetch").mockResolvedValue(
		new Response(null, {
			status: 401,
			headers: { "WWW-Authenticate": 'Bearer realm="federation"' },
		}),
	);
	const url = new URL("https://authority.example/list");
	const http = lookupClient(
		false,
		vi.fn(),
		[{ url, read: { entityId: url.origin, operation: "list" }, methods: ["none"] }],
		undefined,
		undefined,
		{ owner: "test", active: () => true, retry: vi.fn() },
	);
	await expect(http(url)).rejects.toThrow(/HTTP 401/);
	expect(credentialSession.request()?.target.challenge).toBe('Bearer realm="federation"');
});

it("compares exactly the selected Resolve metadata blocks on capture and offline replay", async () => {
	const f = await walletFederation(),
		anchor = f.ids.anchor,
		subject = f.ids.issuer;
	const chain = [...(f.chains.get(subject) ?? [])];
	const signerConfiguration = chain.at(-1);
	if (!signerConfiguration) throw new Error("Expected the anchor configuration");
	const settings = parseImportedSettings({
		entityId: anchor,
		jwks: { keys: [f.keys.anchor.publicKey] },
	});
	const base = {
		kind: "resolve" as const,
		anchor,
		subject,
		chain,
		configurations: {},
		signer: anchor,
		signerConfiguration,
	};
	const local = await evaluateEvidence({ ...base, kind: "chain" }, settings, f.options);
	const entityTypes = ["openid_credential_issuer", "custom_extension"];
	const signer = new SigningEntryFixture(f.keys.anchor.privateKey);
	const artifact = await signer.signJwt(
		new TextEncoder().encode(
			JSON.stringify({
				iss: anchor,
				sub: subject,
				iat: 1450,
				exp: 5000,
				metadata: { openid_credential_issuer: local.metadata?.openid_credential_issuer },
				trust_chain: chain,
			}),
		),
		{ typ: "resolve-response+jwt", alg: "ES256", kid: f.keys.anchor.publicKey.kid },
	);
	const report = await evaluateEvidence({ ...base, artifact, entityTypes }, settings, f.options);
	const metadata = (r: typeof report) =>
		r.checks.find((c) => c.name === "Effective metadata")?.state;
	expect(metadata(report), JSON.stringify(report.checks)).toBe("passed");
	vi.useFakeTimers({ toFake: ["Date"] });
	vi.setSystemTime(1500000);
	expect(metadata(await replayReport(report, settings))).toBe("passed");
	expect(
		metadata(
			await replayReport({ ...report, entityTypes: ["oauth_authorization_server"] }, settings),
		),
	).toBe("failed");
});
