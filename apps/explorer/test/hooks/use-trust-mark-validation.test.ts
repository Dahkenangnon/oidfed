/** Exercise Trust Mark row binding and anchor-specific policy with signed statements. */
import { signEntityStatement, signTrustMark, signTrustMarkDelegation } from "@oidfed/core";
import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { useTrustMarkValidation } from "@/features/entity-inspector/hooks/use-trust-mark-validation";
import { useTrustMarkInspect } from "@/features/trust-marks/hooks/use-trust-mark-inspect";
import type { Settings } from "@/lib/settings";
import {
	generateSigningKey,
	SigningEntryFixture,
} from "../../../../tests/tap/fixtures/software-crypto.js";

const issuer = "https://issuer.test";
const subject = "https://subject.test";
const type = "https://marks.test/accredited";
const anchors: Settings["trustAnchors"] = [];
vi.mock("@/hooks/use-settings", () => ({
	useSettings: () => [{ trustAnchors: anchors, httpTimeoutMs: 1000 }],
}));
beforeEach(() => vi.stubGlobal("Uint8Array", new TextEncoder().encode("").constructor));
afterEach(() => {
	cleanup();
	anchors.length = 0;
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

async function fixture() {
	const statements = new Map<string, string>();
	const key = await generateSigningKey();
	const signer = new SigningEntryFixture(key.privateKey);
	async function publish(id: string, policy = {}) {
		const now = Math.floor(Date.now() / 1000);
		statements.set(
			`${id}/.well-known/openid-federation`,
			await signEntityStatement(
				{
					iss: id,
					sub: id,
					iat: now,
					exp: now + 3600,
					jwks: { keys: [key.publicKey] },
					...policy,
				},
				signer,
				{ typ: "entity-statement+jwt" },
			),
		);
	}
	await publish(issuer);
	vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
		const jwt = statements.get(String(input));
		return new Response(jwt, {
			status: jwt ? 200 : 404,
			headers: { "Content-Type": "application/entity-statement+jwt" },
		});
	});
	const mark = await signTrustMark({ issuer, subject, trustMarkType: type, signer });
	return { publish, mark, signer, pin: { keys: [key.publicKey] } };
}

async function check(mark: string, expectedType = type) {
	const { result } = renderHook(() => useTrustMarkValidation(mark, subject, expectedType));
	expect(result.current.status).toBe("idle");
	act(() => result.current.verify());
	await waitFor(() => expect(result.current.status).not.toBe("verifying"));
	return result.current;
}

it("checks the displayed type and subject without claiming anchor authorization", async () => {
	const { mark } = await fixture();
	expect(await check(mark)).toMatchObject({ status: "valid", details: { subject }, anchors: [] });
	expect(await check(mark, `${type}-other`)).toMatchObject({ status: "invalid", details: null });
	expect((await check("not.a.jwt")).status).toBe("error");
});

it.each([false, true])(
	"reports independent anchor policies in either order (reverse=%s)",
	async (reverse) => {
		const { publish, mark, pin } = await fixture();
		const allow = issuer,
			deny = "https://deny.test",
			owner = "https://owner.test";
		await publish(allow, {
			metadata: {
				federation_entity: {
					federation_fetch_endpoint: `${allow}/fetch`,
					federation_list_endpoint: `${allow}/list`,
				},
			},
			trust_mark_issuers: { [type]: [] },
		});
		await publish(deny, { trust_mark_issuers: { [type]: [owner] } });
		await publish(owner, {
			trust_mark_issuers: { [type]: [issuer] },
			trust_mark_owners: { [type]: { sub: owner, jwks: pin } },
		});
		anchors.push({ entityId: allow, jwks: pin }, { entityId: deny }, { entityId: owner });
		if (reverse) anchors.reverse();
		const result = await check(mark);
		expect(result.status, JSON.stringify(result.anchors)).toBe("valid");
		expect(result.anchors).toEqual(
			expect.arrayContaining([
				{ entityId: allow, message: "Authorized by the pinned anchor" },
				{ entityId: deny, message: expect.stringMatching(/issuer|chain/i) },
				{ entityId: owner, message: expect.stringMatching(/issuer|chain/i) },
			]),
		);
	},
);

it("reports unavailable policies without deriving authorization from the mark", async () => {
	const { publish, mark } = await fixture();
	const anchor = "https://anchor.test";
	await publish(anchor, { trust_mark_issuers: { [type]: [] } });
	anchors.push(
		{ entityId: anchor, jwks: { keys: [(await generateSigningKey()).publicKey] } },
		{ entityId: "https://unavailable.test" },
	);
	const result = await check(mark);
	expect(result.status).toBe("error");
	expect(result.details).toBeNull();
	expect(result.anchors.map((outcome) => outcome.message)).toEqual([
		expect.stringMatching(/pin/i),
		expect.stringMatching(/unavailable/i),
	]);
});

it.each(["verified", "different owner key", "no owner evidence"])(
	"reports owner delegation with %s",
	async (scenario) => {
		const { publish, signer, pin } = await fixture();
		const owner = "https://owner.test";
		const ownerKey = await generateSigningKey();
		const ownerPin = { keys: [ownerKey.publicKey] };
		const delegation = await signTrustMarkDelegation({
			issuer: owner,
			subject: issuer,
			trustMarkType: type,
			signer: new SigningEntryFixture(ownerKey.privateKey),
		});
		const mark = await signTrustMark({ issuer, subject, trustMarkType: type, signer, delegation });
		if (scenario !== "no owner evidence") {
			await publish(issuer, {
				metadata: {
					federation_entity: {
						federation_fetch_endpoint: issuer + "/fetch",
						federation_list_endpoint: issuer + "/list",
					},
				},
				trust_mark_issuers: { [type]: [] },
				trust_mark_owners: {
					[type]: { sub: owner, jwks: scenario === "verified" ? ownerPin : pin },
				},
			});
			anchors.push({ entityId: issuer, jwks: pin });
		}
		const { result } = renderHook(() => useTrustMarkInspect());
		act(() => result.current.inspect(mark, subject));
		await waitFor(() => expect(result.current.loading).toBe(false));
		expect(result.current.error).toBeNull();
		expect(result.current.result).toMatchObject({
			signatureOnly: scenario !== "verified",
			delegationVerified: scenario === "no owner evidence" ? null : scenario === "verified",
			trustMarkOwner: scenario === "verified" ? { sub: owner, fromTA: issuer } : null,
			issuerTrusted: scenario === "no owner evidence" ? null : scenario === "verified",
		});
	},
);
