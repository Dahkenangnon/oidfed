// @vitest-environment node
/** Exercise profile inspection with signed evidence and independently selected anchor pins. */
import { decodeEntityConfiguration, entityId, signEntityStatement } from "@oidfed/core";
import { expect, it } from "vitest";
import { readSubordinateEvidence } from "@/features/trust-chain/evidence";
import { inspectParticipant, registrationMethods, walletRelationship } from "@/lib/participant";
import { SettingsSchema } from "@/lib/settings";
import { requireResult } from "@/lib/trust-evidence";
import { SigningEntryFixture } from "../../../../tests/tap/fixtures/software-crypto";
import { walletFederation } from "../../../../tests/tap/fixtures/wallet";

it("separates a validated issuer chain from a conflicting credential_issuer", async () => {
	const f = await walletFederation({
		issuerMetadata: { credential_issuer: "https://other.example" },
	});
	const settings = SettingsSchema.parse({
		trustAnchors: [{ entityId: f.ids.anchor, jwks: { keys: [f.keys.anchor.publicKey] } }],
	});
	const result = await inspectParticipant(
		"wallet",
		f.ids.issuer,
		f.ids.anchor,
		settings,
		f.options,
	);
	expect(result.anchor).toBe(f.ids.anchor);
	expect(result.roles.find((role) => role.type === "openid_credential_issuer")?.issues).toContain(
		"credential_issuer must match the Entity ID",
	);
	expect(result.roles.find((role) => role.type === "oauth_authorization_server")?.issues).toEqual(
		[],
	);
	const wrongPin = SettingsSchema.parse({
		trustAnchors: [{ entityId: f.ids.anchor, jwks: { keys: [f.keys.verifier.publicKey] } }],
	});
	await expect(
		inspectParticipant("wallet", f.ids.issuer, f.ids.anchor, wrongPin, f.options),
	).rejects.toThrow();
});

it("compares only supported advertised registration methods, including extensions", () => {
	const common = {
		entity: "https://participant.example",
		anchor: entityId("https://anchor.example"),
		expiresAt: 2000,
		marks: [],
	};
	const rp = {
		...common,
		roles: [
			{
				type: "openid_relying_party",
				issues: [],
				metadata: { client_registration_types: ["explicit", "extension"] },
			},
		],
	};
	const op = {
		...common,
		roles: [
			{
				type: "openid_provider",
				issues: [],
				metadata: { client_registration_types_supported: ["automatic", "extension", "explicit"] },
			},
		],
	};
	expect(registrationMethods(rp, op)).toEqual(["extension", "explicit"]);
	expect(registrationMethods({ ...rp, roles: [] }, op)).toBeUndefined();
});

it("checks signed statements and event history for the selected subordinate", async () => {
	const f = await walletFederation();
	const anchor = f.ids.anchor;
	const base = f.chains.get(f.ids.issuer)?.at(-1);
	if (!base) throw new Error("Missing anchor fixture");
	const ec = requireResult(decodeEntityConfiguration(base));
	const signed = async (payload: object, typ: string) =>
		signEntityStatement({ ...payload }, new SigningEntryFixture(f.keys.anchor.privateKey), { typ });
	const anchorJwt = await signed(
		{
			...ec.payload,
			metadata: {
				federation_entity: {
					...ec.payload.metadata?.federation_entity,
					federation_subordinate_events_endpoint: `${anchor}/events`,
				},
			},
		},
		"entity-statement+jwt",
	);
	const respond = (jwt: string, media: string) => () =>
		new Response(jwt, { headers: { "Content-Type": media } });
	f.routes.set(
		`${anchor}/.well-known/openid-federation`,
		respond(anchorJwt, "application/entity-statement+jwt"),
	);
	const eventJwt = await signed(
		{
			iss: anchor,
			sub: f.ids.issuer,
			iat: 1400,
			exp: 3000,
			federation_registration_events: [{ event: "registration", iat: 1200 }],
		},
		"entity-events-statement+jwt",
	);
	const url = `${anchor}/events?sub=`;
	f.routes.set(
		url + encodeURIComponent(f.ids.issuer),
		respond(eventJwt, "application/entity-events-statement+jwt"),
	);
	f.routes.set(
		url + encodeURIComponent(f.ids.verifier),
		respond(eventJwt, "application/entity-events-statement+jwt"),
	);
	const statement = await readSubordinateEvidence(
		anchor,
		f.anchors,
		f.ids.issuer,
		false,
		f.options,
	);
	expect(statement.evidence).toMatchObject({ iss: anchor, sub: f.ids.issuer });
	const history = await readSubordinateEvidence(anchor, f.anchors, f.ids.issuer, true, f.options);
	expect(history.evidence).toMatchObject({
		federation_registration_events: [{ event: "registration" }],
	});
	await expect(
		readSubordinateEvidence(anchor, f.anchors, f.ids.verifier, true, f.options),
	).rejects.toThrow(/subject/);
});

it("checks self and listed verifier providers against their role, anchor and deadline", () => {
	const common = {
		entity: "https://verifier.example",
		anchor: entityId("https://anchor.example"),
		expiresAt: 100,
		marks: [],
	};
	const external = "https://provider.example";
	const providerRole = { type: "openid_credential_verifier_provider", issues: [], metadata: {} };
	const verifier = {
		...common,
		roles: [
			{
				type: "openid_credential_verifier",
				issues: [],
				metadata: { credential_verifier_providers: [external] },
			},
			providerRole,
		],
	};
	const provider = { ...common, entity: external, roles: [providerRole] };
	expect(walletRelationship(verifier, verifier, "provider", 90)).toMatch(/confirmed/);
	expect(walletRelationship(verifier, provider, "provider", 90)).toMatch(/confirmed/);
	expect(
		walletRelationship(verifier, { ...provider, entity: "https://other.example" }, "provider", 90),
	).toMatch(/does not authorize/);
	expect(walletRelationship(verifier, { ...provider, roles: [] }, "provider", 90)).toMatch(
		/missing/,
	);
	expect(walletRelationship(verifier, provider, "provider", 100)).toMatch(/expired/);
});
