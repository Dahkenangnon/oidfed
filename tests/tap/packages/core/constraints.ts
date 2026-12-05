import type QUnit from "qunit";
import { InternalErrorCode } from "../../../../packages/core/src/constants.js";
import {
	applyAllowedEntityTypes,
	checkConstraints,
	checkMaxPathLength,
	checkNamingConstraints,
} from "../../../../packages/core/src/constraints/index.js";
import { isErr, isOk } from "../../../../packages/core/src/errors.js";
import type { TrustChainConstraints } from "../../../../packages/core/src/schemas/constraints.js";
import type { EntityId, ParsedEntityStatement } from "../../../../packages/core/src/types.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── constraints/index ─────────────────────────────────────────────
	{
		function makeStmt(
			iss: string,
			sub: string,
			overrides?: Partial<ParsedEntityStatement["payload"]>,
		): ParsedEntityStatement {
			const n = Math.floor(Date.now() / 1000);
			return {
				header: { alg: "ES256", typ: "entity-statement+jwt", kid: "k1" },
				payload: {
					iss: iss as EntityId,
					sub: sub as EntityId,
					iat: n,
					exp: n + 3600,
					...overrides,
				} as ParsedEntityStatement["payload"],
			};
		}

		module("core / checkMaxPathLength", () => {
			test("returns true when 0 intermediates and max=0", (t) => {
				t.true(checkMaxPathLength(0, 1, 3));
			});
			test("returns false when 2 intermediates and max=1", (t) => {
				t.false(checkMaxPathLength(1, 3, 5));
			});
			test("returns true at exact boundary (1 intermediate, max=1)", (t) => {
				t.true(checkMaxPathLength(1, 2, 4));
			});
			test("returns true when max exceeds intermediates", (t) => {
				t.true(checkMaxPathLength(10, 2, 4));
			});
			test("returns true when constrainer is direct superior of leaf", (t) => {
				t.true(checkMaxPathLength(0, 1, 3));
			});
		});

		module("core / checkNamingConstraints", () => {
			test("returns true with no constraints", (t) => {
				t.true(checkNamingConstraints({}, "https://example.com" as EntityId));
			});
			test("matches exact hostname in permitted list", (t) => {
				t.true(
					checkNamingConstraints({ permitted: ["example.com"] }, "https://example.com" as EntityId),
				);
			});
			test("rejects hostname not in permitted list", (t) => {
				t.false(
					checkNamingConstraints({ permitted: ["example.com"] }, "https://other.com" as EntityId),
				);
			});
			test("matches subdomain with dot-prefix pattern", (t) => {
				t.true(
					checkNamingConstraints(
						{ permitted: [".example.com"] },
						"https://sub.example.com" as EntityId,
					),
				);
			});
			test("dot-prefix does not match the domain itself", (t) => {
				t.false(
					checkNamingConstraints(
						{ permitted: [".example.com"] },
						"https://example.com" as EntityId,
					),
				);
			});
			test("excluded overrides permitted", (t) => {
				t.false(
					checkNamingConstraints(
						{ permitted: [".example.com"], excluded: ["bad.example.com"] },
						"https://bad.example.com" as EntityId,
					),
				);
			});
			test("excluded alone blocks matching hostname", (t) => {
				t.false(
					checkNamingConstraints({ excluded: ["blocked.com"] }, "https://blocked.com" as EntityId),
				);
			});
			test("excluded alone allows non-matching hostname", (t) => {
				t.true(
					checkNamingConstraints({ excluded: ["blocked.com"] }, "https://allowed.com" as EntityId),
				);
			});
			test("extracts hostname correctly from URL with path", (t) => {
				t.true(
					checkNamingConstraints(
						{ permitted: ["example.com"] },
						"https://example.com/some/path" as EntityId,
					),
				);
			});
			test("extracts hostname correctly from URL with port", (t) => {
				t.true(
					checkNamingConstraints(
						{ permitted: ["example.com"] },
						"https://example.com:8443" as EntityId,
					),
				);
			});
			test("handles subdomain pattern with multiple levels", (t) => {
				t.true(
					checkNamingConstraints(
						{ permitted: [".example.com"] },
						"https://deep.sub.example.com" as EntityId,
					),
				);
			});
			test("no-leading-period entry in permitted does NOT match a subdomain", (t) => {
				t.false(
					checkNamingConstraints(
						{ permitted: ["example.com"] },
						"https://sub.example.com" as EntityId,
					),
				);
			});
		});

		module("core / applyAllowedEntityTypes", () => {
			test("filters metadata to only allowed entity types", (t) => {
				const metadata = {
					federation_entity: { organization_name: "Test" },
					openid_relying_party: { client_name: "RP" },
					openid_provider: { issuer: "https://op.example.com" },
				};
				const result = applyAllowedEntityTypes(["openid_relying_party"], metadata);
				t.ok((result as Record<string, unknown>).federation_entity);
				t.ok((result as Record<string, unknown>).openid_relying_party);
				t.equal((result as Record<string, unknown>).openid_provider, undefined);
			});
			test("always keeps federation_entity even if not in list", (t) => {
				const result = applyAllowedEntityTypes(["openid_provider"], {
					federation_entity: { organization_name: "Test" },
					openid_provider: { issuer: "https://op.example.com" },
				});
				t.ok((result as Record<string, unknown>).federation_entity);
				t.ok((result as Record<string, unknown>).openid_provider);
			});
			test("returns only federation_entity when empty array", (t) => {
				const result = applyAllowedEntityTypes([], {
					federation_entity: { organization_name: "Test" },
					openid_relying_party: { client_name: "RP" },
				});
				t.ok((result as Record<string, unknown>).federation_entity);
				t.equal((result as Record<string, unknown>).openid_relying_party, undefined);
			});
			test("does not mutate input metadata", (t) => {
				const metadata = {
					federation_entity: { organization_name: "Test" },
					openid_relying_party: { client_name: "RP" },
				};
				const original = { ...metadata };
				applyAllowedEntityTypes(["openid_relying_party"], metadata);
				t.deepEqual(metadata, original);
			});
			test("tolerates federation_entity when redundantly listed in constraint", (t) => {
				// Spec: federation_entity is always allowed and MUST NOT be included.
				// Redundant inclusion is treated as a no-op so a non-minimal publisher
				// does not break the chain.
				const result = applyAllowedEntityTypes(["federation_entity", "openid_provider"], {
					federation_entity: { organization_name: "Test" },
					openid_provider: { issuer: "https://op.example.com" },
					openid_relying_party: { client_name: "RP" },
				});
				t.ok((result as Record<string, unknown>).federation_entity);
				t.ok((result as Record<string, unknown>).openid_provider);
				t.equal((result as Record<string, unknown>).openid_relying_party, undefined);
			});
		});

		module("core / checkConstraints", () => {
			test("checks naming constraints on the carrying statement's subject", (t) => {
				const leaf = "https://leaf.good.example";
				const intermediate = "https://intermediate.bad.example";
				const anchor = "https://anchor.example";
				const chain = [
					makeStmt(leaf, leaf),
					makeStmt(intermediate, leaf),
					makeStmt(anchor, intermediate),
					makeStmt(anchor, anchor),
				];
				for (const naming of [
					{ permitted: [".good.example"] },
					{ excluded: ["intermediate.bad.example"] },
				]) {
					const result = checkConstraints({ naming_constraints: naming }, 2, chain);
					t.false(result.ok, JSON.stringify(naming));
					if (!result.ok) {
						t.equal(result.error.code, InternalErrorCode.ConstraintViolation);
						t.equal(
							result.error.description,
							`naming_constraints violated by entity '${intermediate}' at position 2`,
						);
					}
				}
			});
			test("keeps the naming constraint issuer outside its own restriction", (t) => {
				const leaf = "https://leaf.good.example";
				const intermediate = "https://intermediate.good.example";
				const anchor = "https://anchor.example";
				const chain = [
					makeStmt(leaf, leaf),
					makeStmt(intermediate, leaf),
					makeStmt(anchor, intermediate),
					makeStmt(anchor, anchor),
				];
				t.true(
					checkConstraints(
						{ naming_constraints: { permitted: [".good.example"], excluded: ["anchor.example"] } },
						2,
						chain,
					).ok,
				);
			});
			test("returns ok when no constraint violations", (t) => {
				const chain = [
					makeStmt("https://leaf.example.com", "https://leaf.example.com"),
					makeStmt("https://intermediate.example.com", "https://leaf.example.com", {
						constraints: {
							max_path_length: 1,
							naming_constraints: { permitted: [".example.com"] },
						},
					}),
					makeStmt("https://ta.example.com", "https://ta.example.com"),
				];
				t.true(
					isOk(checkConstraints(chain[1]!.payload.constraints as TrustChainConstraints, 1, chain)),
				);
			});
			test("returns error when max_path_length exceeded", (t) => {
				const chain = [
					makeStmt("https://leaf.example.com", "https://leaf.example.com"),
					makeStmt("https://int1.example.com", "https://leaf.example.com"),
					makeStmt("https://int2.example.com", "https://int1.example.com"),
					makeStmt("https://ta.example.com", "https://int2.example.com", {
						constraints: { max_path_length: 0 },
					}),
					makeStmt("https://ta.example.com", "https://ta.example.com"),
				];
				const result = checkConstraints(
					chain[3]!.payload.constraints as TrustChainConstraints,
					3,
					chain,
				);
				t.true(isErr(result));
				if (isErr(result)) {
					t.equal(result.error.code, "ERR_CONSTRAINT_VIOLATION");
				}
			});
			test("returns error when naming constraint violated", (t) => {
				const chain = [
					makeStmt("https://evil.other.com", "https://evil.other.com"),
					makeStmt("https://intermediate.example.com", "https://evil.other.com", {
						constraints: { naming_constraints: { permitted: [".example.com"] } },
					}),
					makeStmt("https://ta.example.com", "https://ta.example.com"),
				];
				const result = checkConstraints(
					chain[1]!.payload.constraints as TrustChainConstraints,
					1,
					chain,
				);
				t.true(isErr(result));
				if (isErr(result)) {
					t.equal(result.error.code, "ERR_CONSTRAINT_VIOLATION");
				}
			});
		});
	}
};
