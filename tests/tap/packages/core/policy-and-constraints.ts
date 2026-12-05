import type QUnit from "qunit";
import {
	InternalErrorCode,
	JwtTyp,
	PolicyOperator,
} from "../../../../packages/core/src/constants.js";
import {
	checkConstraints,
	checkNamingConstraints,
} from "../../../../packages/core/src/constraints/index.js";
import { err, ok } from "../../../../packages/core/src/errors.js";
import * as CorePublic from "../../../../packages/core/src/index.js";
import { signEntityStatement } from "../../../../packages/core/src/jose/sign.js";
import { decodeEntityStatement } from "../../../../packages/core/src/jose/verify.js";
import { applyMetadataPolicy } from "../../../../packages/core/src/metadata-policy/apply.js";
import { validateCustomOperators } from "../../../../packages/core/src/metadata-policy/custom-operators.js";
import { resolveMetadataPolicy } from "../../../../packages/core/src/metadata-policy/merge.js";
import { TrustChainConstraintsSchema } from "../../../../packages/core/src/schemas/constraints.js";
import { validateTrustChain } from "../../../../packages/core/src/trust-chain/validate.js";
import type {
	ParsedEntityStatement,
	PolicyOperatorDefinition,
} from "../../../../packages/core/src/types.js";
import { entityId } from "../../../../packages/core/src/types.js";
import { createMockFederation, LEAF_ID, OP_ID, TA_ID } from "../../fixtures/index.js";
import { MockFederationBuilder } from "../../fixtures/mock-federation.js";
import { SigningEntryFixture, testEngine } from "../../fixtures/software-crypto.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;
	module("core / policy dictionaries and custom constraints", () => {
		const statement = (policy: unknown) =>
			({ payload: { metadata_policy: policy } }) as unknown as ParsedEntityStatement;
		const extension = (name = "custom"): PolicyOperatorDefinition => ({
			name,
			order: 4.5,
			action: "check",
			apply: (value) => ({ ok: true, value }),
			merge: (value) => ({ ok: true, value }),
			canCombineWith: () => true,
		});
		async function chainWith(extra: Record<string, unknown> = {}) {
			const f = await createMockFederation();
			const original = decodeEntityStatement(f.taSubStatementForLeaf);
			if (!original.ok) throw new Error("fixture decode failed");
			const ss = await signEntityStatement(
				{ ...original.value.payload, ...extra },
				new SigningEntryFixture(f.taSigningKey),
				{ typ: JwtTyp.EntityStatement },
			);
			return { f, chain: [f.leafEcJwt, ss, f.taEcJwt] };
		}
		test("JSON member names never mutate prototypes at any policy level", (t) => {
			const prototype = Object.getOwnPropertyDescriptors(Object.prototype);
			for (const name of ["__proto__", "constructor", "toString", "hasOwnProperty"]) {
				for (const raw of [
					{ [name]: { section6Probe: { default: "injected" } } },
					{ openid_relying_party: { [name]: { default: "injected" } } },
					{ openid_relying_party: { client_name: { [name]: true } } },
				]) {
					const policy = JSON.parse(JSON.stringify(raw));
					const saved = structuredClone(policy);
					const resolved = resolveMetadataPolicy([statement(policy)]);
					t.true(resolved.ok, name);
					if (resolved.ok) {
						const metadata = Object.fromEntries(Object.keys(raw).map((type) => [type, {}]));
						t.true(applyMetadataPolicy(metadata, resolved.value).ok, name);
						t.equal(
							JSON.stringify(JSON.parse(JSON.stringify(resolved.value))),
							JSON.stringify(resolved.value),
						);
					}
					t.equal(JSON.stringify(policy), JSON.stringify(saved));
					t.deepEqual(Object.getOwnPropertyNames(Object.prototype), Object.keys(prototype));
					for (const [key, saved] of Object.entries(prototype)) {
						const current = Object.getOwnPropertyDescriptor(Object.prototype, key);
						for (const attribute of [
							"value",
							"get",
							"set",
							"writable",
							"enumerable",
							"configurable",
						] as const)
							t.strictEqual(current?.[attribute], saved[attribute], `${key}.${attribute}`);
					}
				}
			}
		});
		test("signed chains distinguish own registered operators from inherited properties", async (t) => {
			for (const name of ["__proto__", "constructor", "toString", "hasOwnProperty", "unknown"]) {
				const { f, chain } = await chainWith({ metadata_policy_crit: [name] });
				t.false(
					(await validateTrustChain(chain, f.trustAnchors, { engine: testEngine })).valid,
					name,
				);
				t.true(
					(
						await validateTrustChain(chain, f.trustAnchors, {
							engine: testEngine,
							customPolicyOperators: [extension(name)],
						})
					).valid,
					name,
				);
				const ignored = await chainWith({
					metadata_policy: { openid_relying_party: { client_name: { [name]: true } } },
				});
				t.true(
					(await validateTrustChain(ignored.chain, ignored.f.trustAnchors, { engine: testEngine }))
						.valid,
					name,
				);
			}
			const { f, chain } = await chainWith({
				metadata_policy: JSON.parse('{"__proto__":{"section6Probe":{"default":"injected"}}}'),
			});
			t.true((await validateTrustChain(chain, f.trustAnchors, { engine: testEngine })).valid);
			t.false(Object.hasOwn(Object.prototype, "section6Probe"));
		});
		test("publication validates declarations without requiring complete metadata or extension support", (t) => {
			for (const bad of [
				null,
				[],
				42,
				{ x: { p: 42 } },
				{ x: { p: { one_of: ["a"], subset_of: ["a"] } } },
				{ x: { p: { essential: "yes" } } },
			])
				t.false(CorePublic.validateMetadataPolicy(bad).ok);
			t.true(
				CorePublic.validateMetadataPolicy({ x: { p: { essential: true, custom: "extension" } } })
					.ok,
			);
			const badClaims: Record<string, unknown>[] = [
				...[
					"authority_hints",
					"trust_anchor_hints",
					"trust_marks",
					"trust_mark_issuers",
					"trust_mark_owners",
					"aud",
					"trust_anchor",
				].map((name) => ({ [name]: [] })),
				{ crit: [] },
				{ crit: "x" },
				{ crit: [42] },
				{ crit: ["iss"] },
				{ crit: ["x"] },
				{ crit: ["x", "x"], x: true },
				{ metadata_policy_crit: [] },
				{ metadata_policy_crit: [42] },
				{ metadata_policy_crit: ["x", "x"] },
				...Object.values(PolicyOperator).map((name) => ({ metadata_policy_crit: [name] })),
				{ metadata_policy: null },
				{ metadata_policy: [] },
				{ metadata_policy: "x" },
			];
			for (const claims of badClaims)
				t.false(
					CorePublic.validateSubordinateStatementPublicationClaims(claims).ok,
					JSON.stringify(claims),
				);
			t.true(
				CorePublic.validateSubordinateStatementPublicationClaims({
					crit: ["x"],
					x: true,
					metadata_policy_crit: ["extension"],
				}).ok,
			);
		});
		test("custom operator definitions and every callback fail as results", async (t) => {
			for (const patch of [
				{ order: NaN },
				{ order: Infinity },
				{ action: "unknown" },
				{ merge: null },
				{ apply: null },
				{ canCombineWith: null },
			])
				t.false(
					validateCustomOperators([
						{ ...extension(), ...patch } as unknown as PolicyOperatorDefinition,
					]).ok,
				);
			for (const bad of [
				() => {
					throw Error("callback");
				},
				() => undefined,
				() => ({ ok: true }),
				() => Promise.reject(Error("async")),
			]) {
				const op = { ...extension(), apply: bad } as unknown as PolicyOperatorDefinition;
				t.false(
					applyMetadataPolicy(
						{ openid_relying_party: { client_name: "Acme" } },
						{ openid_relying_party: { client_name: { custom: true } } },
						undefined,
						{ customOperators: [op] },
					).ok,
				);
				t.false(
					resolveMetadataPolicy(
						[statement({ x: { p: { custom: true } } }), statement({ x: { p: { custom: true } } })],
						{
							customOperators: [
								{ ...extension(), merge: bad } as unknown as PolicyOperatorDefinition,
							],
						},
					).ok,
				);
				t.false(
					resolveMetadataPolicy([statement({ x: { p: { custom: true, essential: true } } })], {
						customOperators: [
							{ ...extension(), canCombineWith: bad } as unknown as PolicyOperatorDefinition,
						],
					}).ok,
				);
			}
			await Promise.resolve();
		});
		test("DNS constraints validate domain syntax and compare case-insensitively", async (t) => {
			for (const pattern of [
				"https://example.com",
				"example.com/path",
				"example.com:443",
				".",
				"a b.example",
				"*.example",
				"?",
				"127.0.0.1",
				"[::1]",
				"-host.example",
				"host-.example",
				`${"a".repeat(64)}.example`,
			])
				t.false(
					TrustChainConstraintsSchema.safeParse({ naming_constraints: { excluded: [pattern] } })
						.success,
					pattern,
				);
			for (const pattern of [".EXAMPLE.COM", "host.example.com.", "xn--bcher-kva.example"])
				t.true(
					TrustChainConstraintsSchema.safeParse({ naming_constraints: { permitted: [pattern] } })
						.success,
					pattern,
				);
			t.true(
				checkNamingConstraints({ permitted: [".EXAMPLE.COM."] }, entityId("https://a.example.com")),
			);
			t.false(
				checkNamingConstraints({ permitted: [".example.com"] }, entityId("https://example.com")),
			);
			t.false(
				checkNamingConstraints({ permitted: ["example.com"] }, entityId("https://badexample.com")),
			);
			t.false(
				checkNamingConstraints(
					{ permitted: [".EXAMPLE.COM"], excluded: ["A.example.COM"] },
					entityId("https://a.example.com"),
				),
			);
			const { f, chain } = await chainWith({
				constraints: { naming_constraints: { excluded: [".EXAMPLE.COM"] } },
			});
			t.false((await validateTrustChain(chain, f.trustAnchors, { engine: testEngine })).valid);
		});
		test("custom constraints receive frozen authenticated context for either chain ending", async (t) => {
			const { f, chain } = await chainWith({
				constraints: { allowed_trust_anchors: [TA_ID], unknown: "ignored" },
			});
			let calls = 0;
			const check: CorePublic.ConstraintCheckDefinition = {
				name: "allowed_trust_anchors",
				check(value, context) {
					calls++;
					t.equal(context.issuerId, TA_ID);
					t.equal(context.subjectId, LEAF_ID);
					t.equal(context.trustChainSubjectId, LEAF_ID);
					t.equal(context.trustAnchorId, TA_ID);
					t.equal(context.position, 1);
					t.true(Object.isFrozen(context.statements[0]?.payload));
					t.true(Object.isFrozen(value));
					return Array.isArray(value) && value.includes(context.trustAnchorId)
						? ok(undefined)
						: err({
								code: InternalErrorCode.ConstraintViolation,
								description: "anchor not allowed",
							});
				},
			};
			for (const candidate of [chain, chain.slice(0, -1)])
				t.true(
					(
						await validateTrustChain(candidate, f.trustAnchors, {
							engine: testEngine,
							customConstraintChecks: [check],
						})
					).valid,
				);
			t.equal(calls, 2);
			t.true((await validateTrustChain(chain, f.trustAnchors, { engine: testEngine })).valid);
			const absent = await chainWith();
			t.true(
				(
					await validateTrustChain(absent.chain, absent.f.trustAnchors, {
						engine: testEngine,
						customConstraintChecks: [check],
					})
				).valid,
			);
			t.equal(calls, 2);
			const invalid = [chain[0]!, chain[0]!, chain[2]!];
			t.false(
				(
					await validateTrustChain(invalid, f.trustAnchors, {
						engine: testEngine,
						customConstraintChecks: [check],
					})
				).valid,
			);
			t.equal(calls, 2);
		});
		test("custom checker failures and invalid registrations reject without escaping", async (t) => {
			const { f, chain } = await chainWith({ constraints: { custom: { nested: true } } });
			for (const bad of [
				() => err({ code: InternalErrorCode.ConstraintViolation, description: "denied" }),
				() => {
					throw Error("bad");
				},
				() => undefined,
				() => ({ ok: true }),
				() => ({ ok: false, error: {} }),
				() => Promise.reject(Error("async")),
				(_v: unknown, ctx: { statements: { payload: { sub: string } }[] }) => {
					(ctx.statements[0] as { payload: { sub: string } }).payload.sub =
						"https://changed.example";
					return ok(undefined);
				},
			]) {
				const checked = await validateTrustChain(chain, f.trustAnchors, {
					engine: testEngine,
					customConstraintChecks: [
						{ name: "custom", check: bad } as unknown as CorePublic.ConstraintCheckDefinition,
					],
				});
				t.false(checked.valid);
			}
			for (const checks of [
				[{ name: "max_path_length", check: () => ok(undefined) }],
				[{ name: "allowed_entity_types", check: () => ok(undefined) }],
				[{ name: "naming_constraints", check: () => ok(undefined) }],
				[
					{ name: "x", check: () => ok(undefined) },
					{ name: "x", check: () => ok(undefined) },
				],
				[{ name: "x", check: null }],
			])
				t.false(
					(
						await validateTrustChain(chain, f.trustAnchors, {
							engine: testEngine,
							customConstraintChecks: checks as unknown as CorePublic.ConstraintCheckDefinition[],
						})
					).valid,
				);
			t.true((await validateTrustChain(chain, f.trustAnchors, { engine: testEngine })).valid);
			await Promise.resolve();
		});
		test("constraint registrations are snapshotted and rechecked at completion", async (t) => {
			const { f, chain } = await chainWith({ constraints: { custom: true } });
			let calls = 0;
			const checks: CorePublic.ConstraintCheckDefinition[] = [
				{
					name: "custom",
					check() {
						calls++;
						return ok(undefined);
					},
				},
			];
			const prepared = await CorePublic.prepareTrustChainValidation(chain, f.trustAnchors, {
				engine: testEngine,
				deferredClaims: [],
				customConstraintChecks: checks,
			});
			t.true(prepared.ok);
			checks[0] = {
				name: "custom",
				check: () => err({ code: InternalErrorCode.ConstraintViolation, description: "changed" }),
			};
			if (prepared.ok) t.true((await CorePublic.completeTrustChainValidation(prepared.value)).ok);
			t.equal(calls, 2);
		});
		test("every carrying subordinate statement is checked in leaf-first order", async (t) => {
			const builder = new MockFederationBuilder();
			await builder.addTrustAnchor(TA_ID);
			await builder.addIntermediate(OP_ID, TA_ID, { constraints: { custom: { level: "upper" } } });
			await builder.addLeaf(LEAF_ID, OP_ID, { metadata: { openid_relying_party: {} } });
			const f = builder.build();
			const leaf = f.entities.get(LEAF_ID)!;
			const middle = f.entities.get(OP_ID)!;
			const anchor = f.entities.get(TA_ID)!;
			const decoded = decodeEntityStatement(leaf.ssJwt!);
			if (!decoded.ok) throw Error("fixture");
			const lower = await signEntityStatement(
				{ ...decoded.value.payload, constraints: { custom: { level: "lower" } } },
				new SigningEntryFixture(middle.privateKey),
				{ typ: JwtTyp.EntityStatement },
			);
			const chain = [leaf.ecJwt, lower, middle.ssJwt!, anchor.ecJwt];
			const seen: unknown[] = [];
			const checks: CorePublic.ConstraintCheckDefinition[] = [
				{
					name: "custom",
					check(value, context) {
						seen.push([value, context.position, context.issuerId, context.subjectId]);
						return ok(undefined);
					},
				},
			];
			t.true(
				(
					await validateTrustChain(chain, f.trustAnchors, {
						engine: testEngine,
						httpClient: f.httpClient,
						customConstraintChecks: checks,
					})
				).valid,
			);
			t.deepEqual(seen, [
				[{ level: "lower" }, 1, OP_ID, LEAF_ID],
				[{ level: "upper" }, 2, TA_ID, OP_ID],
			]);
		});

		test("deferred extension parameters use own metadata and policy members", async (t) => {
			for (const parameter of [
				"deferred_parameter",
				"constructor",
				"toString",
				"__proto__",
				"hasOwnProperty",
			]) {
				const { f, chain } = await chainWith({
					metadata_policy: { openid_relying_party: { [parameter]: { essential: true } } },
				});
				const claim = { entityType: "openid_relying_party", parameter };
				const prepared = await CorePublic.prepareTrustChainValidation(chain, f.trustAnchors, {
					engine: testEngine,
					deferredClaims: [claim],
				});
				t.true(prepared.ok, parameter);
				if (prepared.ok) {
					t.deepEqual(prepared.value.pendingClaims, [claim], parameter);
					t.false((await CorePublic.completeTrustChainValidation(prepared.value)).ok, parameter);
					const context = { openid_relying_party: { [parameter]: "context value" } };
					const saved = JSON.stringify(context);
					const completed = await CorePublic.completeTrustChainValidation(prepared.value, context);
					t.true(completed.ok, parameter);
					if (completed.ok) {
						const metadata = completed.value.resolvedMetadata.openid_relying_party;
						t.true(!!metadata && Object.hasOwn(metadata, parameter), parameter);
						t.equal(metadata?.[parameter], "context value", parameter);
						t.strictEqual(Object.getPrototypeOf(metadata), Object.prototype, parameter);
					}
					t.equal(JSON.stringify(context), saved, "completion preserves its input");
				}

				const unrelated = await chainWith({
					metadata_policy: { openid_relying_party: { other_parameter: { default: "kept" } } },
				});
				const withoutPolicy = await CorePublic.prepareTrustChainValidation(
					unrelated.chain,
					unrelated.f.trustAnchors,
					{ engine: testEngine, deferredClaims: [claim] },
				);
				t.true(withoutPolicy.ok, parameter);
				if (withoutPolicy.ok) {
					t.deepEqual(withoutPolicy.value.pendingClaims, [], parameter);
					t.true(
						(await CorePublic.completeTrustChainValidation(withoutPolicy.value)).ok,
						parameter,
					);
					t.false(
						(
							await CorePublic.completeTrustChainValidation(withoutPolicy.value, {
								openid_relying_party: { [parameter]: "unreserved value" },
							})
						).ok,
						parameter,
					);
				}
			}
		});
		test("published extension parameters cannot be replaced through deferred completion", async (t) => {
			for (const parameter of [
				"deferred_parameter",
				"constructor",
				"toString",
				"__proto__",
				"hasOwnProperty",
			]) {
				for (const source of ["leaf", "superior"]) {
					const { f, chain } = await chainWith({
						metadata_policy: { openid_relying_party: { [parameter]: { essential: true } } },
						...(source === "superior"
							? { metadata: { openid_relying_party: { [parameter]: "published value" } } }
							: {}),
					});
					if (source === "leaf") {
						const decoded = decodeEntityStatement(chain[0] as string);
						if (!decoded.ok) throw new Error("fixture decode failed");
						chain[0] = await signEntityStatement(
							{
								...decoded.value.payload,
								metadata: { openid_relying_party: { [parameter]: "published value" } },
							},
							new SigningEntryFixture(f.leafSigningKey),
							{ typ: JwtTyp.EntityStatement },
						);
					}
					const prepared = await CorePublic.prepareTrustChainValidation(chain, f.trustAnchors, {
						engine: testEngine,
						deferredClaims: [{ entityType: "openid_relying_party", parameter }],
					});
					t.true(prepared.ok, `${source}: ${parameter}`);
					if (!prepared.ok) continue;
					t.deepEqual(prepared.value.pendingClaims, [], parameter);
					const completed = await CorePublic.completeTrustChainValidation(prepared.value);
					t.true(completed.ok, parameter);
					if (completed.ok)
						t.equal(
							completed.value.resolvedMetadata.openid_relying_party?.[parameter],
							"published value",
							parameter,
						);
					t.false(
						(
							await CorePublic.completeTrustChainValidation(prepared.value, {
								openid_relying_party: { [parameter]: "replacement" },
							})
						).ok,
						parameter,
					);
				}
			}
		});
		test("standalone constraint checks preserve unknown names and support registered names", (t) => {
			const chain = [
				{ payload: { iss: LEAF_ID, sub: LEAF_ID } },
				{ payload: { iss: TA_ID, sub: LEAF_ID } },
			] as unknown as ParsedEntityStatement[];
			for (const name of ["__proto__", "constructor", "toString", "custom"]) {
				const constraints = { [name]: true };
				t.true(checkConstraints(constraints, 1, chain).ok);
				t.false(
					checkConstraints(constraints, 1, chain, [
						{
							name,
							check: () =>
								err({ code: InternalErrorCode.ConstraintViolation, description: "denied" }),
						},
					]).ok,
				);
			}
		});
	});
};
