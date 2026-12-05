import type QUnit from "qunit";
import { PolicyOperator } from "../../../../packages/core/src/constants.js";
import { validateCustomOperators } from "../../../../packages/core/src/metadata-policy/custom-operators.js";
import { operators } from "../../../../packages/core/src/metadata-policy/operators.js";
import type { PolicyOperatorDefinition } from "../../../../packages/core/src/types.js";

export default (QUnit: QUnit) => {
	const { module, test } = QUnit;

	// ── metadata-policy/operators ─────────────────────────────────────
	{
		function getOp(name: string): PolicyOperatorDefinition {
			const op = operators[name];
			if (!op) throw new Error(`Operator '${name}' not found`);
			return op;
		}

		function operatorConfigValue(operator: PolicyOperator): unknown {
			switch (operator) {
				case PolicyOperator.Add:
				case PolicyOperator.OneOf:
				case PolicyOperator.SubsetOf:
				case PolicyOperator.SupersetOf:
					return ["x"];
				case PolicyOperator.Essential:
					return true;
				case PolicyOperator.Value:
				case PolicyOperator.Default:
					return "x";
			}
		}

		module("core / operators registry", () => {
			test("has all 7 operators", (t) => {
				t.equal(Object.keys(operators).length, 7);
				for (const op of Object.values(PolicyOperator)) {
					t.ok(operators[op as string]);
				}
			});
			test("operators are in correct order", (t) => {
				t.equal(operators[PolicyOperator.Value]?.order, 1);
				t.equal(operators[PolicyOperator.Add]?.order, 2);
				t.equal(operators[PolicyOperator.Default]?.order, 3);
				t.equal(operators[PolicyOperator.OneOf]?.order, 4);
				t.equal(operators[PolicyOperator.SubsetOf]?.order, 5);
				t.equal(operators[PolicyOperator.SupersetOf]?.order, 6);
				t.equal(operators[PolicyOperator.Essential]?.order, 7);
			});
		});

		module("core / validateCustomOperators", () => {
			function customOp(
				name: string,
				order: number,
				action: "check" | "modify" | "both",
			): PolicyOperatorDefinition {
				return {
					name,
					order,
					action,
					apply: (_p, _o) => ({ ok: true, value: undefined }),
					merge: (a, _b) => ({ ok: true, value: a }),
					canCombineWith: () => true,
				};
			}

			test("accepts a valid custom operator set", (t) => {
				const result = validateCustomOperators([
					customOp("regex", 4, "check"),
					customOp("transform", 2, "modify"),
				]);
				t.true(result.ok);
			});

			test("accepts an empty set", (t) => {
				const result = validateCustomOperators([]);
				t.true(result.ok);
			});

			test("rejects a custom operator named after a standard operator", (t) => {
				const result = validateCustomOperators([customOp("value", 4, "check")]);
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("conflicts with a standard operator"));
			});

			test("rejects a duplicate name within the supplied set", (t) => {
				const result = validateCustomOperators([
					customOp("regex", 4, "check"),
					customOp("regex", 5, "check"),
				]);
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("Duplicate"));
			});

			test("rejects modify-action operator with order <= 1", (t) => {
				const result = validateCustomOperators([customOp("transform", 1, "modify")]);
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("order > 1"));
			});

			test("rejects check-action operator with order >= 7", (t) => {
				const result = validateCustomOperators([customOp("regex", 7, "check")]);
				t.false(result.ok);
				if (result.ok) return;
				t.ok(result.error.description.includes("order < 7"));
			});

			test("rejects 'both'-action operator with order outside (1,7)", (t) => {
				const lo = validateCustomOperators([customOp("ranged", 1, "both")]);
				const hi = validateCustomOperators([customOp("ranged", 7, "both")]);
				t.false(lo.ok);
				t.false(hi.ok);
			});
		});

		module("core / value operator", () => {
			test("apply: returns the operator value when param is present", (t) => {
				t.deepEqual(getOp(PolicyOperator.Value).apply("existing", "forced"), {
					ok: true,
					value: "forced",
				});
			});
			test("apply: returns removed when operator value is null", (t) => {
				t.deepEqual(getOp(PolicyOperator.Value).apply("existing", null), {
					ok: true,
					value: null,
					removed: true,
				});
			});
			test("apply: sets value even when param is absent", (t) => {
				t.deepEqual(getOp(PolicyOperator.Value).apply(undefined, "forced"), {
					ok: true,
					value: "forced",
				});
			});
			test("apply: removes when param is absent and value is null", (t) => {
				t.deepEqual(getOp(PolicyOperator.Value).apply(undefined, null), {
					ok: true,
					value: null,
					removed: true,
				});
			});
			test("merge: succeeds when values are equal", (t) => {
				t.deepEqual(getOp(PolicyOperator.Value).merge("same", "same"), { ok: true, value: "same" });
			});
			test("merge: succeeds when arrays are equal", (t) => {
				t.deepEqual(getOp(PolicyOperator.Value).merge(["a", "b"], ["a", "b"]), {
					ok: true,
					value: ["a", "b"],
				});
			});
			test("merge: fails when values differ", (t) => {
				t.false(getOp(PolicyOperator.Value).merge("one", "two").ok);
			});
		});

		module("core / add operator", () => {
			test("apply: sets value when param is absent", (t) => {
				t.deepEqual(getOp(PolicyOperator.Add).apply(undefined, ["x", "y"]), {
					ok: true,
					value: ["x", "y"],
				});
			});
			test("apply: unions with existing array without duplicates", (t) => {
				t.deepEqual(getOp(PolicyOperator.Add).apply(["a", "b"], ["b", "c"]), {
					ok: true,
					value: ["a", "b", "c"],
				});
			});
			test("apply: unions with existing when param already has all values", (t) => {
				t.deepEqual(getOp(PolicyOperator.Add).apply(["a", "b"], ["a"]), {
					ok: true,
					value: ["a", "b"],
				});
			});
			test("merge: returns union of arrays", (t) => {
				t.deepEqual(getOp(PolicyOperator.Add).merge(["a"], ["b"]), { ok: true, value: ["a", "b"] });
			});
			test("merge: deduplicates", (t) => {
				t.deepEqual(getOp(PolicyOperator.Add).merge(["a", "b"], ["b", "c"]), {
					ok: true,
					value: ["a", "b", "c"],
				});
			});
		});

		module("core / default operator", () => {
			test("apply: sets value when param is absent", (t) => {
				t.deepEqual(getOp(PolicyOperator.Default).apply(undefined, "fallback"), {
					ok: true,
					value: "fallback",
				});
			});
			test("apply: keeps existing value when param is present", (t) => {
				t.deepEqual(getOp(PolicyOperator.Default).apply("existing", "fallback"), {
					ok: true,
					value: "existing",
				});
			});
			test("merge: succeeds when values are equal", (t) => {
				t.deepEqual(getOp(PolicyOperator.Default).merge("same", "same"), {
					ok: true,
					value: "same",
				});
			});
			test("merge: fails when values differ", (t) => {
				t.false(getOp(PolicyOperator.Default).merge("a", "b").ok);
			});
		});

		module("core / one_of operator", () => {
			test("apply: passes when value is in allowed set", (t) => {
				t.deepEqual(getOp(PolicyOperator.OneOf).apply("a", ["a", "b", "c"]), {
					ok: true,
					value: "a",
				});
			});
			test("apply: fails when value is not in allowed set", (t) => {
				t.false(getOp(PolicyOperator.OneOf).apply("z", ["a", "b", "c"]).ok);
			});
			test("apply: passes when param is absent", (t) => {
				t.deepEqual(getOp(PolicyOperator.OneOf).apply(undefined, ["a", "b"]), {
					ok: true,
					value: undefined,
				});
			});
			test("merge: returns intersection", (t) => {
				t.deepEqual(getOp(PolicyOperator.OneOf).merge(["a", "b", "c"], ["b", "c", "d"]), {
					ok: true,
					value: ["b", "c"],
				});
			});
			test("merge: fails when intersection is empty", (t) => {
				t.false(getOp(PolicyOperator.OneOf).merge(["a", "b"], ["c", "d"]).ok);
			});
		});

		module("core / subset_of operator", () => {
			test("apply: intersects param with allowed set", (t) => {
				t.deepEqual(getOp(PolicyOperator.SubsetOf).apply(["a", "b", "c"], ["b", "c", "d"]), {
					ok: true,
					value: ["b", "c"],
				});
			});
			test("apply: passes when param is absent", (t) => {
				t.deepEqual(getOp(PolicyOperator.SubsetOf).apply(undefined, ["a", "b"]), {
					ok: true,
					value: undefined,
				});
			});
			test("apply: returns empty array when no overlap", (t) => {
				t.deepEqual(getOp(PolicyOperator.SubsetOf).apply(["x"], ["a", "b"]), {
					ok: true,
					value: [],
				});
			});
			test("merge: returns intersection of ceilings", (t) => {
				t.deepEqual(getOp(PolicyOperator.SubsetOf).merge(["a", "b", "c"], ["b", "c", "d"]), {
					ok: true,
					value: ["b", "c"],
				});
			});
			test("merge: allows empty intersection (restrictive)", (t) => {
				t.deepEqual(getOp(PolicyOperator.SubsetOf).merge(["a"], ["b"]), { ok: true, value: [] });
			});
		});

		module("core / superset_of operator", () => {
			test("apply: passes when param contains all required values", (t) => {
				t.deepEqual(getOp(PolicyOperator.SupersetOf).apply(["a", "b", "c"], ["a", "b"]), {
					ok: true,
					value: ["a", "b", "c"],
				});
			});
			test("apply: fails when param is missing required values", (t) => {
				t.false(getOp(PolicyOperator.SupersetOf).apply(["a"], ["a", "b"]).ok);
			});
			test("apply: passes when param is absent", (t) => {
				t.deepEqual(getOp(PolicyOperator.SupersetOf).apply(undefined, ["a"]), {
					ok: true,
					value: undefined,
				});
			});
			test("merge: returns union of floors", (t) => {
				t.deepEqual(getOp(PolicyOperator.SupersetOf).merge(["a", "b"], ["b", "c"]), {
					ok: true,
					value: ["a", "b", "c"],
				});
			});
		});

		module("core / essential operator", () => {
			test("apply: fails when essential=true and value is absent", (t) => {
				t.false(getOp(PolicyOperator.Essential).apply(undefined, true).ok);
			});
			test("apply: passes when essential=true and value is present", (t) => {
				t.deepEqual(getOp(PolicyOperator.Essential).apply("exists", true), {
					ok: true,
					value: "exists",
				});
			});
			test("apply: passes when essential=false and value is absent", (t) => {
				t.deepEqual(getOp(PolicyOperator.Essential).apply(undefined, false), {
					ok: true,
					value: undefined,
				});
			});
			test("merge: returns logical OR (true wins)", (t) => {
				t.deepEqual(getOp(PolicyOperator.Essential).merge(false, true), { ok: true, value: true });
				t.deepEqual(getOp(PolicyOperator.Essential).merge(true, false), { ok: true, value: true });
				t.deepEqual(getOp(PolicyOperator.Essential).merge(true, true), { ok: true, value: true });
				t.deepEqual(getOp(PolicyOperator.Essential).merge(false, false), {
					ok: true,
					value: false,
				});
			});
		});

		module("core / canCombineWith — always allowed (Y) combinations", () => {
			const ops2 = [
				PolicyOperator.Value,
				PolicyOperator.Add,
				PolicyOperator.Default,
				PolicyOperator.OneOf,
				PolicyOperator.SubsetOf,
				PolicyOperator.SupersetOf,
				PolicyOperator.Essential,
			] as const;
			const matrix: Record<string, Record<string, string>> = {
				value: {
					value: "-",
					add: "C",
					default: "C",
					one_of: "C",
					subset_of: "C",
					superset_of: "C",
					essential: "C*",
				},
				add: {
					value: "C",
					add: "-",
					default: "Y",
					one_of: "-",
					subset_of: "C",
					superset_of: "Y",
					essential: "Y",
				},
				default: {
					value: "C",
					add: "Y",
					default: "-",
					one_of: "Y",
					subset_of: "Y",
					superset_of: "Y",
					essential: "Y",
				},
				one_of: {
					value: "C",
					add: "-",
					default: "Y",
					one_of: "-",
					subset_of: "-",
					superset_of: "-",
					essential: "Y",
				},
				subset_of: {
					value: "C",
					add: "C",
					default: "Y",
					one_of: "-",
					subset_of: "-",
					superset_of: "C",
					essential: "Y",
				},
				superset_of: {
					value: "C",
					add: "Y",
					default: "Y",
					one_of: "-",
					subset_of: "C",
					superset_of: "-",
					essential: "Y",
				},
				essential: {
					value: "C*",
					add: "Y",
					default: "Y",
					one_of: "Y",
					subset_of: "Y",
					superset_of: "Y",
					essential: "-",
				},
			};
			for (const a of ops2) {
				for (const b of ops2) {
					if (matrix[a]?.[b] === "Y") {
						test(`${a} + ${b} is always allowed`, (t) => {
							const thisVal = operatorConfigValue(a);
							const otherVal = operatorConfigValue(b);
							t.true(getOp(a).canCombineWith(b, thisVal, otherVal));
						});
					}
				}
			}
		});

		module("core / canCombineWith — never allowed (-) combinations", () => {
			const ops3 = [
				PolicyOperator.Value,
				PolicyOperator.Add,
				PolicyOperator.Default,
				PolicyOperator.OneOf,
				PolicyOperator.SubsetOf,
				PolicyOperator.SupersetOf,
				PolicyOperator.Essential,
			] as const;
			const neverMatrix: Record<string, Record<string, string>> = {
				value: {
					value: "-",
					add: "C",
					default: "C",
					one_of: "C",
					subset_of: "C",
					superset_of: "C",
					essential: "C*",
				},
				add: {
					value: "C",
					add: "-",
					default: "Y",
					one_of: "-",
					subset_of: "C",
					superset_of: "Y",
					essential: "Y",
				},
				default: {
					value: "C",
					add: "Y",
					default: "-",
					one_of: "Y",
					subset_of: "Y",
					superset_of: "Y",
					essential: "Y",
				},
				one_of: {
					value: "C",
					add: "-",
					default: "Y",
					one_of: "-",
					subset_of: "-",
					superset_of: "-",
					essential: "Y",
				},
				subset_of: {
					value: "C",
					add: "C",
					default: "Y",
					one_of: "-",
					subset_of: "-",
					superset_of: "C",
					essential: "Y",
				},
				superset_of: {
					value: "C",
					add: "Y",
					default: "Y",
					one_of: "-",
					subset_of: "C",
					superset_of: "-",
					essential: "Y",
				},
				essential: {
					value: "C*",
					add: "Y",
					default: "Y",
					one_of: "Y",
					subset_of: "Y",
					superset_of: "Y",
					essential: "-",
				},
			};
			for (const a of ops3) {
				for (const b of ops3) {
					if (neverMatrix[a]?.[b] === "-") {
						test(`${a} + ${b} is never allowed`, (t) => {
							const thisVal = operatorConfigValue(a);
							const otherVal = operatorConfigValue(b);
							t.false(getOp(a).canCombineWith(b, thisVal, otherVal));
						});
					}
				}
			}
		});

		module("core / canCombineWith — conditional (C) combinations", () => {
			test("value + add: allowed when add subset of value array", (t) => {
				t.true(operators.value?.canCombineWith("add", ["a", "b"], ["a"]));
			});
			test("value + add: rejected when add not subset of value", (t) => {
				t.false(operators.value?.canCombineWith("add", ["a"], ["b"]));
			});
			test("add + value: allowed when add subset of value array", (t) => {
				t.true(operators.add?.canCombineWith("value", ["a"], ["a", "b"]));
			});
			test("value + default: allowed when equal", (t) => {
				t.true(operators.value?.canCombineWith("default", "x", "x"));
			});
			test("value + default: accepts unequal non-null values in both directions", (t) => {
				for (const [value, fallback] of [
					["x", "y"],
					["", "fallback"],
					[0, 1],
					[false, true],
					[["a"], ["b"]],
				]) {
					t.true(operators.value?.canCombineWith("default", value, fallback));
					t.true(operators.default?.canCombineWith("value", fallback, value));
				}
			});
			test("value + default: rejected when value is null", (t) => {
				t.false(operators.value?.canCombineWith("default", null, "fallback"));
				t.false(operators.default?.canCombineWith("value", "fallback", null));
			});
			test("value + one_of: allowed when value in one_of set", (t) => {
				t.true(operators.value?.canCombineWith("one_of", "a", ["a", "b"]));
			});
			test("value + one_of: rejected when value not in one_of set", (t) => {
				t.false(operators.value?.canCombineWith("one_of", "c", ["a", "b"]));
			});
			test("value + subset_of: allowed when value array subset of subset_of", (t) => {
				t.true(operators.value?.canCombineWith("subset_of", ["a", "b"], ["a", "b", "c"]));
			});
			test("value + subset_of: rejected when value not subset", (t) => {
				t.false(operators.value?.canCombineWith("subset_of", ["a", "d"], ["a", "b", "c"]));
			});
			test("value + subset_of: rejected when value is scalar", (t) => {
				t.false(operators.value?.canCombineWith("subset_of", "a", ["a", "b"]));
			});
			test("value + subset_of: rejected when scalar value is not in subset_of", (t) => {
				t.false(operators.value?.canCombineWith("subset_of", "z", ["a", "b"]));
			});
			test("value + superset_of: allowed when value superset", (t) => {
				t.true(operators.value?.canCombineWith("superset_of", ["a", "b", "c"], ["a", "b"]));
			});
			test("value + superset_of: rejected when value not superset", (t) => {
				t.false(operators.value?.canCombineWith("superset_of", ["a"], ["a", "b"]));
			});
			test("add + subset_of: allowed when add subset of ceiling", (t) => {
				t.true(operators.add?.canCombineWith("subset_of", ["a"], ["a", "b", "c"]));
			});
			test("add + subset_of: rejected when add exceeds ceiling", (t) => {
				t.false(operators.add?.canCombineWith("subset_of", ["a", "d"], ["a", "b"]));
			});
			test("subset_of + add: allowed when add subset of ceiling", (t) => {
				t.true(operators.subset_of?.canCombineWith("add", ["a", "b", "c"], ["a"]));
			});
			test("subset_of + superset_of: allowed when floor ⊆ ceiling", (t) => {
				t.true(operators.subset_of?.canCombineWith("superset_of", ["a", "b", "c"], ["a", "b"]));
			});
			test("subset_of + superset_of: rejected when floor ⊄ ceiling", (t) => {
				t.false(operators.subset_of?.canCombineWith("superset_of", ["a", "b"], ["a", "b", "c"]));
			});
			test("superset_of + subset_of: allowed when floor ⊆ ceiling", (t) => {
				t.true(operators.superset_of?.canCombineWith("subset_of", ["a", "b"], ["a", "b", "c"]));
			});
		});

		module("core / canCombineWith — special conditional (C*) combinations", () => {
			test("value + essential: allowed normally", (t) => {
				t.true(operators.value?.canCombineWith("essential", "x", true));
			});
			test("value + essential: rejected when value=null AND essential=true", (t) => {
				t.false(operators.value?.canCombineWith("essential", null, true));
			});
			test("value + essential: allowed when value=null AND essential=false", (t) => {
				t.true(operators.value?.canCombineWith("essential", null, false));
			});
			test("essential + value: rejected when value=null AND essential=true", (t) => {
				t.false(operators.essential?.canCombineWith("value", true, null));
			});
			test("essential + value: allowed when essential=false AND value=null", (t) => {
				t.true(operators.essential?.canCombineWith("value", false, null));
			});
		});

		module("core / operator non-array robustness", () => {
			const scalarCases: Array<{ name: string; result: () => { ok: boolean } }> = [
				{
					name: "add rejects scalar metadata value",
					result: () => getOp(PolicyOperator.Add).apply("existing", ["new1", "new2"]),
				},
				{
					name: "add rejects scalar operator value",
					result: () => getOp(PolicyOperator.Add).apply(["a"], "b"),
				},
				{
					name: "add rejects scalar merge values",
					result: () => getOp(PolicyOperator.Add).merge("a", "b"),
				},
				{
					name: "subset_of rejects scalar metadata value",
					result: () => getOp(PolicyOperator.SubsetOf).apply("a", ["a", "b"]),
				},
				{
					name: "subset_of rejects scalar merge values",
					result: () => getOp(PolicyOperator.SubsetOf).merge("a", "b"),
				},
				{
					name: "superset_of rejects scalar metadata value",
					result: () => getOp(PolicyOperator.SupersetOf).apply("a", ["a"]),
				},
				{
					name: "superset_of rejects scalar merge values",
					result: () => getOp(PolicyOperator.SupersetOf).merge("a", "b"),
				},
			];

			for (const scalarCase of scalarCases) {
				test(scalarCase.name, (t) => {
					t.false(scalarCase.result().ok);
				});
			}
		});
	}
};
