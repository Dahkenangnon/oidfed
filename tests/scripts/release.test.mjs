/** Verify independent release preparation and dispatch without local Git mutations. */

import assert from "node:assert/strict";
import { relative } from "node:path";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import {
	bumpVersion,
	createReleasePlan,
	dispatchResume,
	generateBody,
	main,
	parseSubject,
	prepareReleasePlan,
	renderReleasePlan,
	unifiedDiff,
	previousTagFor,
	stampChangelogText,
} from "../../scripts/release.mjs";
import { TARGETS } from "../../scripts/release/catalog.mjs";

function fixture() {
	const files = new Map(
		TARGETS.flatMap((target, index) => [
			[
				`${target.dir}/package.json`,
				JSON.stringify({ name: target.name, version: index === 1 ? "2.1.0" : "2.0.0" }),
			],
			[
				`${target.dir}/CHANGELOG.md`,
				"# Changelog\n\n## [Unreleased]\n\n## [2.0.0] - 2026-01-01\n\nPrevious.\n",
			],
		]),
	);
	return {
		files,
		options: {
			readFile: (path) => {
				const text = files.get(relative(process.cwd(), path));
				if (!text) throw Error(`Missing ${path}`);
				return text;
			},
			previousTagFor: (scope) => `${scope}/v2.0.0`,
			generateBody: (previous, path) => `### Bug Fixes\n\n* Changes to ${path} since ${previous}.`,
			date: "2026-11-17",
		},
	};
}

test("preparation changes only the selected package and supplies its PR title", () => {
	const { options } = fixture();
	const plan = createReleasePlan("authority", "patch", options);
	assert.equal(plan.releases.length, 1);
	assert.equal(plan.releases[0].tag, "authority/v2.1.1");
	assert.deepEqual(plan.files.map((file) => file.path), [
		"packages/authority/package.json", "packages/authority/CHANGELOG.md",
	]);
	assert.match(plan.files[1].after, /authority\/v2.0.0/);
	assert.match(renderReleasePlan(plan), /PR title: chore\(release\): publish authority v2.1.1/);
	assert.throws(() => createReleasePlan("all", "patch", options), /Choose one release package/);
});

test("preparation validates every input before writing any file", () => {
	const { files, options } = fixture();
	const plan = createReleasePlan("core", "minor", options);
	const writes = new Map();
	prepareReleasePlan(plan, { writeFile: (p, s) => writes.set(p, s) });
	assert.equal(writes.size, 2);
	assert.equal(JSON.parse(writes.get("packages/core/package.json")).version, "2.1.0");
	assert.equal(unifiedDiff("x", "same\n", "same\n"), "");
	assert.match(renderReleasePlan(plan), /Diff preview/);
	files.set("packages/core/CHANGELOG.md", "# Missing marker");
	assert.throws(() => createReleasePlan("core", "patch", options), /Unreleased/);
	assert.throws(() => createReleasePlan("constructor", "patch", options), /Unknown scope/);
});

test("version bumps and conventional subjects follow supported syntax", () => {
	assert.equal(bumpVersion("2.1.0", "major"), "3.0.0");
	assert.equal(bumpVersion("2.1.0", "minor"), "2.2.0");
	assert.equal(bumpVersion("2.1.0-beta.1", "patch"), "2.1.0");
	for (const value of ["01.0.0", "v2.0.0", "2.0", "2.0.0/other"])
		assert.throws(() => bumpVersion(value, "patch"));
	assert.throws(() => bumpVersion("2.0.0", "other"), /Unsupported bump/);
	assert.deepEqual(parseSubject("fix(core)!: strict check"), {
		type: "fix",
		scope: "core",
		breaking: true,
		description: "strict check",
	});
	assert.equal(parseSubject("Merge branch"), null);
});

test("release notes preserve literal replacement tokens from commit subjects", () => {
	const body = "Keep $& and $` and $' and $$ literal.";
	assert.ok(stampChangelogText("## [Unreleased]\n", "2.0.1", body, "2026-11-17").includes(body));
});

test("generated notes list each breaking commit once and keep ordinary package notes", () => {
	const descriptions = [
		"fix(core)!: require authenticated form selectors",
		"feat(core): add scoped cache reuse",
		"docs(core): clarify the cache guide",
		"fix(core): preserve optional headers",
	];
	const notes = generateBody("core/v2.0.0", "packages/core", {
		execute(command, args) {
			assert.equal(command, "git");
			assert.deepEqual(args, [
				"log",
				"--no-merges",
				"--pretty=format:%H%x09%s",
				"core/v2.0.0..HEAD",
				"--",
				"packages/core",
			]);
			return descriptions
				.map((subject, index) => `${String(index).repeat(40)}\t${subject}`)
				.join("\n");
		},
	});
	assert.match(notes, /^### Breaking Changes\n\n\* require authenticated form selectors /);
	assert.equal(notes.match(/require authenticated form selectors/g)?.length, 1);
	assert.match(notes, /### Features\n\n\* add scoped cache reuse /);
	assert.match(notes, /### Bug Fixes\n\n\* preserve optional headers /);
	assert.doesNotMatch(notes, /clarify the cache guide/);
});

test("manual dispatch accepts only a saved run ID on upstream main", () => {
	const calls = [];
	dispatchResume("123", (command, args) => calls.push([command, ...args]));
	assert.deepEqual(calls, [[
		"gh", "workflow", "run", "release.yml", "--repo", "Dahkenangnon/oidfed",
		"--ref", "main", "-f", "resume_run_id=123",
	]]);
	assert.throws(() => dispatchResume("../other"), /run ID/);
});

test("retired automatic modes fail before preparation or publication", () => {
	for (const args of [
		["core", "--finalize"],
		["core", "--publish"],
		["all", "patch"],
		["core", "patch", "--prepare", "extra"],
	])
		assert.throws(() => main(args), /review and merge/);
	const run = spawnSync(process.execPath, ["scripts/release.mjs", "all", "patch"], {
		encoding: "utf8",
	});
	assert.notEqual(run.status, 0);
	assert.match(run.stderr, /review and merge/);
});

test("changelog baselines skip coordinated tags that do not describe this package", () => {
	let attempts = 0;
	const tag = previousTagFor("core", "2.1.0", {
		execute(command, args) {
			assert.equal(command, "git");
			if (args[0] === "describe") {
				attempts++;
				assert.ok(args.includes("core/v2.1.0"));
				if (attempts === 1) return "all/v2.0.0\n";
				assert.ok(args.includes("all/v2.0.0"));
				return "core/v1.9.0\n";
			}
			return JSON.stringify({ name: "@oidfed/core", version: "1.9.0" });
		},
	});
	assert.equal(tag, "core/v1.9.0");
	assert.equal(attempts, 2);
});
