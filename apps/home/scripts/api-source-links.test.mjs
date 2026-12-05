/** Check source provenance with local Git objects, including unpublished work. */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { apiSourceLinks } from "./api-source-links.mjs";

test("only matching published file content gets a source URL", (t) => {
	const dir = mkdtempSync(join(tmpdir(), "oidfed-source-links-"));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const file = "packages/example.ts";
	mkdirSync(join(dir, "packages"));
	writeFileSync(join(dir, file), "export {};\n");
	assert.equal(apiSourceLinks(dir)(file), undefined);
	const git = (...args) => execFileSync("git", args, { cwd: dir, encoding: "utf8" }).trim();
	git("init", "-q", "-b", "main");
	git("add", file);
	git(
		"-c",
		"user.name=Test",
		"-c",
		"user.email=test@example.org",
		"-c",
		"commit.gpgsign=false",
		"commit",
		"-qm",
		"fixture",
	);
	const sha = git("rev-parse", "HEAD");
	assert.equal(apiSourceLinks(dir)(file), undefined);
	git("update-ref", "refs/remotes/origin/main", sha);
	const expected = `https://github.com/Dahkenangnon/oidfed/blob/${sha}/${file}`;
	assert.equal(apiSourceLinks(dir)(file), expected);
	assert.equal(apiSourceLinks(dir, sha)(file), expected);
	assert.equal(apiSourceLinks(dir, "0".repeat(40))(file), undefined);
	writeFileSync(join(dir, file), "// shifted lines\nexport {};\n");
	writeFileSync(join(dir, "packages/new.ts"), "export {};\n");
	const local = apiSourceLinks(dir);
	assert.equal(local(file), undefined);
	assert.equal(local("packages/new.ts"), undefined);
});
