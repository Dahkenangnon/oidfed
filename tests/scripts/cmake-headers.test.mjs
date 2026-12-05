/** Check the archive API used to install Node headers for the native fuzzing tool. */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const require = createRequire(import.meta.url);
const jazzer = createRequire(require.resolve("@jazzer.js/core"));
const fuzzer = createRequire(jazzer.resolve("@jazzer.js/fuzzer"));
const cmake = createRequire(fuzzer.resolve("cmake-js/package.json"));
const Downloader = cmake("./lib/downloader.js");
const tar = cmake("tar");

test("cmake-js verifies the compressed checksum and extracts selected headers", async (t) => {
	const root = await mkdtemp(join(tmpdir(), "oidfed-cmake-"));
	t.after(() => rm(root, { recursive: true, force: true }));
	const output = join(root, "output");
	await mkdir(output);
	await mkdir(join(root, "node"));
	await writeFile(join(root, "node", "node.h"), "test header");
	await writeFile(join(root, "node", "README"), "skip this file");
	const file = join(root, "headers.tgz");
	await tar.create({ file, cwd: root, gzip: true }, ["node"]);
	const archive = await readFile(file);
	const url = `data:application/gzip;base64,${archive.toString("base64")}`;
	const sum = createHash("sha256").update(archive).digest("hex");
	const options = {
		cwd: output,
		strip: 1,
		filter: (path) => path.endsWith(".h"),
		hash: "sha256",
		sum,
	};
	const downloader = new Downloader();
	await assert.rejects(downloader.downloadTgz(url, { ...options, sum: "wrong" }), /mismatch/);
	assert.deepEqual(await readdir(output), []);
	assert.equal(await downloader.downloadTgz(url, options), sum);
	assert.deepEqual(await readdir(output), ["node.h"]);
	assert.equal(await readFile(join(output, "node.h"), "utf8"), "test header");
});
