/** Resolve source links only for files whose bytes match a published Git revision. */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export function apiSourceLinks(root, ciSha) {
	function git(...args) {
		const result = spawnSync("git", args, { cwd: root, encoding: "utf8" });
		return result.status === 0 ? result.stdout.trimEnd() : "";
	}

	const head = git("rev-parse", "--verify", "HEAD");
	let revision;
	if (ciSha) {
		if (/^[0-9a-f]{40}$/.test(ciSha) && head === ciSha) revision = head;
	} else if (head) {
		const published = git(
			"for-each-ref",
			"--contains",
			head,
			"--format=%(refname)",
			"refs/remotes/origin/",
		);
		revision = published ? head : git("merge-base", head, "refs/remotes/origin/main");
	}
	const blobs = new Map();
	if (revision) {
		for (const record of git("ls-tree", "-rz", revision, "--", "packages").split("\0")) {
			const match = /^100(?:644|755) blob ([a-f0-9]+)\t(.+)$/s.exec(record);
			if (match) blobs.set(match[2], match[1]);
		}
	}
	const urls = new Map();
	return function sourceUrl(path) {
		if (!blobs.has(path)) return undefined;
		if (!urls.has(path)) {
			const bytes = readFileSync(join(root, path));
			const digest = createHash("sha1")
				.update(`blob ${bytes.length}\0`)
				.update(bytes)
				.digest("hex");
			urls.set(
				path,
				digest === blobs.get(path)
					? `https://github.com/Dahkenangnon/oidfed/blob/${revision}/${path.split("/").map(encodeURIComponent).join("/")}`
					: undefined,
			);
		}
		return urls.get(path);
	};
}
