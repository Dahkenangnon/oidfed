/** Entrypoints for the read-only verifier, OIDC publisher, and GitHub release completion job. */

import { execFileSync } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import semver from "semver";
import { getReleaseTarget, REPOSITORY, TARGETS, version, WORKFLOW } from "./catalog.mjs";
import { createArtifacts, loadArtifacts, validSha } from "./artifacts.mjs";
import { buildBody, extractSectionFromText } from "../extract-changelog.mjs";
import { previousTagFor } from "../release.mjs";
import {
	appendSummary,
	checkTags,
	completeRecords,
	github,
	publishRecords,
	requireMainCommit,
	selectedRecords,
	verifyOrigin,
	waitForSourceCi,
} from "./services.mjs";

function output(key, value) {
	if (!process.env.GITHUB_OUTPUT) throw new Error("Missing GitHub output file");
	appendFileSync(process.env.GITHUB_OUTPUT, `${key}=${value}\n`);
}

function environment() {
	if (process.env.GITHUB_REPOSITORY !== REPOSITORY || process.env.GITHUB_REF !== "refs/heads/main")
		throw new Error("Releases must run on upstream main");
	const event = process.env.GITHUB_EVENT_NAME;
	const resume = process.env.RESUME_RUN_ID;
	if (event === "workflow_dispatch" && !/^[1-9]\d*$/.test(resume ?? ""))
		throw new Error("Manual runs require a saved release run ID");
	if (event !== "workflow_dispatch" && (event !== "push" || resume))
		throw new Error("Unsupported release event");
	return resolve(
		process.env.RELEASE_BUNDLE ?? `${process.env.RUNNER_TEMP ?? "."}/release-bundle`,
	);
}

export function releaseRequest(sha, execute = execFileSync) {
	if (!validSha(sha)) throw new Error("Invalid source SHA");
	const git = (...args) => execute("git", args, { encoding: "utf8" });
	const subject = git("show", "-s", "--format=%s", sha).trimEnd();
	const match = /^chore\(release\): publish ([a-z]+) v(\S+)(?: \(#\d+\))?$/.exec(subject);
	if (!match) throw new Error("Expected a package release commit on main");
	const target = getReleaseTarget(match[1]);
	const requestedVersion = version(match[2]);
	for (const entry of TARGETS) {
		const path = `${entry.dir}/package.json`;
		const previous = JSON.parse(git("show", `${sha}^:${path}`));
		const current = JSON.parse(git("show", `${sha}:${path}`));
		if (entry === target) {
			if (current.name !== target.name || current.version !== requestedVersion ||
				!semver.gt(requestedVersion, version(previous.version)))
				throw new Error("Release commit must bump the named package to the requested version");
		} else if (current.version !== previous.version) {
			throw new Error("Release commit must change the version of exactly one package");
		}
	}
	const notes = git("show", `${sha}:${target.dir}/CHANGELOG.md`);
	if (!extractSectionFromText(notes, requestedVersion)?.trim())
		throw new Error(`Missing committed release notes for ${target.name}@${requestedVersion}`);
	return { ...target, version: requestedVersion };
}

function checkSelection(manifest, request) {
	const [record] = selectedRecords(manifest);
	if (record?.scope !== request.scope || record.version !== request.version)
		throw new Error("Artifact selection differs from the release request");
}

export async function main(command) {
	const directory = environment();
	if (command === "source") {
		const resume = process.env.RESUME_RUN_ID;
		let sha;
		let origin = process.env.GITHUB_RUN_ID;
		if (resume) {
			if (!/^[1-9]\d*$/.test(resume)) throw new Error("Invalid release run ID");
			const run = await github(`repos/${REPOSITORY}/actions/runs/${resume}`);
			if (run.path !== WORKFLOW || run.head_repository?.full_name !== REPOSITORY)
				throw new Error("Resume run belongs to another workflow or repository");
			await verifyOrigin({ runId: resume, workflowSha: run.head_sha });
			execFileSync(
				"gh",
				[
					"run",
					"download",
					resume,
					"--repo",
					REPOSITORY,
					"--name",
					"release-bundle",
					"--dir",
					directory,
				],
				{ stdio: "inherit" },
			);
			const manifest = loadArtifacts(directory);
			if (manifest.runId === resume && run.head_sha !== manifest.workflowSha)
				throw new Error("Resume workflow source mismatch");
			await verifyOrigin(manifest);
			sha = manifest.sourceSha;
			origin = manifest.runId;
			checkSelection(manifest, releaseRequest(sha));
			await checkTags(selectedRecords(manifest), sha);
		} else {
			sha = process.env.GITHUB_SHA;
			releaseRequest(sha);
		}
		requireMainCommit(sha);
		await waitForSourceCi(sha);
		output("source_sha", sha);
		output("origin_run_id", origin);
		return;
	}
	if (command === "package") {
		const request = releaseRequest(process.env.SOURCE_SHA);
		const manifest = createArtifacts({
			directory,
			scope: request.scope,
			sourceSha: process.env.SOURCE_SHA,
			workflowSha: process.env.GITHUB_SHA,
			runId: process.env.GITHUB_RUN_ID,
			notes(target, value) {
				const text = buildBody(
					target.scope,
					value,
					(path) => extractSectionFromText(readFileSync(path, "utf8"), value),
					previousTagFor(target.scope, value),
				);
				if (typeof text !== "string") throw new Error(text.error);
				return text;
			},
		});
		checkSelection(manifest, request);
		await checkTags(selectedRecords(manifest), manifest.sourceSha);
		return;
	}
	const manifest = loadArtifacts(directory, {
		sourceSha: process.env.SOURCE_SHA,
		runId: process.env.ORIGIN_RUN_ID,
	});
	checkSelection(manifest, releaseRequest(manifest.sourceSha));
	await verifyOrigin(manifest);
	requireMainCommit(manifest.sourceSha);
	const records = selectedRecords(manifest);
	await checkTags(records, manifest.sourceSha);
	if (command === "publish") {
		await publishRecords(records, directory, {
			report: (rows) => appendSummary(process.env.GITHUB_STEP_SUMMARY, rows),
		});
	} else if (command === "complete") {
		await completeRecords(records, manifest.sourceSha, directory);
		appendSummary(
			process.env.GITHUB_STEP_SUMMARY,
			records.map((r) => ({ package: r.name, version: r.version, status: `released: ${r.tag}` })),
		);
	} else throw new Error("Choose source, package, publish, or complete");
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
	try {
		await main(process.argv[2]);
	} catch (error) {
		console.error(error.message);
		process.exitCode = 1;
	}
}
