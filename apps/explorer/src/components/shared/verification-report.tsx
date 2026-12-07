/** Preview, export, and independently replay verification reports in the browser. */

import { decodeEntityStatement } from "@oidfed/core";
import { Button, Input } from "@oidfed/ui";
import { useRef, useState } from "react";
import { useSettings } from "@/hooks/use-settings";
import { useToolOperation } from "@/hooks/use-tool-operation";
import { downloadJson } from "@/lib/download";
import { metadataJson } from "@/lib/metadata-json";
import {
	type EvidenceInput,
	evaluateEvidence,
	offlineTransport,
	replayReport,
	reportSchema,
	type VerificationReport,
} from "@/lib/verification-report";
import { JsonTree } from "./json-tree";

export function ReportView({ report }: { report: VerificationReport }) {
	return (
		<div>
			<dl className="divide-y text-sm">
				{report.checks.map((c) => (
					<div key={c.name} className="grid gap-x-2 py-1 sm:grid-cols-[12rem_6rem_1fr]">
						<dt>{c.name}</dt>
						<dd>{c.state}</dd>
						<dd>{c.detail}</dd>
					</div>
				))}
			</dl>
			<details className="my-2 rounded border p-3 text-sm">
				<summary>Verification report · {report.kind}</summary>
				<p className="my-2">
					This file includes signed statements, identifiers, and any protected response shown below.
				</p>
				<JsonTree data={report} />
				<CompareReports current={report} />
				<Button size="sm" onClick={() => downloadJson(report, "oidfed-verification.json")}>
					Export report
				</Button>
			</details>
		</div>
	);
}
export function ReportReplay() {
	const [settings] = useSettings();
	const [message, setMessage] = useState("");
	const generation = useRef(0);
	const [saved, setSaved] = useState<VerificationReport>();
	const [current, setCurrent] = useState<VerificationReport>();
	return (
		<details className="rounded border p-3 text-sm">
			<summary>Replay a verification report offline</summary>
			<label>
				Report file
				<Input
					type="file"
					accept=".json"
					onChange={async (e) => {
						const input = e.currentTarget,
							file = input.files?.[0];
						setMessage("");
						generation.current++;
						setSaved(undefined);
						setCurrent(undefined);
						if (!file) return;
						try {
							if (file.size > 10_485_760) throw new Error("Report exceeds 10 MiB.");
							const report = reportSchema.parse(JSON.parse(await file.text()));
							if (input.files?.[0] === file) setSaved(report);
						} catch {
							if (input.files?.[0] === file)
								setMessage("Invalid, oversized, or unsupported report.");
						}
					}}
				/>
			</label>
			{saved && (
				<div>
					<p>
						Recorded observation · {saved.observedAt} · {saved.subject}
					</p>
					<JsonTree data={saved.checks} />
					<Button
						size="sm"
						onClick={async () => {
							try {
								const generationAtStart = generation.current;
								const result = await replayReport(saved, settings);
								if (generationAtStart !== generation.current) return;
								setCurrent(result);
								setMessage("");
							} catch (e) {
								setMessage(e instanceof Error ? e.message : "Replay failed");
							}
						}}
					>
						Verify now
					</Button>
				</div>
			)}
			{current && (
				<div>
					<h3>Current verification</h3>
					<JsonTree data={current.checks} />
				</div>
			)}
			{message && <p role="alert">{message}</p>}
		</details>
	);
}

export function CaptureReport({ evidence }: { evidence: EvidenceInput }) {
	const [settings] = useSettings();
	const op = useToolOperation<VerificationReport>();
	return (
		<div>
			<Button
				variant="outline"
				size="sm"
				onClick={() =>
					op.run(evidence.subject, (options) =>
						evaluateEvidence(evidence, settings, {
							...options,
							offline: true,
							httpClient: offlineTransport,
						}),
					)
				}
			>
				Inspect verification report
			</Button>
			{op.error && <p role="alert">{op.error}</p>}
			{op.result && <ReportView report={op.result} />}
		</div>
	);
}

/** Compare the signed key and path material independently of statement renewal timestamps. */
function CompareReports({ current }: { current: VerificationReport }) {
	const [comparison, setComparison] = useState<string[]>([]);
	return (
		<label>
			Compare an earlier report
			<Input
				type="file"
				accept=".json"
				onChange={async (e) => {
					const input = e.currentTarget,
						file = input.files?.[0];
					setComparison([]);
					if (!file) return;
					try {
						if (file.size > 10485760) throw new Error("Report exceeds 10 MiB.");
						const prior = reportSchema.parse(JSON.parse(await file.text()));
						if (
							prior.kind !== current.kind ||
							prior.subject !== current.subject ||
							prior.anchor !== current.anchor ||
							prior.signer !== current.signer ||
							JSON.stringify(prior.entityTypes?.slice().sort()) !==
								JSON.stringify(current.entityTypes?.slice().sort())
						)
							throw new Error(
								"Choose a capture for the same operation, subject, signer and anchor.",
							);
						const material = (r: VerificationReport) =>
							[...r.chain, ...(r.kind === "relationship" && r.artifact ? [r.artifact] : [])].map(
								(jwt) => {
									const value = decodeEntityStatement(jwt);
									if (!value.ok) throw new Error("Cannot decode a captured statement.");
									const { iss, sub, jwks } = value.value.payload;
									return { iss, sub, jwks };
								},
							);
						const changes = [
							["Pin", prior.pin, current.pin],
							["Path identities and published keys", material(prior), material(current)],
							["Effective metadata", prior.metadata, current.metadata],
							["Expiry", prior.expiresAt, current.expiresAt],
						];
						const labels = changes
							.filter(([, a, b]) => metadataJson(a) !== metadataJson(b))
							.map(([label]) => String(label));
						if (input.files?.[0] === file)
							setComparison([
								labels.length
									? "Changed since the earlier capture: " + labels.join(", ")
									: "Same pin, path keys, effective metadata and expiry.",
								"The earlier capture is an observation. Replay it offline to check its signed evidence.",
							]);
					} catch (error) {
						if (input.files?.[0] === file)
							setComparison([error instanceof Error ? error.message : "Invalid report."]);
					}
				}}
			/>
			{comparison.map((line) => (
				<span className="block" key={line}>
					{line}
				</span>
			))}
		</label>
	);
}
