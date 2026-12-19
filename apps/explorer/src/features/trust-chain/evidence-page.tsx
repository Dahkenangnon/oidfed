/** Validate supplied chains locally and inspect an authority's signed statements about a subordinate. */

import { validateEntityId } from "@oidfed/core";
import { Button, Input, Textarea } from "@oidfed/ui";
import { useCallback, useState } from "react";
import { useSearchParams } from "react-router";
import { AnchorSelect } from "@/components/shared/anchor-select";
import { LookupProgress } from "@/components/shared/explorer-brand";
import { JsonTree } from "@/components/shared/json-tree";
import { ToolHeader } from "@/components/shared/tool-header";
import { CaptureReport, ReportReplay } from "@/components/shared/verification-report";
import { useSettings } from "@/hooks/use-settings";
import { useToolOperation } from "@/hooks/use-tool-operation";
import { anchorPin, requireResult } from "@/lib/trust-evidence";
import { checkSuppliedChain, readSubordinateEvidence } from "./evidence";

function hasRequiredEvidence(form: HTMLFormElement) {
	return (
		form.matches(":valid") &&
		Array.from(
			form.querySelectorAll<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(
				"[required]",
			),
		).every((field) => field.value.trim() !== "")
	);
}

export function EvidencePage({ offline = false }: { offline?: boolean }) {
	const [params] = useSearchParams();
	const [settings] = useSettings();
	const [ready, setReady] = useState(false);
	const readInitialFields = useCallback((form: HTMLFormElement | null) => {
		if (form) setReady(hasRequiredEvidence(form));
	}, []);
	const op =
		useToolOperation<
			Awaited<ReturnType<typeof checkSuppliedChain> | ReturnType<typeof readSubordinateEvidence>>
		>();
	return (
		<section className="space-y-6">
			<ToolHeader title={offline ? "Validate supplied chain" : "Subordinate evidence"}>
				{offline
					? "Check a supplied chain offline using local evidence and a configured pin."
					: "Validate the authority to a pinned anchor, then check its signature and the subject of its response."}
			</ToolHeader>
			<form
				ref={readInitialFields}
				className="explorer-tool-form"
				onChange={(event) => setReady(hasRequiredEvidence(event.currentTarget))}
				onSubmit={(e) => {
					e.preventDefault();
					const data = new FormData(e.currentTarget);
					const id = String(data.get("entity")).trim();
					const anchor = String(data.get("anchor"));
					op.run(id, async (options) => {
						const entity = requireResult(validateEntityId(id));
						const pins = anchorPin(settings, anchor);
						if (offline)
							return checkSuppliedChain(
								entity,
								pins,
								String(data.get("chain")),
								String(data.get("configurations") || ""),
								options,
							);
						const subject = requireResult(validateEntityId(String(data.get("subject")).trim()));
						return readSubordinateEvidence(
							entity,
							pins,
							subject,
							data.get("kind") === "events",
							options,
						);
					});
				}}
			>
				<label>
					{offline ? "Subject Entity ID" : "Authority Entity ID"}
					<Input type="url" name="entity" required defaultValue={params.get("entity") || ""} />
				</label>
				<AnchorSelect initial={params.get("anchor")} />
				{offline ? (
					<>
						<div className="grid gap-1.5">
							<label htmlFor="supplied-chain">Trust chain</label>
							<p id="chain-format" className="text-sm text-muted-foreground">
								Paste a JSON array of signed JWTs, from leaf to anchor.
							</p>
							<Textarea
								id="supplied-chain"
								name="chain"
								aria-describedby="chain-format"
								required
								spellCheck={false}
							/>
						</div>
						<div className="grid gap-1.5">
							<label htmlFor="additional-configurations">
								Additional Entity Configurations (optional)
							</label>
							<p id="configurations-format" className="text-sm text-muted-foreground">
								Supply a JSON object mapping Entity IDs to signed JWTs.
							</p>
							<Textarea
								id="additional-configurations"
								name="configurations"
								aria-describedby="configurations-format"
								placeholder="{}"
								spellCheck={false}
							/>
						</div>
					</>
				) : (
					<>
						<label>
							Subordinate Entity ID
							<Input
								type="url"
								name="subject"
								required
								defaultValue={params.get("subject") || ""}
							/>
						</label>
						<label className="grid gap-1">
							Evidence
							<select
								name="kind"
								defaultValue={params.get("kind") === "events" ? "events" : "statement"}
								className="explorer-select"
							>
								<option value="statement">Subordinate Statement</option>
								<option value="events">Signed event history</option>
							</select>
						</label>
					</>
				)}
				<Button type="submit" disabled={!ready || op.loading} className="justify-self-start">
					Validate evidence
				</Button>
			</form>
			{offline && <ReportReplay />}
			{op.loading && <LookupProgress>Validating evidence…</LookupProgress>}
			{op.error && <p role="alert">{op.error}</p>}
			{op.result && (
				<section className="space-y-2 rounded border p-4">
					<h2 className="font-semibold">
						{"subject" in op.result
							? "Signed subordinate evidence verified"
							: "Supplied chain validated"}
					</h2>
					<dl className="grid gap-x-4 text-sm sm:grid-cols-[auto_1fr]">
						<dt>Subject</dt>
						<dd className="break-all">
							{"subject" in op.result ? op.result.subject : op.result.entity}
						</dd>
						<dt>Trust Anchor</dt>
						<dd className="break-all">{op.result.anchor}</dd>
						{"authority" in op.result ? (
							<>
								<dt>Authority</dt>
								<dd>{op.result.authority}</dd>
							</>
						) : (
							<>
								<dt>Expires</dt>
								<dd>{new Date(op.result.expiresAt * 1000).toUTCString()}</dd>
							</>
						)}
					</dl>
					{op.result.captured && (
						<CaptureReport key={JSON.stringify(op.result.captured)} evidence={op.result.captured} />
					)}
					<details>
						<summary>Validated evidence</summary>
						<JsonTree data={op.result} />
					</details>
				</section>
			)}
		</section>
	);
}
