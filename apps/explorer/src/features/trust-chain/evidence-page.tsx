/** Validate supplied chains locally and inspect an authority's signed statements about a subordinate. */
import { validateEntityId } from "@oidfed/core";
import { Button, Input, Textarea } from "@oidfed/ui";
import { useSearchParams } from "react-router";
import { AnchorSelect } from "@/components/shared/anchor-select";
import { LookupProgress } from "@/components/shared/explorer-brand";
import { JsonTree } from "@/components/shared/json-tree";
import { CaptureReport, ReportReplay } from "@/components/shared/verification-report";
import { useSettings } from "@/hooks/use-settings";
import { useToolOperation } from "@/hooks/use-tool-operation";
import { anchorPin, requireResult } from "@/lib/trust-evidence";
import { checkSuppliedChain, readSubordinateEvidence } from "./evidence";

export function EvidencePage({ offline = false }: { offline?: boolean }) {
	const [params] = useSearchParams();
	const [settings] = useSettings();
	const op =
		useToolOperation<
			Awaited<ReturnType<typeof checkSuppliedChain> | ReturnType<typeof readSubordinateEvidence>>
		>();
	return (
		<section className="space-y-5">
			<h1 className="text-2xl font-semibold">
				{offline ? "Validate a supplied chain" : "Subordinate evidence"}
			</h1>
			<p className="text-muted-foreground">
				{offline
					? "Paste the chain in leaf-to-anchor order. Validation uses local evidence and the configured pin."
					: "Validate the authority to a pinned anchor, then check its signature and the subject of its response."}
			</p>
			<form
				className="grid max-w-2xl gap-3"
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
						<label>
							Trust chain (JSON array of signed JWTs)
							<Textarea name="chain" required spellCheck={false} />
						</label>
						<label>
							Additional Entity Configurations (JSON object mapping Entity IDs to signed JWTs)
							<Textarea name="configurations" placeholder="{}" spellCheck={false} />
						</label>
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
								className="rounded border bg-background p-2"
							>
								<option value="statement">Subordinate Statement</option>
								<option value="events">Signed event history</option>
							</select>
						</label>
					</>
				)}
				<Button type="submit" className="justify-self-start">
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
