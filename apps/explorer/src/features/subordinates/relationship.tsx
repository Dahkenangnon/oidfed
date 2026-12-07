/** Verify the authority's signed directory edge separately from the participant's complete path. */
import { decodeSubordinateStatement, validateEntityId } from "@oidfed/core";
import { Button, Input } from "@oidfed/ui";
import { AnchorSelect } from "@/components/shared/anchor-select";
import { ReportView } from "@/components/shared/verification-report";
import { useSettings } from "@/hooks/use-settings";
import { useToolOperation } from "@/hooks/use-tool-operation";
import { anchorPin, requireResult } from "@/lib/trust-evidence";
import { capturePath, evaluateEvidence, type VerificationReport } from "@/lib/verification-report";
import { readSubordinateEvidence } from "../trust-chain/evidence";

export function Relationship({
	subject,
	authority,
}: {
	subject: string;
	authority?: string | undefined;
}) {
	const [settings] = useSettings();
	const op = useToolOperation<VerificationReport>();
	return (
		<details className="py-1 text-xs">
			<summary>Listed · inspect relationship</summary>
			<form
				className="my-2 grid gap-2"
				onSubmit={(e) => {
					e.preventDefault();
					const data = new FormData(e.currentTarget, (e.nativeEvent as SubmitEvent).submitter);
					const selected = String(data.get("anchor")),
						superior = String(data.get("authority")).trim(),
						statement = data.get("action") === "statement";
					op.run(subject, async (options) => {
						const pins = anchorPin(settings, selected),
							child = requireResult(validateEntityId(subject));
						if (statement) {
							const result = await readSubordinateEvidence(
								requireResult(validateEntityId(superior)),
								pins,
								child,
								false,
								options,
							);
							if (!result.captured) throw new Error("Missing signed statement.");
							return evaluateEvidence(result.captured, settings, options);
						}
						const path = await capturePath(
							child,
							pins,
							options,
							superior
								? (statements) => {
										const edge = decodeSubordinateStatement(statements[1] ?? "");
										return (
											edge.ok &&
											edge.value.payload.iss === superior &&
											edge.value.payload.sub === subject
										);
									}
								: undefined,
						);
						return evaluateEvidence(
							{
								kind: "chain",
								subject,
								anchor: selected,
								chain: path.chain,
								configurations: path.configurations,
							},
							settings,
							options,
						);
					});
				}}
			>
				<label>
					Superior Entity ID {authority ? "" : "(for a specific edge)"}
					<Input name="authority" type="url" defaultValue={authority ?? ""} />
				</label>
				<AnchorSelect initial={null} />
				<div className="flex flex-wrap gap-1">
					<Button size="sm" name="action" value="statement" type="submit">
						Verify superior statement
					</Button>
					<Button size="sm" name="action" value="chain" type="submit" variant="outline">
						Validate complete path
					</Button>
				</div>
			</form>
			{op.loading && <p>Verifying…</p>}
			{op.error && <p role="alert">{op.error}</p>}
			{op.result && <ReportView report={op.result} />}
		</details>
	);
}
