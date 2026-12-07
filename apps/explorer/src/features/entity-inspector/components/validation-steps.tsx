/** Show the individual checks on an inspected Entity Configuration. */

import { validateEntityStatementTimeClaims } from "@oidfed/core";
import { Card, CardContent, CardHeader, CardTitle } from "@oidfed/ui";
import { ClipboardCheck } from "lucide-react";
import { ValidationBadge } from "@/components/shared/validation-badge";

interface ValidationStepsProps {
	readonly header: Record<string, unknown>;
	readonly payload: Record<string, unknown>;
	readonly entityId: string;
	readonly verificationError: string | null;
	readonly schemaErrors: readonly string[];
}

interface StepResult {
	readonly label: string;
	readonly status: "pass" | "fail" | "warn" | "pending";
	readonly detail?: string;
}

export function ValidationSteps({
	header,
	payload,
	entityId,
	verificationError,
	schemaErrors,
}: ValidationStepsProps) {
	const times = validateEntityStatementTimeClaims(payload);
	const steps: StepResult[] = [
		{ label: "Decoded compact JWT", status: "pass" },
		{
			label: "Entity Configuration schema",
			status: schemaErrors.length ? "fail" : "pass",
			detail: schemaErrors.join("; "),
		},
		{
			label: "Entity Statement media type in protected header",
			status: header.typ === "entity-statement+jwt" ? "pass" : "fail",
		},
		{
			label: "Issuer and subject match requested Entity ID",
			status: payload.iss === entityId && payload.sub === entityId ? "pass" : "fail",
		},
		{
			label: "Issue and expiration times",
			status: times.ok ? "pass" : "fail",
			...(!times.ok && { detail: times.error.description }),
		},
		{
			label: `Verify self-signature and claims (${String(header.alg ?? "missing algorithm")})`,
			status: schemaErrors.length ? "pending" : verificationError ? "fail" : "pass",
			...(!schemaErrors.length && verificationError && { detail: verificationError }),
		},
	];
	const passCount = steps.filter((s) => s.status === "pass").length;

	return (
		<Card>
			<CardHeader>
				<CardTitle className="flex items-center gap-2 text-sm">
					<ClipboardCheck className="size-4" />
					Validation ({passCount}/{steps.length} passed)
				</CardTitle>
			</CardHeader>
			<CardContent>
				<ul className="space-y-2">
					{steps.map((step) => (
						<li key={step.label} className="flex items-start gap-2">
							<ValidationBadge
								status={step.status}
								{...(step.status === "pending" && { label: "Not evaluated" })}
							/>
							<div>
								<span className="text-sm">{step.label}</span>
								{step.detail && <p className="text-xs text-muted-foreground">{step.detail}</p>}
							</div>
						</li>
					))}
				</ul>
			</CardContent>
		</Card>
	);
}
