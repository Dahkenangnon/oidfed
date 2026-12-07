/** Show the constraints associated with a Trust Chain. */

import type { ParsedEntityStatement } from "@oidfed/core";
import { Badge } from "@oidfed/ui";
import { CheckCircle, XCircle } from "lucide-react";
import { JsonTree } from "@/components/shared/json-tree";

interface ConstraintPanelProps {
	readonly statements: readonly ParsedEntityStatement[];
}

export function ConstraintPanel({ statements }: ConstraintPanelProps) {
	const constraintStatements = statements.filter(
		(s) => s.payload.constraints && typeof s.payload.constraints === "object",
	);

	if (constraintStatements.length === 0) {
		return (
			<p className="text-sm text-muted-foreground">No constraints defined in this trust chain.</p>
		);
	}

	return (
		<div className="space-y-4">
			{constraintStatements.map((stmt, i) => {
				const intermediates = Math.max(0, statements.indexOf(stmt) - 1);
				const constraints = stmt.payload.constraints as Record<string, unknown>;
				const maxPathLength = constraints.max_path_length as number | undefined;
				const naming = constraints.naming_constraints as Record<string, unknown> | undefined;
				const allowed = constraints.allowed_entity_types as string[] | undefined;

				return (
					<div
						// biome-ignore lint/suspicious/noArrayIndexKey: statements ordered by chain position
						key={`constraint-${i}-${stmt.payload.iss}`}
						className="rounded-lg border bg-card p-3 space-y-3"
					>
						<div className="flex items-center gap-2">
							<Badge variant="secondary" className="text-xs">
								From: {String(stmt.payload.iss)}
							</Badge>
						</div>

						{maxPathLength !== undefined && (
							<div className="flex items-center gap-2">
								<span className="text-sm text-muted-foreground">max_path_length:</span>
								<Badge variant="outline" className="font-mono text-xs">
									{maxPathLength}
								</Badge>
								<span className="text-xs text-muted-foreground">
									({intermediates} between this authority and the subject)
								</span>
								{intermediates <= maxPathLength ? (
									<CheckCircle className="size-3.5 text-success-foreground" />
								) : (
									<XCircle className="size-3.5 text-destructive-foreground" />
								)}
							</div>
						)}

						{naming && (
							<div>
								<span className="text-sm text-muted-foreground">naming_constraints:</span>
								<JsonTree data={naming} collapsed={1} />
							</div>
						)}

						{allowed && (
							<div className="flex items-center gap-2 flex-wrap">
								<span className="text-sm text-muted-foreground">allowed_entity_types:</span>
								{allowed.map((t) => (
									<Badge key={t} variant="outline" className="font-mono text-xs">
										{t}
									</Badge>
								))}
							</div>
						)}
					</div>
				);
			})}
		</div>
	);
}
