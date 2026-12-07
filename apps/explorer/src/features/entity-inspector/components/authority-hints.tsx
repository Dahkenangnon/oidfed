/** Display the Superiors named in an entity’s authority hints. */

import { Card, CardContent, CardHeader, CardTitle } from "@oidfed/ui";
import { ArrowUpRight } from "lucide-react";
import { EntityIdList } from "@/components/shared/entity-id-list";

interface AuthorityHintsProps {
	readonly hints: readonly string[];
}

export function AuthorityHints({ hints }: AuthorityHintsProps) {
	if (hints.length === 0) {
		return <p className="text-sm text-muted-foreground">No authority hints present.</p>;
	}

	return (
		<Card>
			<CardHeader>
				<CardTitle className="flex items-center gap-2 text-sm">
					<ArrowUpRight className="size-4" />
					Authority Hints ({hints.length})
				</CardTitle>
			</CardHeader>
			<CardContent>
				<EntityIdList ids={hints} />
			</CardContent>
		</Card>
	);
}
