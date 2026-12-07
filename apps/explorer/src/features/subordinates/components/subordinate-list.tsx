/** Paginate and display subordinate entities. */

import { Badge, Button, Skeleton } from "@oidfed/ui";
import { useEffect, useState } from "react";
import { CopyButton } from "@/components/shared/copy-button";
import { EntityLink } from "@/components/shared/entity-link";
import type { EnrichedEntity } from "../hooks/use-subordinate-enrichment";
import { Relationship } from "../relationship";

const PAGE_SIZE = 20;

interface SubordinateListProps {
	readonly authority?: string | undefined;
	readonly entityIds: readonly string[];
	readonly enrichment?: ReadonlyMap<string, EnrichedEntity> | undefined;
	readonly enrichmentLoading?: boolean | undefined;
}

export function SubordinateList({
	entityIds,
	authority,
	enrichment,
	enrichmentLoading,
}: SubordinateListProps) {
	const [page, setPage] = useState(0);

	// Reset page when entityIds changes
	// biome-ignore lint/correctness/useExhaustiveDependencies: entityIds identity change means new data
	useEffect(() => {
		setPage(0);
	}, [entityIds]);

	const totalPages = Math.ceil(entityIds.length / PAGE_SIZE);
	const pageIds = entityIds.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);

	if (entityIds.length === 0) return null;

	return (
		<div className="space-y-3">
			<div className="flex items-center justify-between">
				<div className="flex items-center gap-2">
					<h3 className="text-sm font-medium">Subordinates</h3>
					<Badge variant="secondary">{entityIds.length}</Badge>
				</div>
				{totalPages > 1 && (
					<div className="flex items-center gap-2 text-sm text-muted-foreground">
						Page {page + 1} of {totalPages}
					</div>
				)}
			</div>

			<div className="overflow-x-auto rounded-lg border">
				<table className="w-full text-left text-sm">
					<thead className="bg-muted/60">
						<tr>
							<th scope="col" className="px-3 py-2">
								Entity ID
							</th>
							<th scope="col" className="px-3 py-2">
								Published entity types
							</th>
							<th scope="col" className="px-3 py-2">
								Published Trust Marks
							</th>
						</tr>
					</thead>
					<tbody>
						{pageIds.map((id) => {
							const info = enrichment?.get(id);
							return (
								<tr key={id} className="border-t align-top">
									<td className="break-all px-3 py-2">
										<EntityLink entityId={id} />
										<CopyButton value={id} />
										<Relationship subject={id} authority={authority} />
										{info?.organizationName && (
											<p className="text-xs text-muted-foreground">{info.organizationName}</p>
										)}
									</td>
									<td className="px-3 py-2">
										{info ? (
											info.entityTypes.join(", ") || "None"
										) : enrichmentLoading ? (
											<Skeleton className="h-4 w-16" />
										) : (
											"Unavailable"
										)}
									</td>
									<td className="px-3 py-2">{info?.trustMarkCount ?? "—"}</td>
								</tr>
							);
						})}
					</tbody>
				</table>
			</div>

			{totalPages > 1 && (
				<div className="flex items-center justify-center gap-2">
					<Button
						variant="outline"
						size="sm"
						disabled={page === 0}
						onClick={() => setPage((p) => p - 1)}
					>
						Previous
					</Button>
					<span className="text-sm text-muted-foreground">
						{page + 1} / {totalPages}
					</span>
					<Button
						variant="outline"
						size="sm"
						disabled={page >= totalPages - 1}
						onClick={() => setPage((p) => p + 1)}
					>
						Next
					</Button>
				</div>
			)}
		</div>
	);
}
