/** Edit the filters sent to a Subordinate Listing endpoint. */

import { Button, Input, Label } from "@oidfed/ui";
import { useCallback, useState } from "react";
import type { SubordinateFilters } from "../hooks/use-subordinate-list";

interface SubordinateFiltersProps {
	readonly onChange: (filters: SubordinateFilters) => void;
}

export function SubordinateFiltersPanel({ onChange }: SubordinateFiltersProps) {
	const [entityType, setEntityType] = useState("");
	const [markType, setMarkType] = useState("");
	const [trustMarked, setTrustMarked] = useState<boolean | undefined>(undefined);
	const [intermediate, setIntermediate] = useState<boolean | undefined>(undefined);

	const handleApply = useCallback(() => {
		onChange({
			entity_type: entityType.trim() || undefined,
			trust_marked: trustMarked,
			trust_mark_type: markType.trim() || undefined,
			intermediate,
		});
	}, [entityType, markType, trustMarked, intermediate, onChange]);

	const handleReset = useCallback(() => {
		setEntityType("");
		setMarkType("");
		setTrustMarked(undefined);
		setIntermediate(undefined);
		onChange({});
	}, [onChange]);

	return (
		<div className="rounded-lg border p-4 space-y-4">
			<h3 className="text-sm font-medium">Filters</h3>
			<div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
				<div className="space-y-2">
					<Label htmlFor="filter-entity-type">Entity type</Label>
					<Input
						id="filter-entity-type"
						placeholder="e.g. openid_provider"
						value={entityType}
						onChange={(e) => setEntityType(e.target.value)}
						className="font-mono text-sm"
					/>
				</div>

				<label>
					Trust Mark type
					<Input value={markType} onChange={(e) => setMarkType(e.target.value)} />
				</label>
				<label>
					Trust marked
					<select
						className="block rounded border bg-background p-2"
						value={String(trustMarked ?? "")}
						onChange={(e) =>
							setTrustMarked(e.target.value === "" ? undefined : e.target.value === "true")
						}
					>
						<option value="">Any</option>
						<option value="true">Yes</option>
						<option value="false">No</option>
					</select>
				</label>
				<label>
					Intermediate
					<select
						className="block rounded border bg-background p-2"
						value={String(intermediate ?? "")}
						onChange={(e) =>
							setIntermediate(e.target.value === "" ? undefined : e.target.value === "true")
						}
					>
						<option value="">Any</option>
						<option value="true">Yes</option>
						<option value="false">No</option>
					</select>
				</label>
			</div>

			<div className="flex gap-2">
				<Button type="button" size="sm" onClick={handleApply}>
					Apply
				</Button>
				<Button type="button" size="sm" variant="outline" onClick={handleReset}>
					Reset
				</Button>
			</div>
		</div>
	);
}
