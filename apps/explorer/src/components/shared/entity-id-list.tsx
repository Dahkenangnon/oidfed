/** Show a compact list of complete Entity IDs with additional entries available on demand. */
import { EntityLink } from "./entity-link";
export function EntityIdList({ ids }: { ids: readonly string[] }) {
	const rows = (values: readonly string[]) =>
		values.map((id) => (
			<li key={id} className="min-w-0 break-all">
				<EntityLink entityId={id} />
			</li>
		));
	return (
		<>
			<ul className="space-y-1">{rows(ids.slice(0, 4))}</ul>
			{ids.length > 4 && (
				<details className="mt-1">
					<summary>{ids.length - 4} more entities</summary>
					<ul className="space-y-1">{rows(ids.slice(4))}</ul>
				</details>
			)}
		</>
	);
}
