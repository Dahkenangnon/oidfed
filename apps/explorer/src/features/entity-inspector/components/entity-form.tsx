/** Inspect a new Entity ID or repeat the current lookup. */

import { Button, Input } from "@oidfed/ui";
import { Search, X } from "lucide-react";
import { useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { toolUrl } from "@/lib/navigation";
import { loadRecentEntities } from "@/lib/settings";

interface EntityFormProps {
	initialEntityId?: string | undefined;
	loading: boolean;
	failed: boolean;
	onRefetch: () => void;
}

export function EntityForm({ initialEntityId, loading, failed, onRefetch }: EntityFormProps) {
	const [value, setValue] = useState(initialEntityId ?? "");
	const [showRecent, setShowRecent] = useState(false);
	const input = useRef<HTMLInputElement>(null);
	const navigate = useNavigate();
	const [params] = useSearchParams();
	const recent = showRecent ? loadRecentEntities().slice(0, 5) : [];
	const id = value.trim();
	const action = id !== initialEntityId ? "Inspect" : failed ? "Retry" : "Refresh";

	function inspect(entity: string) {
		setShowRecent(false);
		if (entity === initialEntityId) onRefetch();
		else if (entity) navigate(toolUrl("/entity", entity, params.get("anchor")));
	}

	return (
		<form
			className="w-full space-y-1.5"
			onSubmit={(event) => {
				event.preventDefault();
				inspect(id);
			}}
		>
			<label htmlFor="inspect-entity-id" className="block text-sm font-medium">
				Entity ID
			</label>
			<div className="explorer-lookup-row">
				<div
					className="relative min-w-0 flex-1"
					onBlur={(event) => {
						if (!event.currentTarget.contains(event.relatedTarget)) setShowRecent(false);
					}}
					onKeyDown={(event) => {
						if (event.key === "Escape") {
							input.current?.focus();
							setShowRecent(false);
						}
					}}
				>
					<Input
						id="inspect-entity-id"
						ref={input}
						type="url"
						autoComplete="off"
						placeholder="https://example.org"
						value={value}
						onChange={(event) => setValue(event.target.value)}
						onFocus={() => setShowRecent(true)}
						className="pr-9"
					/>
					{value && (
						<button
							type="button"
							aria-label="Clear Entity ID"
							onClick={() => {
								setValue("");
								input.current?.focus();
							}}
							className="absolute right-1 top-1/2 -translate-y-1/2 rounded p-1 text-muted-foreground hover:text-foreground"
						>
							<X className="size-4" />
						</button>
					)}
					{recent.length > 0 && (
						<div className="absolute inset-x-0 top-full z-10 mt-1 rounded-lg border bg-popover p-2 shadow-md">
							<p className="px-2 pb-1 text-xs font-medium text-muted-foreground">Recent entities</p>
							{recent.map(({ entityId }) => (
								<button
									key={entityId}
									type="button"
									onClick={() => {
										setValue(entityId);
										inspect(entityId);
									}}
									className="block w-full truncate rounded px-2 py-1.5 text-left font-mono text-sm hover:bg-accent focus-visible:bg-accent"
								>
									{entityId}
								</button>
							))}
						</div>
					)}
				</div>
				<Button type="submit" disabled={!id || loading}>
					<Search className="size-4" />
					{action}
				</Button>
			</div>
		</form>
	);
}
