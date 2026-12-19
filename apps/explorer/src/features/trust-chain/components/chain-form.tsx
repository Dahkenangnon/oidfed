/** Collect identifiers and settings for Trust Chain discovery. */

import { Button, Input } from "@oidfed/ui";
import { RefreshCw, Search, X } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { toolUrl } from "@/lib/navigation";

interface ChainFormProps {
	readonly initialEntityId?: string | undefined;
	readonly loading?: boolean | undefined;
	readonly onRefetch?: (() => void) | undefined;
}

export function ChainForm({ initialEntityId, loading, onRefetch }: ChainFormProps) {
	const [value, setValue] = useState(initialEntityId ?? "");
	const navigate = useNavigate();
	const [params] = useSearchParams();
	const anchor = params.get("anchor");

	useEffect(() => {
		if (initialEntityId) setValue(initialEntityId);
	}, [initialEntityId]);

	const handleSubmit = useCallback(
		(e: React.FormEvent) => {
			e.preventDefault();
			const trimmed = value.trim();
			if (trimmed) {
				navigate(toolUrl("/chain", trimmed, anchor));
			}
		},
		[value, navigate, anchor],
	);

	return (
		<form onSubmit={handleSubmit} className="explorer-lookup-row">
			<div className="min-w-0 flex-1 space-y-1.5">
				<label htmlFor="chain-entity" className="block text-sm font-medium">
					Entity ID
				</label>
				<div className="relative">
					<Input
						id="chain-entity"
						type="url"
						placeholder="https://example.com — Enter Entity ID to resolve trust chains"
						value={value}
						onChange={(e) => setValue(e.target.value)}
						className="pr-8"
					/>
					{value && (
						<button
							type="button"
							aria-label="Clear Entity ID"
							onClick={() => setValue("")}
							className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
						>
							<X className="size-4" />
						</button>
					)}
				</div>
			</div>
			<Button type="submit" disabled={!value.trim() || loading}>
				<Search className="mr-2 size-4" />
				Resolve
			</Button>
			{initialEntityId && onRefetch && (
				<Button
					type="button"
					variant="outline"
					aria-label="Refresh trust chain"
					onClick={onRefetch}
					disabled={loading}
				>
					<RefreshCw className={`size-4 ${loading ? "animate-spin" : ""}`} />
				</Button>
			)}
		</form>
	);
}
