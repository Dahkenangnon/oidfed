/** Run and compare federation Resolve endpoint queries. */

import { OidfedProgress, Skeleton } from "@oidfed/ui";
import { AlertTriangle } from "lucide-react";
import { useCallback } from "react";
import { ToolHeader } from "@/components/shared/tool-header";
import { usePageTitle } from "@/hooks/use-page-title";
import { ResolveComparison } from "./components/resolve-comparison";
import { ResolveForm } from "./components/resolve-form";
import type { ResolveQueryParams } from "./hooks/use-resolve-query";
import { useResolveQuery } from "./hooks/use-resolve-query";

export function ResolveProxyPage() {
	usePageTitle("Query resolver — OidFed Explorer");
	const { result, loading, error, query } = useResolveQuery();

	const handleSubmit = useCallback(
		(params: ResolveQueryParams) => {
			query(params);
		},
		[query],
	);

	return (
		<div className="space-y-6">
			<ToolHeader title="Query resolver">
				Verify the resolver’s signature. Configure the returned anchor’s keys to independently check
				its chain and effective metadata.
			</ToolHeader>

			<ResolveForm loading={loading} onSubmit={handleSubmit} />

			{loading && (
				<div className="space-y-3">
					<OidfedProgress>Querying Resolve endpoint…</OidfedProgress>
					<Skeleton className="h-48 w-full" />
				</div>
			)}

			{error && (
				<div className="rounded-lg border border-destructive/50 bg-destructive/10 p-4 flex items-start gap-3">
					<AlertTriangle className="size-4 text-destructive-foreground shrink-0 mt-0.5" />
					<p className="text-sm text-destructive-foreground">{error}</p>
				</div>
			)}

			{result && !loading && <ResolveComparison results={result.results} />}
		</div>
	);
}
