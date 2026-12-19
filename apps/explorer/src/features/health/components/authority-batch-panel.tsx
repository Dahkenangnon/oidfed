/** Load an authority’s subordinate list and run batch health checks on its members. */

import { fetchEntityConfiguration, fetchListSubordinates, validateEntityId } from "@oidfed/core";
import { Button, Input } from "@oidfed/ui";
import { AlertTriangle, RefreshCw, Search, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { extractFederationEntity } from "@/lib/jwt";
import { federationCrypto } from "../../../lib/crypto.js";
import { useBatchHealth } from "../hooks/use-batch-health";
import { BatchHealthPanel } from "./batch-health-panel";

export function BatchHealthFromAuthorityPanel() {
	const [settings] = useSettings();
	const startLookup = usePublicLookup();
	const [authorityId, setAuthorityId] = useState("");
	const [subordinateIds, setSubordinateIds] = useState<readonly string[]>([]);
	const [fetching, setFetching] = useState(false);
	const [fetchError, setFetchError] = useState<string | null>(null);
	const [noListEndpoint, setNoListEndpoint] = useState(false);

	const { results, progress, running, start, cancel } = useBatchHealth();

	const active = useRef<AbortController | null>(null);
	useEffect(() => () => active.current?.abort(), []);
	const fetchSubordinates = useCallback(async () => {
		const trimmed = authorityId.trim();
		if (!trimmed) return;

		active.current?.abort();
		const controller = new AbortController();
		active.current = controller;
		setFetching(true);
		setFetchError(null);
		setSubordinateIds([]);
		setNoListEndpoint(false);

		try {
			const httpClient = startLookup(
				trimmed,
				() => void fetchSubordinates(),
				undefined,
				controller.signal,
			);
			const validated = validateEntityId(trimmed);
			if (!validated.ok) throw new Error(validated.error.description);

			const ecResult = await fetchEntityConfiguration(validated.value, {
				httpClient,
				signal: controller.signal,
				httpTimeoutMs: settings.httpTimeoutMs,
				...federationCrypto(),
			});
			if (!ecResult.ok) throw new Error(ecResult.error.description);

			const decoded = await verifyConfiguration(ecResult.value, validated.value);
			if (!decoded.ok) throw new Error(decoded.error.description);

			const payload = decoded.value.payload as Record<string, unknown>;
			const fedEntity = extractFederationEntity(payload);
			const listUrl = fedEntity.federation_list_endpoint as string | undefined;

			if (!listUrl) {
				if (!controller.signal.aborted) setNoListEndpoint(true);
				return;
			}

			const listed = await fetchListSubordinates(listUrl, undefined, {
				httpClient,
				signal: controller.signal,
				httpTimeoutMs: settings.httpTimeoutMs,
				...federationCrypto(),
			});
			if (!listed.ok) throw new Error(listed.error.description);
			if (!controller.signal.aborted) setSubordinateIds(listed.value);
		} catch (err: unknown) {
			if (!controller.signal.aborted)
				setFetchError(err instanceof Error ? err.message : "Unknown error");
		} finally {
			if (!controller.signal.aborted) setFetching(false);
		}
	}, [authorityId, settings.httpTimeoutMs, startLookup]);

	const handleSubmit = useCallback(
		(e: React.FormEvent) => {
			e.preventDefault();
			fetchSubordinates();
		},
		[fetchSubordinates],
	);

	return (
		<div className="space-y-4">
			<form onSubmit={handleSubmit} className="explorer-lookup-row">
				<div className="min-w-0 flex-1 space-y-1.5">
					<label htmlFor="batch-authority" className="block text-sm font-medium">
						Authority Entity ID
					</label>
					<div className="relative">
						<Input
							id="batch-authority"
							type="url"
							placeholder="https://authority.example.com — Enter Authority ID"
							value={authorityId}
							onChange={(e) => setAuthorityId(e.target.value)}
							className="pr-8"
						/>
						{authorityId && (
							<button
								type="button"
								aria-label="Clear Authority Entity ID"
								onClick={() => setAuthorityId("")}
								className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
							>
								<X className="size-4" />
							</button>
						)}
					</div>
				</div>
				<Button type="submit" disabled={!authorityId.trim() || fetching}>
					{fetching ? (
						<RefreshCw className="mr-2 size-4 animate-spin" />
					) : (
						<Search className="mr-2 size-4" />
					)}
					Fetch Subordinates
				</Button>
			</form>

			{fetchError && (
				<div className="rounded-lg border border-destructive/50 bg-destructive/10 p-4 flex items-start gap-3">
					<AlertTriangle className="size-4 text-destructive-foreground shrink-0 mt-0.5" />
					<p className="text-sm text-destructive-foreground">{fetchError}</p>
				</div>
			)}

			{noListEndpoint && (
				<div className="rounded-lg border border-warning/50 bg-warning/10 p-4 flex items-start gap-3">
					<AlertTriangle className="size-4 text-warning-foreground shrink-0 mt-0.5" />
					<p className="text-sm text-warning-foreground">
						This entity does not declare a{" "}
						<code className="font-mono">federation_list_endpoint</code>.
					</p>
				</div>
			)}

			{subordinateIds.length > 0 && !running && results.size === 0 && (
				<div className="flex items-center justify-between rounded-lg border p-4">
					<p className="text-sm text-muted-foreground">
						Found <span className="font-medium text-foreground">{subordinateIds.length}</span>{" "}
						subordinate(s)
					</p>
					<Button onClick={() => start(subordinateIds)} size="sm">
						Run Health Check
					</Button>
				</div>
			)}

			{running && (
				<div className="flex justify-end">
					<Button variant="outline" size="sm" onClick={cancel}>
						Cancel
					</Button>
				</div>
			)}

			{(running || results.size > 0) && (
				<BatchHealthPanel results={results} progress={progress} running={running} />
			)}
		</div>
	);
}
