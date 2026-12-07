/** Show endpoint probe status, latency and response content type. */

import { Badge, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@oidfed/ui";

import { Link } from "react-router";
import type { EndpointResult } from "../hooks/use-health-check";

interface EndpointResultsTableProps {
	entity: string;
	subject: string;
	readonly results: readonly EndpointResult[];
}

const toolRoutes: Record<string, [string, string?]> = {
	federation_fetch_endpoint: ["/evidence"],
	federation_subordinate_events_endpoint: ["/evidence", "kind=events"],
	federation_resolve_endpoint: ["/resolve"],
	federation_list_endpoint: ["/directory"],
	federation_extended_list_endpoint: ["/directory", "source=extended"],
	federation_collection_endpoint: ["/directory", "source=collection"],
	federation_historical_keys_endpoint: ["/entity"],
	federation_trust_mark_endpoint: ["/trust-marks", "mode=fetch"],
	federation_trust_mark_list_endpoint: ["/trust-marks", "mode=list"],
	federation_trust_mark_status_endpoint: ["/trust-marks", "mode=paste"],
};
export function EndpointResultsTable({ results, entity, subject }: EndpointResultsTableProps) {
	if (results.length === 0) return null;

	return (
		<div className="rounded-lg border overflow-hidden">
			<Table>
				<TableHeader>
					<TableRow>
						<TableHead>Endpoint</TableHead>
						<TableHead>Result</TableHead>
						<TableHead>HTTP</TableHead>
						<TableHead>Time</TableHead>
					</TableRow>
				</TableHeader>
				<TableBody>
					{results.map((r) => {
						const route = toolRoutes[r.name];
						const params = new URLSearchParams(route?.[1]);
						params.set("entity", entity);
						if (subject) params.set("subject", subject);
						return (
							<TableRow key={r.name}>
								<TableCell className="max-w-xs whitespace-normal break-words">
									<a
										href={
											URL.canParse(r.url) && new URL(r.url).protocol === "https:"
												? r.url
												: undefined
										}
										target="_blank"
										rel="noopener noreferrer"
										className="underline"
									>
										{r.name.replace(/^federation_|_endpoint$/g, "").replaceAll("_", " ")}
									</a>
								</TableCell>
								<TableCell className="max-w-xs whitespace-normal">
									<Badge variant={r.outcome === "Failed" ? "destructive" : "outline"}>
										{r.outcome}
									</Badge>
									{route && ["Restricted", "Inconclusive"].includes(r.outcome) && (
										<Link className="ml-2 underline" to={route[0] + "?" + params}>
											Open tool
										</Link>
									)}
									{r.error && <p className="text-xs text-muted-foreground">{r.error}</p>}
								</TableCell>
								<TableCell>
									{r.status ?? "—"}
									{r.contentType && (
										<details className="text-xs">
											<summary>Media type</summary>
											<span className="break-all">{r.contentType}</span>
										</details>
									)}
								</TableCell>
								<TableCell>{r.latency === null ? "—" : `${r.latency} ms`}</TableCell>
							</TableRow>
						);
					})}
				</TableBody>
			</Table>
		</div>
	);
}
