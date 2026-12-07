/** Pair the entity's advertised federation endpoints with Explorer tools. */

import { Link } from "react-router";
import { toolUrl } from "@/lib/navigation";

const tools: Record<string, readonly [string, string, string?]> = {
	federation_list_endpoint: ["List subordinates", "/directory", "source=list"],
	federation_extended_list_endpoint: ["Extended listing", "/directory", "source=extended"],
	federation_collection_endpoint: ["Entity collection", "/directory", "source=collection"],
	federation_fetch_endpoint: ["Inspect subordinate evidence", "/evidence"],
	federation_subordinate_events_endpoint: ["Inspect event history", "/evidence", "kind=events"],
	federation_resolve_endpoint: ["Query resolve endpoint", "/resolve"],
	federation_trust_mark_status_endpoint: ["Inspect Trust Mark", "/trust-marks"],
	federation_trust_mark_list_endpoint: ["List issued marks", "/trust-marks", "mode=list"],
	federation_trust_mark_endpoint: ["Fetch Trust Mark", "/trust-marks", "mode=fetch"],
};

export function AdvertisedCapabilities({
	metadata,
	entityId,
	anchor,
	showKeys,
}: {
	metadata: Record<string, Record<string, unknown>> | undefined;
	entityId: string;
	anchor: string | null;
	showKeys: () => void;
}) {
	const types = Object.keys(metadata ?? {});
	const endpoints = Object.entries(metadata?.federation_entity ?? {}).filter(
		(entry): entry is [string, string] =>
			entry[0].endsWith("_endpoint") && typeof entry[1] === "string",
	);
	return (
		<section className="min-w-0 space-y-4">
			<div>
				<h3 className="mb-1.5 text-sm font-semibold">Entity types</h3>
				{types.length ? (
					<ul className="flex flex-wrap gap-1.5">
						{types.map((type) => (
							<li className="break-all rounded bg-muted px-2 py-1 font-mono text-xs" key={type}>
								{type}
							</li>
						))}
					</ul>
				) : (
					<p className="text-sm text-muted-foreground">No entity types advertised.</p>
				)}
			</div>
			<div>
				<h3 className="mb-1 text-sm font-semibold">Advertised federation endpoints</h3>
				{endpoints.length ? (
					<dl className="divide-y border-y">
						{endpoints.map(([field, url]) => {
							const action = tools[field];
							const methods = metadata?.federation_entity?.[field + "_auth_methods"];
							return (
								<div
									key={field}
									className="grid gap-x-4 gap-y-1 py-2.5 text-sm md:grid-cols-[minmax(12rem,1fr)_minmax(0,2fr)_auto] md:items-baseline"
								>
									<dt className="break-all font-mono text-xs">{field}</dt>
									<dd className="break-all text-muted-foreground">
										{url}
										{Array.isArray(methods) && methods.some((m) => m !== "none") && (
											<p className="text-xs">
												{methods.includes("none")
													? "Optional authentication"
													: "Authentication required"}{" "}
												· {methods.join(", ")}
											</p>
										)}
									</dd>
									{action && (
										<dd>
											<Link
												className="text-brand-600 underline dark:text-brand-400"
												to={
													toolUrl(action[1], entityId, anchor) + (action[2] ? `&${action[2]}` : "")
												}
											>
												{action[0]}
											</Link>
										</dd>
									)}
									{field === "federation_historical_keys_endpoint" && (
										<dd>
											<button
												type="button"
												className="text-brand-600 underline dark:text-brand-400"
												onClick={showKeys}
											>
												Inspect historical keys
											</button>
										</dd>
									)}
								</div>
							);
						})}
					</dl>
				) : (
					<p className="text-sm text-muted-foreground">No federation endpoints advertised.</p>
				)}
			</div>
		</section>
	);
}
