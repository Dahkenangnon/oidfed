/** Browse immediate subordinates or search an advertised or independent entity collection. */
import {
	fetchEntityCollection,
	fetchEntityConfiguration,
	fetchExtendedSubordinatesList,
	validateEntityId,
} from "@oidfed/core";
import { Button, Input } from "@oidfed/ui";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { LookupProgress } from "@/components/shared/explorer-brand";
import { JsonTree } from "@/components/shared/json-tree";
import { useToolOperation } from "@/hooks/use-tool-operation";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { lookupClient } from "@/lib/lookup-client";
import { toolUrl } from "@/lib/navigation";
import { walletTypes } from "@/lib/participant";
import { requireResult } from "@/lib/trust-evidence";
import { DirectoryCapture } from "./directory-capture";
import { SubordinateListingPage } from "./page";
import { Relationship } from "./relationship";

const modes = {
	list: "Immediate subordinates",
	extended: "Extended listing",
	collection: "Entity collection",
	independent: "Independent collection",
};
type Mode = keyof typeof modes;
type Page = {
	observedAt: string;
	filters: Record<string, FormDataEntryValue>;
	cursor?: string | undefined;
	rows: { id: string; details: unknown }[];
	next?: string | undefined;
	endpoint: string;
	updated?: number | undefined;
	warnings: string[];
};
export function DirectoryPage({ wallet = false }: { wallet?: boolean }) {
	const [params, setParams] = useSearchParams();
	const source = params.get("source");
	const mode: Mode =
		source && Object.hasOwn(modes, source) ? (source as Mode) : wallet ? "collection" : "list";
	return (
		<section className="space-y-5">
			<header className="space-y-1">
				<h1 className="text-2xl font-semibold">
					{wallet ? "Discover wallet participants" : "Browse Entities"}
				</h1>
				<p className="text-sm text-muted-foreground">
					Choose a listing supported by the deployment. Open a participant to inspect its trust
					evidence.
				</p>
			</header>
			<label className="grid max-w-sm gap-1 text-sm">
				Directory source
				<select
					value={mode}
					className="rounded border bg-background p-2"
					onChange={(e) => {
						const next = new URLSearchParams(params);
						next.set("source", e.target.value);
						setParams(next);
					}}
				>
					{Object.entries(modes).map(([key, label]) => (
						<option key={key} value={key}>
							{label}
						</option>
					))}
				</select>
			</label>
			{mode === "list" ? (
				<SubordinateListingPage />
			) : (
				<PagedDirectory key={mode} mode={mode} wallet={wallet} />
			)}
		</section>
	);
}
function PagedDirectory({ mode, wallet }: { mode: Exclude<Mode, "list">; wallet: boolean }) {
	const [params] = useSearchParams();
	const op = useToolOperation<Page>();
	const [criteria, setCriteria] = useState<FormData | null>(null);
	function load(data: FormData, from?: string) {
		const entity = String(data.get("entity")).trim();
		const anchor = String(data.get("anchor") || "").trim();
		const filter = String(data.get("role") || "").trim();
		const mark = String(data.get("mark") || "").trim();
		op.run(entity, async (options) => {
			let endpoint = entity;
			if (mode !== "independent") {
				const jwt = requireResult(
					await fetchEntityConfiguration(requireResult(validateEntityId(entity)), options),
				);
				const ec = requireResult(await verifyConfiguration(jwt, entity));
				const name =
					mode === "extended"
						? "federation_extended_list_endpoint"
						: "federation_collection_endpoint";
				const field = ec.payload.metadata?.federation_entity?.[name];
				if (typeof field !== "string")
					throw new Error(
						`This entity does not advertise ${name}. Choose another directory source.`,
					);
				endpoint = field;
			}
			if (from !== undefined && op.result && op.result.endpoint !== endpoint)
				throw new Error(
					"The directory endpoint changed. Submit the filters again to start a new listing.",
				);
			const words = (field: string) =>
				String(data.get(field) || "")
					.trim()
					.split(/\s+/)
					.filter(Boolean);
			const selectors = {
				...(data.get("limit") && { limit: Number(data.get("limit")) }),
				...(filter && { entityType: words("role") }),
				...(mark && { trustMarkType: words("mark") }),
				...(from !== undefined && { from }),
			};
			if (mode === "extended") {
				const page = requireResult(
					await fetchExtendedSubordinatesList(
						endpoint,
						{
							...selectors,
							...Object.fromEntries(
								["auditTimestamps", "trustMarked", "intermediate"]
									.filter((k) => data.get(k))
									.map((k) => [k, data.get(k) === "true"]),
							),
							...(data.get("claims") && { claims: words("claims") }),
							...(data.get("after") && { updatedAfter: Number(data.get("after")) }),
							...(data.get("before") && { updatedBefore: Number(data.get("before")) }),
						},
						options,
					),
				);
				return {
					cursor: from,
					observedAt: new Date().toISOString(),
					filters: Object.fromEntries(data),
					endpoint,
					warnings: [
						...(selectors.limit && page.immediate_subordinate_entities.length > selectors.limit
							? ["The response exceeds the requested page size."]
							: []),
						...(data.get("auditTimestamps") === "true" &&
						page.immediate_subordinate_entities.some(
							(row) => row.registered === undefined || row.updated === undefined,
						)
							? ["Requested audit timestamps are missing from one or more entries."]
							: []),
					],
					rows: page.immediate_subordinate_entities.map((row) => ({ id: row.id, details: row })),
					next: page.next,
				};
			}
			const query = String(data.get("query") || "").trim();
			const page = requireResult(
				await fetchEntityCollection(
					endpoint,
					{
						...selectors,
						...(anchor && { trustAnchor: anchor }),
						...(query && { query }),
						...(data.get("entityClaims") && { entityClaims: words("entityClaims") }),
						...(data.get("infoClaims") && { infoClaims: words("infoClaims") }),
						...(data.get("locale") && { locale: words("locale") }),
					},
					mode === "independent"
						? { ...options, httpClient: lookupClient(false, () => {}, [], options.signal) }
						: options,
				),
			);
			return {
				cursor: from,
				observedAt: new Date().toISOString(),
				filters: Object.fromEntries(data),
				endpoint,
				updated: page.last_updated,
				warnings: [
					...(selectors.limit && page.entities.length > selectors.limit
						? ["The collection exceeded the requested limit."]
						: []),
					...(from !== undefined && op.result?.updated !== page.last_updated
						? ["The collection changed between pages. Submit again for a fresh listing."]
						: []),
				],
				rows: page.entities.map((row) => ({ id: row.entity_id, details: row })),
				next: page.next,
			};
		});
	}
	return (
		<>
			<form
				className="grid max-w-2xl gap-3"
				onSubmit={(e) => {
					e.preventDefault();
					const data = new FormData(e.currentTarget);
					setCriteria(data);
					load(data);
				}}
			>
				<label>
					{mode === "independent"
						? "Collection URL (direct browser access)"
						: "Authority Entity ID"}
					<Input
						name="entity"
						type="url"
						required
						defaultValue={mode === "independent" ? "" : params.get("entity") || ""}
					/>
				</label>
				{mode !== "extended" && (
					<>
						<label>
							Trust Anchor Entity ID (optional)
							<Input name="anchor" type="url" defaultValue={params.get("anchor") || ""} />
						</label>
						<label>
							Search terms
							<Input name="query" />
						</label>
					</>
				)}
				<div className="grid gap-3 sm:grid-cols-2">
					<label>
						Entity type
						<Input name="role" list="directory-roles" />
					</label>
					<datalist id="directory-roles">
						{(wallet
							? walletTypes
							: ["federation_entity", "openid_provider", "openid_relying_party", ...walletTypes]
						).map((type) => (
							<option key={type}>{type}</option>
						))}
					</datalist>
					<label>
						Trust Mark type
						<Input name="mark" />
					</label>
				</div>
				<details className="rounded border px-3 py-2 text-sm">
					<summary>Additional filters</summary>
					<div className="mt-2 grid gap-3 sm:grid-cols-2">
						<p className="sm:col-span-2 text-muted-foreground">
							Separate multiple entity types, Trust Mark types and claim names with spaces.
						</p>
						{mode === "extended" ? (
							<>
								{Object.entries({
									auditTimestamps: "Audit timestamps",
									trustMarked: "Trust marked",
									intermediate: "Intermediate",
								}).map(([field, label]) => (
									<label key={field} className="grid">
										{label}
										<select name={field} className="rounded border bg-background p-2">
											<option value="">Unspecified</option>
											<option value="true">Yes</option>
											<option value="false">No</option>
										</select>
									</label>
								))}
								<label>
									Subordinate Statement claims
									<Input name="claims" />
								</label>
								<label>
									Updated after (Unix seconds)
									<Input name="after" type="number" min="0" />
								</label>
								<label>
									Updated before (Unix seconds)
									<Input name="before" type="number" min="0" />
								</label>
							</>
						) : (
							<>
								<label>
									Entity claims
									<Input name="entityClaims" />
								</label>
								<label>
									Informational claims
									<Input name="infoClaims" />
								</label>
								<label>
									Language tags
									<Input name="locale" placeholder="en fr" />
								</label>
							</>
						)}
					</div>
				</details>
				<label>
					Results per page
					<Input type="number" name="limit" min="1" placeholder="Server default" />
				</label>
				<Button type="submit" className="justify-self-start">
					List participants
				</Button>
			</form>
			{op.loading && <LookupProgress>Loading directory…</LookupProgress>}
			{op.error && <p role="alert">{op.error}</p>}
			{op.result && (
				<div className="space-y-3">
					<p className="break-all text-sm">
						{op.result.rows.length} entries · {op.result.endpoint}
					</p>
					<DirectoryCapture
						scope={{
							mode,
							endpoint: op.result.endpoint,
							filters: op.result.filters,
							cursor: op.result.cursor,
						}}
						observedAt={op.result.observedAt}
						ids={op.result.rows.map((row) => row.id)}
					/>
					{op.result.updated !== undefined && (
						<p>Collection updated {new Date(op.result.updated * 1000).toUTCString()}</p>
					)}
					{op.result.warnings.map((w) => (
						<p role="status" key={w}>
							{w}
						</p>
					))}
					{op.result.rows.length ? (
						<table className="w-full text-left text-sm">
							<thead>
								<tr>
									<th>Entity ID</th>
									<th>Directory data</th>
								</tr>
							</thead>
							<tbody>
								{op.result.rows.map((row) => (
									<tr key={row.id} className="border-t">
										<td className="break-all py-2">
											<Link
												className="underline"
												to={toolUrl(
													wallet ? "/wallet" : "/entity",
													row.id,
													String(criteria?.get("anchor") || ""),
												)}
											>
												{row.id}
											</Link>
											<Relationship
												subject={row.id}
												authority={
													mode === "extended" ? String(criteria?.get("entity") ?? "") : undefined
												}
											/>
										</td>
										<td>
											<details>
												<summary>Details</summary>
												<JsonTree data={row.details} />
											</details>
										</td>
									</tr>
								))}
							</tbody>
						</table>
					) : (
						<p>No participants match these filters.</p>
					)}
					{op.result.next !== undefined && criteria && (
						<Button onClick={() => load(criteria, op.result?.next)}>Next page</Button>
					)}
				</div>
			)}
		</>
	);
}
