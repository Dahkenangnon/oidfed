/** Present an entity’s configuration, keys, metadata and Trust Marks for inspection. */

import { entityConfigurationUrl, validateEntityId } from "@oidfed/core";
import {
	Badge,
	Button,
	Card,
	CardContent,
	CardHeader,
	CardTitle,
	Skeleton,
	Tabs,
	TabsContent,
	TabsList,
	TabsTrigger,
} from "@oidfed/ui";
import { Building2, CircleAlert, CircleCheck, Download, FileSearch } from "lucide-react";
import { useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { CopyButton } from "@/components/shared/copy-button";
import { LookupProgress } from "@/components/shared/explorer-brand";
import { JwkTable } from "@/components/shared/jwk-table";
import { JwtViewer } from "@/components/shared/jwt-viewer";
import { usePageTitle } from "@/hooks/use-page-title";
import { useRouteEntityId } from "@/hooks/use-route-entity-id";
import { toolUrl } from "@/lib/navigation";
import { AdvertisedCapabilities } from "./components/advertised-capabilities";
import { AuthorityHints } from "./components/authority-hints";
import { EntityForm } from "./components/entity-form";
import { HistoricalKeys } from "./components/historical-keys";
import { MetadataTabs } from "./components/metadata-tabs";
import { TrustMarkIssuersPanel } from "./components/trust-mark-issuers";
import { TrustMarksPanel } from "./components/trust-marks-panel";
import { ValidationSteps } from "./components/validation-steps";
import { type DecodedEntityConfig, useEntityConfig } from "./hooks/use-entity-config";
import { useSignedJwks } from "./hooks/use-signed-jwks";

function SignedJwksCard({
	entityId,
	entityType,
	uri,
	issuerJwks,
}: {
	readonly entityId: string;
	readonly entityType: string;
	readonly uri: string;
	readonly issuerJwks: { keys: readonly Record<string, unknown>[] };
}) {
	const {
		keys,
		loading,
		error,
		signatureValid,
		fetch: fetchKeys,
	} = useSignedJwks(uri, issuerJwks, entityId, entityType);

	return (
		<Card>
			<CardHeader>
				<CardTitle className="text-sm">{entityType} — signed_jwks_uri</CardTitle>
			</CardHeader>
			<CardContent className="space-y-3">
				<div className="flex items-center gap-2 flex-wrap">
					<span className="text-muted-foreground font-mono text-xs truncate max-w-[400px]">
						{uri}
					</span>
					<Button variant="outline" size="sm" onClick={fetchKeys} disabled={loading}>
						<Download className="size-3.5 mr-1" />
						{loading ? "Fetching…" : "Fetch Signed JWKS"}
					</Button>
				</div>

				{signatureValid != null && (
					<Badge variant={signatureValid ? "success" : "error"} size="sm">
						{signatureValid ? "Signature valid" : "Signature invalid"}
					</Badge>
				)}

				{error && <p className="text-sm text-destructive">{error}</p>}

				{keys && keys.length > 0 && <JwkTable jwks={{ keys }} />}

				{keys && keys.length === 0 && (
					<p className="text-sm text-muted-foreground">No keys returned.</p>
				)}
			</CardContent>
		</Card>
	);
}

function extractSignedJwksUris(
	metadata: Record<string, unknown>,
): Array<{ entityType: string; uri: string }> {
	const result: Array<{ entityType: string; uri: string }> = [];
	for (const [entityType, meta] of Object.entries(metadata)) {
		if (meta && typeof meta === "object" && "signed_jwks_uri" in meta) {
			const uri = (meta as Record<string, unknown>).signed_jwks_uri;
			if (typeof uri === "string") {
				result.push({ entityType, uri });
			}
		}
	}
	return result;
}

function RequestDetails({ url, relayed }: { url: string; relayed: boolean | undefined }) {
	return (
		<details className="text-xs text-muted-foreground">
			<summary className="w-fit cursor-pointer">Request details</summary>
			<div className="mt-2 flex items-center gap-2">
				<p className="min-w-0 break-all">
					Discovery URL <code>{url}</code>
				</p>
				<CopyButton value={url} className="size-7 shrink-0" />
			</div>
			{relayed !== undefined && <p>{relayed ? "Server-side relay" : "Direct browser fetch"}</p>}
		</details>
	);
}

export function EntityInspectorPage() {
	usePageTitle("Entity Inspector — OidFed Explorer");
	const entityId = useRouteEntityId();
	return <InspectorLookup key={entityId} entityId={entityId} />;
}

function InspectorLookup({ entityId }: { entityId: string | undefined }) {
	const [params] = useSearchParams();
	const { data, relayed, rawJwt, loading, error, refetch, canRetryInOtherMode } =
		useEntityConfig(entityId);
	const id = entityId ? validateEntityId(entityId) : undefined;
	const details = id?.ok && (
		<RequestDetails url={entityConfigurationUrl(id.value)} relayed={relayed} />
	);
	return (
		<div className="min-w-0 space-y-5">
			<div className="space-y-1">
				<div className="h-1 w-8 rounded-full bg-brand-500" />
				<h1 className="text-2xl font-semibold tracking-tight">Entity Inspector</h1>
			</div>
			<EntityForm
				initialEntityId={entityId}
				loading={loading}
				failed={!!error}
				onRefetch={refetch}
			/>
			{!entityId && (
				<div className="flex items-center gap-3 rounded-lg border border-dashed p-5 text-sm text-muted-foreground">
					<FileSearch className="size-5 shrink-0" />
					Enter an Entity ID to inspect its federation configuration.
				</div>
			)}
			{loading && (
				<div className="space-y-3">
					<LookupProgress>Fetching Entity Configuration…</LookupProgress>
					<Skeleton className="h-24 w-full" />
				</div>
			)}
			{!loading && error && (
				<div className="space-y-3 rounded-lg border border-destructive/50 p-4">
					<div role="alert" className="space-y-1">
						<p className="font-semibold">
							{rawJwt ? "Configuration could not be decoded" : "Entity lookup failed"}
						</p>
						<p className="break-all font-mono text-xs">{entityId}</p>
						<p className="break-words text-sm">{error}</p>
						{canRetryInOtherMode && (
							<p className="text-sm">Open the lookup mode menu in the top bar to retry.</p>
						)}
					</div>
					{details}
					{rawJwt && (
						<details>
							<summary className="cursor-pointer text-sm">Received JWT</summary>
							<pre className="mt-2 whitespace-pre-wrap break-all text-xs">{rawJwt}</pre>
						</details>
					)}
				</div>
			)}
			{!loading && data && rawJwt && entityId && (
				<InspectionResult
					entityId={entityId}
					anchor={params.get("anchor")}
					data={data}
					rawJwt={rawJwt}
					details={details}
				/>
			)}
		</div>
	);
}

function InspectionResult({
	entityId,
	anchor,
	data,
	rawJwt,
	details,
}: {
	entityId: string;
	anchor: string | null;
	data: DecodedEntityConfig;
	rawJwt: string;
	details: React.ReactNode;
}) {
	const problem = data.validationErrors[0] ?? data.verificationError;
	const verified = problem == null;
	const [tab, setTab] = useState(verified ? "overview" : "validation");
	const tabList = useRef<HTMLDivElement>(null);
	const metadata = data.payload.metadata as Record<string, Record<string, unknown>> | undefined;
	const jwks = data.payload.jwks as { keys: readonly Record<string, unknown>[] } | undefined;
	const org = verified ? metadata?.federation_entity : undefined;
	const name = org?.display_name ?? org?.organization_name;
	const [logoFailed, setLogoFailed] = useState(false);
	function openTab(value: string) {
		setTab(value);
		tabList.current?.querySelector<HTMLButtonElement>(`[data-evidence="${value}"]`)?.focus();
	}
	return (
		<section className="min-w-0 space-y-4">
			<div className="space-y-3 rounded-lg border p-4">
				<div className="flex items-start gap-3">
					<div className="grid size-10 shrink-0 place-items-center rounded-md bg-muted">
						{typeof org?.logo_uri === "string" && !logoFailed ? (
							<img
								alt=""
								className="size-9 object-contain"
								src={org.logo_uri}
								onError={() => setLogoFailed(true)}
							/>
						) : (
							<Building2 className="size-5 text-muted-foreground" />
						)}
					</div>
					<div className="min-w-0">
						<h2 className="break-all text-lg font-semibold">
							{typeof name === "string" && name ? name : entityId}
						</h2>
						{typeof name === "string" && name && (
							<p className="break-all font-mono text-xs text-muted-foreground">{entityId}</p>
						)}
					</div>
				</div>
				<div className="border-t pt-3 text-sm">
					<div role="status">
						<p className="flex items-start gap-2 font-medium">
							{verified ? (
								<CircleCheck className="size-4 shrink-0 text-success" />
							) : (
								<CircleAlert className="size-4 shrink-0 text-destructive" />
							)}
							{verified
								? data.pinned
									? "Identity and self-signature verified against the configured pin"
									: "Identity and self-signature verified"
								: "Configuration verification failed"}
						</p>
						{problem && <p className="mt-1 break-words">{problem}</p>}
						{data.validationErrors.length > 0 && (
							<p className="text-muted-foreground">Self-signature not evaluated</p>
						)}
					</div>
					<div className="mt-1 flex flex-wrap items-baseline gap-x-4 gap-y-1">
						{verified && (
							<>
								<span className="text-muted-foreground">Trust chain not evaluated</span>
								<Link
									className="text-brand-600 underline dark:text-brand-400"
									to={toolUrl("/chain", entityId, anchor)}
								>
									Resolve trust chain
								</Link>
							</>
						)}
						<button type="button" className="underline" onClick={() => openTab("validation")}>
							View checks
						</button>
					</div>
				</div>
				<div className="flex flex-wrap items-baseline gap-x-5 gap-y-1">
					{typeof data.payload.exp === "number" && (
						<p className="text-xs text-muted-foreground">
							Expires {new Date(data.payload.exp * 1000).toUTCString()}
						</p>
					)}
					{details}
				</div>
			</div>
			<Tabs value={tab} onValueChange={setTab}>
				<div className="max-w-full overflow-x-auto">
					<TabsList ref={tabList} aria-label="Inspection evidence" variant="underline">
						{[
							["overview", "Overview"],
							["validation", "Validation"],
							["metadata", "Metadata"],
							["jwks", "JWKS"],
							["jwt", "JWT"],
						].map(([value, label]) => (
							<TabsTrigger key={value} data-evidence={value} value={value}>
								{label}
							</TabsTrigger>
						))}
					</TabsList>
				</div>
				<TabsContent value="overview" className="mt-4 space-y-4">
					{verified ? (
						<AdvertisedCapabilities
							metadata={metadata}
							entityId={entityId}
							anchor={anchor}
							showKeys={() => openTab("jwks")}
						/>
					) : (
						<p className="text-sm text-muted-foreground">
							See Validation for the failed checks and JWT for the received statement.
						</p>
					)}
					{verified && Array.isArray(data.payload.authority_hints) && (
						<AuthorityHints hints={data.payload.authority_hints as string[]} />
					)}
					{verified && Array.isArray(data.payload.trust_marks) && (
						<TrustMarksPanel
							entityId={entityId}
							trustMarks={
								data.payload.trust_marks as Array<{
									trust_mark_type: string;
									trust_mark: string;
								}>
							}
						/>
					)}
					{verified && (
						<TrustMarkIssuersPanel
							trustMarkIssuers={
								data.payload.trust_mark_issuers as Record<string, string[]> | undefined
							}
							trustMarkOwners={
								data.payload.trust_mark_owners as
									| Record<string, { sub: string; jwks: unknown }>
									| undefined
							}
						/>
					)}
				</TabsContent>

				<TabsContent value="metadata" className="mt-4">
					{verified && metadata ? (
						<MetadataTabs metadata={metadata} />
					) : (
						<p className="text-sm text-muted-foreground">
							{verified
								? "No metadata in this Entity Configuration."
								: "Inspect the received metadata in the JWT tab."}
						</p>
					)}
				</TabsContent>

				<TabsContent value="jwks" className="mt-4 space-y-4">
					{Array.isArray(jwks?.keys) && !data.validationErrors.length ? (
						<JwkTable jwks={jwks} />
					) : (
						<p className="text-sm text-muted-foreground">No JWKS found.</p>
					)}

					{verified &&
						metadata &&
						(() => {
							const signedJwksUris = extractSignedJwksUris(metadata);
							if (signedJwksUris.length === 0 || !jwks) return null;
							return signedJwksUris.map(({ entityType, uri }) => (
								<SignedJwksCard
									entityId={entityId}
									key={`${entityType}-${uri}`}
									entityType={entityType}
									uri={uri}
									issuerJwks={jwks}
								/>
							));
						})()}
					{verified && (
						<HistoricalKeys
							verifiedMetadata={metadata}
							entityId={entityId}
							endpoint={
								metadata?.federation_entity?.federation_historical_keys_endpoint as
									| string
									| undefined
							}
							issuerJwks={jwks}
						/>
					)}
				</TabsContent>

				<TabsContent value="jwt" className="mt-4">
					<JwtViewer jwt={rawJwt} contentType="application/entity-statement+jwt" />
				</TabsContent>

				<TabsContent value="validation" className="mt-4">
					<ValidationSteps
						header={data.header}
						payload={data.payload}
						schemaErrors={data.validationErrors}
						entityId={entityId}
						verificationError={data.verificationError}
					/>
				</TabsContent>
			</Tabs>
		</section>
	);
}
