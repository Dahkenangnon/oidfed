/** Resolve and compare metadata using the selected federation inputs. */

import {
	discoverEntity,
	fetchEntityConfiguration,
	type HttpClient,
	isOk,
	type JWKSet,
	JWKSetSchema,
	resolveMetadataPolicy,
	type TrustAnchorSet,
	validateEntityId,
} from "@oidfed/core";
import { OidfedProgress, Skeleton, Tabs, TabsContent, TabsList, TabsTrigger } from "@oidfed/ui";
import { AlertTriangle, GitCompare } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { JsonTree } from "@/components/shared/json-tree";
import { usePageTitle } from "@/hooks/use-page-title";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { ResolvedMetadataDiff } from "../../components/shared/resolved-metadata-diff";
import { federationCrypto } from "../../lib/crypto.js";
import { DiffForm } from "./components/diff-form";

interface DiffParams {
	readonly entityId: string;
	readonly taA: string;
	readonly taB: string;
}

interface DiffResult {
	readonly resolvedA: Record<string, Record<string, unknown>>;
	readonly resolvedB: Record<string, Record<string, unknown>>;
	readonly policyA: Record<string, unknown>;
	readonly policyB: Record<string, unknown>;
	readonly taA: string;
	readonly taB: string;
}

async function buildTaSet(
	taEntityId: string,
	httpTimeoutMs: number,
	signal: AbortSignal,
	httpClient: HttpClient,
	pin: unknown,
): Promise<TrustAnchorSet> {
	const validated = validateEntityId(taEntityId);
	if (!validated.ok) throw new Error(validated.error.description);

	if (pin !== undefined) {
		const parsed = JWKSetSchema.safeParse(pin);
		if (!parsed.success) throw new Error("Invalid pinned anchor keys");
		return new Map([[taEntityId, { jwks: parsed.data }]]);
	}
	const ecResult = await fetchEntityConfiguration(validated.value, {
		httpClient,
		httpTimeoutMs,
		signal,
		...federationCrypto(),
	});
	if (!ecResult.ok) throw new Error(`Failed to fetch TA EC: ${ecResult.error.description}`);

	const decoded = await verifyConfiguration(ecResult.value, validated.value);
	if (!decoded.ok) throw new Error(`Failed to decode TA EC: ${decoded.error.description}`);

	return new Map<string, { jwks: JWKSet }>([[taEntityId, { jwks: decoded.value.payload.jwks }]]);
}

export function MetadataDiffPage() {
	usePageTitle("Metadata Diff — OidFed Explorer");
	const [settings] = useSettings();
	const active = useRef<AbortController | null>(null);
	useEffect(() => () => active.current?.abort(), []);
	const startLookup = usePublicLookup();
	const [loading, setLoading] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [partial, setPartial] = useState<{ anchor: string; metadata: unknown }[]>([]);
	const [result, setResult] = useState<DiffResult | null>(null);

	const handleSubmit = useCallback(
		async (params: DiffParams) => {
			setLoading(true);
			setError(null);
			setResult(null);
			setPartial([]);

			active.current?.abort();
			const controller = new AbortController();
			active.current = controller;
			const { httpTimeoutMs, maxChainDepth } = settings;

			try {
				const validated = validateEntityId(params.entityId);
				if (!validated.ok) throw new Error(validated.error.description);

				const httpClient = startLookup(params.entityId, () => void handleSubmit(params));
				const compareSide = async (anchor: string) => {
					const pin = settings.trustAnchors.find((ta) => ta.entityId === anchor)?.jwks;
					const taSet = await buildTaSet(anchor, httpTimeoutMs, controller.signal, httpClient, pin);
					const discovered = await discoverEntity(validated.value, taSet, {
						httpTimeoutMs,
						maxChainDepth,
						httpClient,
						signal: controller.signal,
						...federationCrypto(),
					});
					if (!discovered.ok) throw new Error(discovered.error.description);
					return discovered.value.trustChain;
				};
				const sides = await Promise.allSettled([compareSide(params.taA), compareSide(params.taB)]);
				if (controller.signal.aborted) return;
				const [left, right] = sides;
				if (left.status === "rejected" || right.status === "rejected") {
					const ids = [params.taA, params.taB];
					setPartial(
						sides.flatMap((r, i) =>
							r.status === "fulfilled"
								? [
										{
											anchor: i === 0 ? params.taA : params.taB,
											metadata: r.value.resolvedMetadata,
										},
									]
								: [],
						),
					);
					setError(
						sides
							.flatMap((r, i) =>
								r.status === "rejected" ? [`${ids[i]}: ${String(r.reason)}`] : [],
							)
							.join("\n"),
					);
					return;
				}
				const a = left.value,
					b = right.value;
				const resolvedA = a.resolvedMetadata;
				const resolvedB = b.resolvedMetadata;
				const policyResultA = resolveMetadataPolicy(a.statements.slice(1, -1));
				const policyResultB = resolveMetadataPolicy(b.statements.slice(1, -1));
				if (controller.signal.aborted) return;
				setResult({
					resolvedA,
					resolvedB,
					policyA:
						policyResultA && isOk(policyResultA)
							? (policyResultA.value as Record<string, unknown>)
							: {},
					policyB:
						policyResultB && isOk(policyResultB)
							? (policyResultB.value as Record<string, unknown>)
							: {},
					taA: params.taA,
					taB: params.taB,
				});
			} catch (err) {
				if (!controller.signal.aborted)
					setError(err instanceof Error ? err.message : "Unknown error");
			} finally {
				if (!controller.signal.aborted) setLoading(false);
			}
		},
		[settings, startLookup],
	);

	return (
		<div className="space-y-6">
			<div className="space-y-1">
				<div className="h-1 w-8 rounded-full bg-brand-500" />
				<h1 className="text-2xl font-semibold tracking-tight">Metadata Diff</h1>
				<p className="text-sm text-muted-foreground">
					Compare resolved metadata for the same entity via two different trust anchors
				</p>
			</div>

			<DiffForm loading={loading} onSubmit={handleSubmit} />

			{!loading && !error && !result && (
				<div className="flex flex-col items-center justify-center rounded-lg border border-dashed py-16">
					<div className="text-center space-y-2 text-muted-foreground">
						<GitCompare className="size-10 mx-auto opacity-40 dark:opacity-30" />
						<p className="text-sm">
							Select an entity and two trust anchors above to compare resolved metadata
						</p>
					</div>
				</div>
			)}

			{loading && (
				<div className="space-y-3">
					<OidfedProgress>Comparing metadata…</OidfedProgress>
					<Skeleton className="h-64 w-full" />
				</div>
			)}

			{error && (
				<div className="rounded-lg border border-destructive/50 bg-destructive/10 p-4 flex items-start gap-3">
					<AlertTriangle className="size-4 text-destructive-foreground shrink-0 mt-0.5" />
					<p className="text-sm text-destructive-foreground">{error}</p>
				</div>
			)}

			{partial.map((row) => (
				<details key={row.anchor} className="rounded border p-3">
					<summary>Resolved metadata via {row.anchor}</summary>
					<JsonTree data={row.metadata} />
				</details>
			))}
			{result && !loading && (
				<Tabs defaultValue="diff">
					<TabsList>
						<TabsTrigger value="diff">Diff</TabsTrigger>
						<TabsTrigger value="policy-a">Policy via TA A</TabsTrigger>
						<TabsTrigger value="policy-b">Policy via TA B</TabsTrigger>
					</TabsList>

					<TabsContent value="diff" className="mt-4">
						<div className="space-y-2">
							<div className="flex flex-wrap gap-4 text-xs text-muted-foreground font-mono">
								<span>
									Left: {result.taA} ·{" "}
									{settings.trustAnchors.some(
										(a) => a.entityId === result.taA && a.jwks !== undefined,
									)
										? "Configured pin"
										: "HTTPS-discovered keys"}
								</span>
								<span>
									Right: {result.taB} ·{" "}
									{settings.trustAnchors.some(
										(a) => a.entityId === result.taB && a.jwks !== undefined,
									)
										? "Configured pin"
										: "HTTPS-discovered keys"}
								</span>
							</div>
							<ResolvedMetadataDiff
								originalMetadata={result.resolvedA}
								resolvedMetadata={result.resolvedB}
								leftTitle={result.taA}
								rightTitle={result.taB}
							/>
						</div>
					</TabsContent>

					<TabsContent value="policy-a" className="mt-4">
						<JsonTree data={result.policyA} collapsed={2} />
					</TabsContent>

					<TabsContent value="policy-b" className="mt-4">
						<JsonTree data={result.policyB} collapsed={2} />
					</TabsContent>
				</Tabs>
			)}
		</div>
	);
}
