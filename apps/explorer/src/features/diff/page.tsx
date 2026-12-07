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
import { Skeleton, Tabs, TabsContent, TabsList, TabsTrigger } from "@oidfed/ui";
import { AlertTriangle, GitCompare } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { JsonTree } from "@/components/shared/json-tree";
import { usePageTitle } from "@/hooks/use-page-title";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { ResolvedMetadataDiff } from "../../components/shared/resolved-metadata-diff";
import { engine } from "../../lib/crypto.js";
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
		engine: engine,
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
	const [result, setResult] = useState<DiffResult | null>(null);

	const handleSubmit = useCallback(
		async (params: DiffParams) => {
			setLoading(true);
			setError(null);
			setResult(null);

			active.current?.abort();
			const controller = new AbortController();
			active.current = controller;
			const { httpTimeoutMs, maxChainDepth } = settings;

			try {
				const validated = validateEntityId(params.entityId);
				if (!validated.ok) throw new Error(validated.error.description);

				const httpClient = startLookup(params.entityId, () => void handleSubmit(params));
				const [taSetA, taSetB] = await Promise.all([
					buildTaSet(
						params.taA,
						httpTimeoutMs,
						controller.signal,
						httpClient,
						settings.trustAnchors.find((ta) => ta.entityId === params.taA)?.jwks,
					),
					buildTaSet(
						params.taB,
						httpTimeoutMs,
						controller.signal,
						httpClient,
						settings.trustAnchors.find((ta) => ta.entityId === params.taB)?.jwks,
					),
				]);

				const [resultA, resultB] = await Promise.all([
					discoverEntity(validated.value, taSetA, {
						httpTimeoutMs,
						maxChainDepth,
						httpClient,
						signal: controller.signal,
						engine: engine,
					}),
					discoverEntity(validated.value, taSetB, {
						httpTimeoutMs,
						maxChainDepth,
						httpClient,
						signal: controller.signal,
						engine: engine,
					}),
				]);

				if (!resultA.ok) throw new Error(`TA A: ${resultA.error.description}`);
				if (!resultB.ok) throw new Error(`TA B: ${resultB.error.description}`);
				const a = resultA.value.trustChain;
				const b = resultB.value.trustChain;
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
					<Skeleton className="h-8 w-48" />
					<Skeleton className="h-64 w-full" />
				</div>
			)}

			{error && (
				<div className="rounded-lg border border-destructive/50 bg-destructive/10 p-4 flex items-start gap-3">
					<AlertTriangle className="size-4 text-destructive-foreground shrink-0 mt-0.5" />
					<p className="text-sm text-destructive-foreground">{error}</p>
				</div>
			)}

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
								<span>Left: {result.taA}</span>
								<span>Right: {result.taB}</span>
							</div>
							<ResolvedMetadataDiff
								originalMetadata={result.resolvedA}
								resolvedMetadata={result.resolvedB}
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
