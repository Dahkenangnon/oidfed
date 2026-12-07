/** Coordinate Trust Mark inspection, retrieval, listing and status checks. */

import { OidfedProgress, Skeleton, Tabs, TabsContent, TabsList, TabsTrigger } from "@oidfed/ui";
import { AlertTriangle, BadgeCheck } from "lucide-react";
import { useCallback, useState } from "react";
import { useSearchParams } from "react-router";
import { usePageTitle } from "@/hooks/use-page-title";
import { TrustMarkDetail } from "./components/trust-mark-detail";
import { TrustMarkFetchForm } from "./components/trust-mark-fetch-form";
import { TrustMarkInput } from "./components/trust-mark-input";
import { TrustMarkListPanel } from "./components/trust-mark-list-panel";
import { useTrustMarkInspect } from "./hooks/use-trust-mark-inspect";

interface FetchDefaults {
	issuer: string;
	trustMarkType: string;
	sub: string;
}

export function TrustMarkViewerPage() {
	usePageTitle("Trust Marks — OidFed Explorer");
	const [activeJwt, setActiveJwt] = useState<string | null>(null);
	const [params] = useSearchParams();
	const mode = params.get("mode");
	const [activeTab, setActiveTab] = useState(mode === "fetch" || mode === "list" ? mode : "paste");
	const [fetchDefaults, setFetchDefaults] = useState<FetchDefaults | null>(null);
	const { result, loading, error, inspect } = useTrustMarkInspect();

	const handleSubmit = useCallback(
		(jwt: string, expectedSubject: string) => {
			setActiveJwt(jwt);
			inspect(jwt, expectedSubject);
		},
		[inspect],
	);

	const handleFetched = useCallback(
		(jwt: string, expectedSubject: string) => {
			setActiveJwt(jwt);
			inspect(jwt, expectedSubject);
		},
		[inspect],
	);

	const handleListSelect = useCallback((issuer: string, trustMarkType: string, sub: string) => {
		setFetchDefaults({ issuer, trustMarkType, sub });
		setActiveTab("fetch");
	}, []);

	return (
		<div className="space-y-6">
			<div className="space-y-1">
				<div className="h-1 w-8 rounded-full bg-brand-500" />
				<h1 className="text-2xl font-semibold tracking-tight">Trust Mark Viewer</h1>
				<p className="text-sm text-muted-foreground">
					Inspect Trust Mark claims and delegation. Signature checks use keys fetched from the
					issuer’s Entity Configuration. With configured anchors, Explorer checks the issuer chain,
					accreditation policy and any required delegation for each anchor.
				</p>
			</div>

			<Tabs value={activeTab} onValueChange={setActiveTab}>
				<TabsList>
					<TabsTrigger value="paste">Paste JWT</TabsTrigger>
					<TabsTrigger value="fetch">Fetch from Issuer</TabsTrigger>
					<TabsTrigger value="list">List Issued</TabsTrigger>
				</TabsList>

				<TabsContent value="paste" className="mt-4">
					<TrustMarkInput
						initialSubject={params.get("subject") ?? ""}
						loading={loading}
						onSubmit={handleSubmit}
					/>
				</TabsContent>

				<TabsContent value="fetch" className="mt-4">
					<TrustMarkFetchForm
						key={
							fetchDefaults
								? `${fetchDefaults.issuer}-${fetchDefaults.trustMarkType}-${fetchDefaults.sub}`
								: "empty"
						}
						onFetched={handleFetched}
						initialIssuer={fetchDefaults?.issuer ?? params.get("entity") ?? undefined}
						initialTrustMarkType={fetchDefaults?.trustMarkType}
						initialSub={fetchDefaults?.sub ?? params.get("subject") ?? undefined}
					/>
				</TabsContent>

				<TabsContent value="list" className="mt-4">
					<TrustMarkListPanel
						initialSubject={params.get("subject") ?? undefined}
						initialIssuer={params.get("entity") ?? undefined}
						onSelect={handleListSelect}
					/>
				</TabsContent>
			</Tabs>

			{activeTab === "paste" && !loading && !error && !result && (
				<div className="flex flex-col items-center justify-center rounded-lg border border-dashed py-16">
					<div className="text-center space-y-2 text-muted-foreground">
						<BadgeCheck className="size-10 mx-auto opacity-40 dark:opacity-30" />
						<p className="text-sm">
							Paste a Trust Mark JWT above to decode, verify, and inspect it
						</p>
					</div>
				</div>
			)}

			{loading && (
				<div className="space-y-3">
					<OidfedProgress>Checking Trust Mark…</OidfedProgress>
					<Skeleton className="h-20 w-full" />
				</div>
			)}

			{error && (
				<div className="rounded-lg border border-destructive/50 bg-destructive/10 p-4 flex items-start gap-3">
					<AlertTriangle className="size-4 text-destructive-foreground shrink-0 mt-0.5" />
					<p className="text-sm text-destructive-foreground">{error}</p>
				</div>
			)}

			{result && activeJwt && !loading && <TrustMarkDetail result={result} jwt={activeJwt} />}
		</div>
	);
}
