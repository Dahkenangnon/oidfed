/** Manage Explorer settings and review imported configuration. */

import { validateEntityId } from "@oidfed/core";
import { type assertPublicJwk, ML_DSA_ALGORITHMS } from "@oidfed/crypto";
import {
	Alert,
	AlertDescription,
	Button,
	Card,
	CardContent,
	CardHeader,
	CardTitle,
	Input,
	Label,
} from "@oidfed/ui";
import {
	AlertTriangle,
	ArrowDownUp,
	Download,
	Palette,
	Plus,
	Shield,
	Trash2,
	Upload,
	Wifi,
} from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router";
import { ToolHeader } from "@/components/shared/tool-header";
import { usePageTitle } from "@/hooks/use-page-title";
import { useSettings } from "@/hooks/use-settings";
import { useTheme } from "@/hooks/use-theme";
import { downloadJson } from "@/lib/download";
import { blockedPin } from "@/lib/settings";
import { UrlImportPreview } from "./components/url-import-preview.js";
import { confirmPins, parseImportedSettings, parsePublicKeys } from "./lib/anchor-pins";

export function SettingsPage() {
	usePageTitle("Settings — OidFed Explorer");
	const [settings, update] = useSettings();
	const [theme, _cycleTheme] = useTheme();
	const [newAnchorUrl, setNewAnchorUrl] = useState("");
	const [showKeys, setShowKeys] = useState(false);
	const [newKeys, setNewKeys] = useState("");
	const [anchorError, setAnchorError] = useState("");
	const [importError, setImportError] = useState<string | null>(null);
	const [searchParams, setSearchParams] = useSearchParams();
	const importUrl = searchParams.get("import");

	const clearImportParam = () => {
		const next = new URLSearchParams(searchParams);
		next.delete("import");
		setSearchParams(next, { replace: true });
	};

	const addTrustAnchor = async () => {
		const trimmed = newAnchorUrl.trim();
		if (!trimmed) return;
		setAnchorError("");
		const id = validateEntityId(trimmed);
		if (!id.ok) {
			setAnchorError(id.error.description);
			return;
		}
		const existing = settings.trustAnchors.find((anchor) => anchor.entityId === id.value);
		if (existing && !newKeys.trim()) {
			setAnchorError("This anchor is already configured.");
			return;
		}
		let jwks: { keys: ReturnType<typeof assertPublicJwk>[] } | undefined;
		if (newKeys.trim()) {
			try {
				jwks = parsePublicKeys(JSON.parse(newKeys));
			} catch {
				setAnchorError("Enter a public federation JWKS with distinct key IDs.");
				return;
			}
		}
		const entry = { entityId: id.value, ...(jwks && { jwks }) };
		if ((existing || jwks) && !(await confirmPins(existing ? [existing] : [], [entry]))) return;
		update({
			trustAnchors: existing
				? settings.trustAnchors.map((anchor) => (anchor === existing ? entry : anchor))
				: [...settings.trustAnchors, entry],
		});
		setNewKeys("");
		setNewAnchorUrl("");
	};

	const removeTrustAnchor = async (index: number) => {
		const anchor = settings.trustAnchors[index];
		if (anchor && !(await confirmPins([anchor], []))) return;
		update({
			trustAnchors: settings.trustAnchors.filter((_: unknown, i: number) => i !== index),
		});
	};

	const handleExport = () => {
		downloadJson(settings, "oidfed-explorer-settings.json");
	};

	const handleImport = () => {
		const input = document.createElement("input");
		input.type = "file";
		input.accept = ".json";
		input.onchange = async () => {
			const file = input.files?.[0];
			if (!file) return;
			try {
				if (file.size > 1048576) throw new Error("Settings file exceeds 1 MiB");
				const raw = JSON.parse(await file.text());
				const parsed = parseImportedSettings(raw);
				if (raw && typeof raw === "object" && "entityId" in raw && "jwks" in raw) {
					const pin = parsed.trustAnchors[0];
					if (!pin) throw new Error("Missing anchor");
					const next = [...settings.trustAnchors.filter((a) => a.entityId !== pin.entityId), pin];
					if (await confirmPins(settings.trustAnchors, next)) update({ trustAnchors: next });
					return;
				}
				if (
					!(await confirmPins(settings.trustAnchors, parsed.trustAnchors)) ||
					!window.confirm("Replace Explorer settings with this file?")
				)
					return;
				update(parsed);
			} catch {
				setImportError("Invalid settings file. Please check the format and try again.");
			}
		};
		input.click();
	};

	return (
		<div className="space-y-6">
			<ToolHeader title="Settings">Configure the OIDFED Explorer</ToolHeader>

			{importUrl ? (
				<UrlImportPreview
					importUrl={importUrl}
					currentSettings={settings}
					onApplyMerge={async (next) => {
						if (!(await confirmPins(settings.trustAnchors, next.trustAnchors))) return false;
						update(next);
						return true;
					}}
					onApplyReplace={async (next) => {
						if (!(await confirmPins(settings.trustAnchors, next.trustAnchors))) return false;
						update(next);
						return true;
					}}
					onDismiss={clearImportParam}
				/>
			) : null}

			{/* Trust Anchors */}
			<Card>
				<CardHeader>
					<CardTitle className="flex items-center gap-2 text-sm">
						<Shield className="size-4 text-brand-500" />
						Trust Anchors
					</CardTitle>
					<p className="text-xs text-muted-foreground">
						Supply independently obtained public keys to pin an anchor. With just an Entity ID,
						Explorer can discover its keys over HTTPS.
					</p>
				</CardHeader>
				<CardContent className="space-y-4">
					{settings.trustAnchors.length > 0 ? (
						<ul className="space-y-2">
							{settings.trustAnchors.map((anchor, i) => (
								<li
									key={anchor.entityId}
									className="flex items-center gap-2 rounded-md px-2 py-1 hover:bg-muted/50 transition-colors"
								>
									<span className="text-xs text-muted-foreground w-4">{i + 1}.</span>
									<span className="flex-1 font-mono text-sm truncate">{anchor.entityId}</span>
									{anchor.jwks === blockedPin ? (
										<Button
											size="sm"
											variant="outline"
											onClick={() => {
												setNewAnchorUrl(anchor.entityId);
												setNewKeys("");
												setAnchorError(
													"This saved pin is blocked. Supply independently verified public keys to replace it.",
												);
												setShowKeys(true);
											}}
										>
											Repair pin
										</Button>
									) : (
										<span className="text-xs">{anchor.jwks ? "Pinned" : "HTTPS discovery"}</span>
									)}
									<Button
										aria-label={`Remove ${anchor.entityId}`}
										variant="ghost"
										size="icon"
										onClick={() => removeTrustAnchor(i)}
									>
										<Trash2 className="size-4 text-destructive" />
									</Button>
								</li>
							))}
						</ul>
					) : (
						<div className="flex flex-col items-center gap-2 rounded-lg border border-dashed py-6 text-muted-foreground">
							<Shield className="size-8 opacity-30" />
							<p className="text-sm">No trust anchors configured</p>
						</div>
					)}
					<details open={showKeys} onToggle={(event) => setShowKeys(event.currentTarget.open)}>
						<summary>Pin public Federation Entity Keys</summary>
						<label className="block text-sm">
							Public JWKS
							<textarea
								className="mt-1 block w-full rounded border bg-background p-2 font-mono"
								value={newKeys}
								onChange={(e) => setNewKeys(e.target.value)}
							/>
						</label>
					</details>
					{anchorError && <p role="alert">{anchorError}</p>}
					<div className="flex gap-2">
						<Input
							aria-label="Trust Anchor Entity ID"
							placeholder="https://trust-anchor.example.com"
							value={newAnchorUrl}
							onChange={(e) => setNewAnchorUrl(e.target.value)}
							onKeyDown={(e) => {
								if (e.key === "Enter") {
									e.preventDefault();
									addTrustAnchor();
								}
							}}
						/>
						<Button onClick={addTrustAnchor} disabled={!newAnchorUrl.trim()}>
							<Plus className="mr-2 size-4" />
							{settings.trustAnchors.some((a) => a.entityId === newAnchorUrl.trim())
								? "Update pin"
								: "Add"}
						</Button>
					</div>
				</CardContent>
			</Card>

			<fieldset className="space-y-2 rounded-lg border p-4">
				<legend className="px-1 font-medium">Federation statement algorithms</legend>
				<p className="text-sm text-muted-foreground">
					Classical algorithms are enabled. Select additional algorithms supported by your runtime.
				</p>
				<div className="flex flex-wrap gap-4">
					{ML_DSA_ALGORITHMS.map((alg) => (
						<label key={alg}>
							<input
								type="checkbox"
								checked={settings.mlDsaAlgorithms?.includes(alg) ?? false}
								onChange={(e) => {
									const selected = settings.mlDsaAlgorithms ?? [];
									update({
										mlDsaAlgorithms: e.target.checked
											? [...selected, alg]
											: selected.filter((a) => a !== alg),
									});
								}}
							/>{" "}
							{alg}
						</label>
					))}
				</div>
			</fieldset>
			{/* Theme */}
			<Card>
				<CardHeader>
					<CardTitle className="flex items-center gap-2 text-sm">
						<Palette className="size-4 text-brand-500" />
						Appearance
					</CardTitle>
					<p className="text-xs text-muted-foreground">Customize the look and feel</p>
				</CardHeader>
				<CardContent className="space-y-4">
					<div className="flex items-center justify-between">
						<span id="settings-theme" className="text-sm font-medium">
							Theme
						</span>
						<div
							role="group"
							aria-labelledby="settings-theme"
							className="flex gap-0.5 rounded-lg bg-muted p-0.5"
						>
							{(["light", "dark", "system"] as const).map((t) => (
								<Button
									key={t}
									aria-pressed={t === theme}
									variant="ghost"
									size="sm"
									className={
										theme === t ? "bg-brand-500 text-white hover:bg-brand-600 hover:text-white" : ""
									}
									onClick={() => update({ theme: t })}
								>
									{t.charAt(0).toUpperCase() + t.slice(1)}
								</Button>
							))}
						</div>
					</div>
					<div className="flex items-center justify-between">
						<Label htmlFor="settings-json-indent">JSON indent</Label>
						<Input
							id="settings-json-indent"
							type="number"
							min={1}
							max={8}
							value={settings.jsonIndent}
							onChange={(e) => update({ jsonIndent: Number(e.target.value) })}
							className="w-20"
						/>
					</div>
				</CardContent>
			</Card>

			{/* HTTP Settings */}
			<Card>
				<CardHeader>
					<CardTitle className="flex items-center gap-2 text-sm">
						<Wifi className="size-4 text-brand-500" />
						Network
					</CardTitle>
					<p className="text-xs text-muted-foreground">Adjust HTTP and chain resolution settings</p>
				</CardHeader>
				<CardContent className="space-y-4">
					<div className="flex items-center justify-between">
						<Label htmlFor="settings-http-timeout">HTTP Timeout (ms)</Label>
						<Input
							id="settings-http-timeout"
							type="number"
							min={1000}
							max={60000}
							step={1000}
							value={settings.httpTimeoutMs}
							onChange={(e) => update({ httpTimeoutMs: Number(e.target.value) })}
							className="w-28"
						/>
					</div>
					<p className="text-xs text-muted-foreground -mt-2">
						Time before a fetch request is aborted (1000–60000)
					</p>
					<div className="flex items-center justify-between">
						<Label htmlFor="settings-chain-depth">Max chain depth</Label>
						<Input
							id="settings-chain-depth"
							type="number"
							min={1}
							max={50}
							value={settings.maxChainDepth}
							onChange={(e) => update({ maxChainDepth: Number(e.target.value) })}
							className="w-20"
						/>
					</div>
					<p className="text-xs text-muted-foreground -mt-2">
						Maximum number of hops when resolving trust chains (1–50)
					</p>
				</CardContent>
			</Card>

			{/* Import/Export */}
			<Card>
				<CardHeader>
					<CardTitle className="flex items-center gap-2 text-sm">
						<ArrowDownUp className="size-4 text-brand-500" />
						Import / Export
					</CardTitle>
					<p className="text-xs text-muted-foreground">Backup or restore your configuration</p>
				</CardHeader>
				<CardContent className="space-y-3">
					<div className="flex flex-wrap gap-2">
						<Button variant="outline" onClick={handleExport}>
							<Download className="mr-2 size-4" />
							Export Settings
						</Button>
						<Button
							variant="outline"
							onClick={() => {
								setImportError(null);
								handleImport();
							}}
						>
							<Upload className="mr-2 size-4" />
							Import Settings
						</Button>
					</div>
					{importError && (
						<Alert variant="error">
							<AlertTriangle className="size-4" />
							<AlertDescription>{importError}</AlertDescription>
						</Alert>
					)}
				</CardContent>
			</Card>
		</div>
	);
}
