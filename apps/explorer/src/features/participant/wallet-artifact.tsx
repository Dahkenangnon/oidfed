/** Collect local trust evidence and display the scope of an individual Wallet verification. */
import { Button, Input, Textarea } from "@oidfed/ui";
import { useState } from "react";
import { AnchorSelect } from "@/components/shared/anchor-select";
import { JsonTree } from "@/components/shared/json-tree";
import { useSettings } from "@/hooks/use-settings";
import { useToolOperation } from "@/hooks/use-tool-operation";
import { anchorPin } from "@/lib/trust-evidence";
import { inspectWalletArtifact } from "./inspect-wallet-artifact";

const receiptLabels: Record<string, string> = {
	anchor: "Trust Anchor",
	issuer: "Credential Issuer",
	provider: "Wallet Provider",
	signer: "Signer",
	verifier: "Verifier",
	expiresAt: "Evidence expires",
	nonceCheck: "Nonce",
	mode: "Proof method",
	outerProof: "Surrounding issuance proof",
	verifiedSignatureIndex: "Verified signature index",
	scope: "Scope",
	checks: "Checks",
};
function describeFailure(message: string) {
	if (message.endsWith("Attestation status: 1"))
		return "The referenced status entry marks this attestation as invalid (1).";
	if (message.endsWith("Attestation status: 2"))
		return "The referenced status entry marks this attestation as suspended (2).";
	if (message.endsWith("Attestation status: cache_miss"))
		return "Status evidence is unavailable. Supply the referenced signed list with its original retrieval time.";
	return message;
}
export function WalletArtifact() {
	const [kind, setKind] = useState("attestation");
	return (
		<details className="explorer-options">
			<summary>Verify a signed wallet artifact offline</summary>
			<WalletArtifactForm key={kind} kind={kind} onKindChange={setKind} />
		</details>
	);
}
function WalletArtifactForm({
	kind,
	onKindChange,
}: {
	kind: string;
	onKindChange: (value: string) => void;
}) {
	const [settings] = useSettings();
	const op = useToolOperation<Awaited<ReturnType<typeof inspectWalletArtifact>>>();
	const [submitted, setSubmitted] = useState(false);
	const [proofMode, setProofMode] = useState("dedicated");
	const [storageSigner, setStorageSigner] = useState(false);
	return (
		<>
			<form
				className="mt-3 grid w-full gap-3"
				onChange={() => setSubmitted(false)}
				onSubmit={(e) => {
					e.preventDefault();
					const data = new FormData(e.currentTarget);
					setSubmitted(true);
					op.run("Offline wallet verification", async (options) =>
						inspectWalletArtifact(
							data,
							data.get("anchor") ? anchorPin(settings, String(data.get("anchor"))) : new Map(),
							options,
						),
					);
				}}
			>
				<label>
					Artifact
					<select
						name="kind"
						className="explorer-select"
						value={kind}
						onChange={(e) => onKindChange(e.target.value)}
					>
						<option value="attestation">Wallet Attestation</option>
						<option value="key">Key Attestation</option>
						<option value="proof">Wallet Attestation and instance proof</option>
						<option value="sd">SD-JWT VC issuer signature</option>
						<option value="vc">JWT VC issuer signature</option>
						<option value="multi">Multisigned DC API request</option>
						<option value="request">Signed verifier Request Object</option>
						<option value="dc">Signed DC API request</option>
					</select>
				</label>
				<label>
					{kind === "proof"
						? "Captured attestation and proof headers (JSON)"
						: kind === "multi"
							? "General JWS (JSON)"
							: kind === "sd"
								? "Serialized SD-JWT VC"
								: "Compact signed JWT"}
					<Textarea name="jwt" spellCheck={false} required maxLength={1048576} />
				</label>
				{kind === "key" && (
					<>
						<label>
							Credential Request proof type
							<select className="explorer-select" name="proofType">
								<option value="attestation">attestation</option>
								<option value="jwt">jwt (attestation in proof header)</option>
							</select>
						</label>
						<label>
							Wallet Provider Entity ID (if known)
							<Input name="provider" type="url" />
						</label>
						<label>
							<input
								type="checkbox"
								checked={storageSigner}
								onChange={(e) => setStorageSigner(e.target.checked)}
							/>{" "}
							Use an independently authorized key-storage signer
						</label>
						{storageSigner && (
							<label>
								Trusted signer public JWKS
								<Textarea name="storageKeys" required maxLength={65536} />
							</label>
						)}
					</>
				)}
				{["key", "attestation", "proof"].includes(kind) && !storageSigner && (
					<label>
						Authorized Wallet Provider signing keys
						<select className="explorer-select" name="providerKeySource">
							<option value="protocol">Provider protocol keys</option>
							<option value="federation">Federation Entity Keys</option>
						</select>
					</label>
				)}
				{kind === "key" && storageSigner ? (
					<label>
						Federation anchor for a supplied provider chain (optional)
						<select className="explorer-select" name="anchor">
							<option value="">No provider chain</option>
							{settings.trustAnchors
								.filter((a) => a.jwks)
								.map((a) => (
									<option key={a.entityId}>{a.entityId}</option>
								))}
						</select>
					</label>
				) : (
					<AnchorSelect initial={null} label="Artifact verification anchor" />
				)}
				{kind === "proof" && (
					<>
						<label>
							Proof method
							<select
								className="explorer-select"
								name="proofMode"
								value={proofMode}
								onChange={(e) => setProofMode(e.target.value)}
							>
								<option value="dedicated">Dedicated PoP</option>
								<option value="independent">Dedicated PoP and independent DPoP</option>
								<option value="combined">Combined DPoP</option>
							</select>
						</label>
						<label>
							Expected client ID
							<Input name="client" required />
						</label>
						{proofMode !== "dedicated" && (
							<>
								<label>
									HTTP method
									<Input name="httpMethod" defaultValue="POST" required />
								</label>
								<label>
									Receiving endpoint URI
									<Input type="url" name="endpoint" required />
								</label>
								<label>
									Expected DPoP nonce (optional)
									<Input name="dpopNonce" />
								</label>
							</>
						)}
					</>
				)}
				{kind === "multi" && (
					<label>
						Signature index (first is 0)
						<Input type="number" min={0} name="index" defaultValue="0" required />
					</label>
				)}
				{kind === "request" && (
					<label>
						Outer client_id
						<Input name="client" required />
					</label>
				)}
				{(kind === "dc" || kind === "multi") && (
					<label>
						Origin supplied by the platform
						<Input name="origin" type="url" required />
					</label>
				)}
				{!["sd", "vc"].includes(kind) && (
					<label>
						{kind === "proof"
							? "Receiving Authorization Server audience"
							: "Expected audience (optional)"}
						<Input name="audience" required={kind === "proof"} />
					</label>
				)}
				{!["attestation", "sd", "vc"].includes(kind) &&
					!(kind === "proof" && proofMode === "combined") && (
						<label>
							{kind === "proof"
								? "Expected PoP challenge (optional)"
								: kind === "key"
									? "Issuer nonce (optional)"
									: "Expected wallet nonce (optional)"}
							<Input name="nonce" />
						</label>
					)}
				<label>
					Supporting federation evidence (optional JSON)
					<Textarea
						name="evidence"
						maxLength={4194304}
						spellCheck={false}
						placeholder={
							'{"configurations":{"<entity ID>":"<JWT>"},"chains":{"<entity ID>":["<JWT>"]}}'
						}
					/>
				</label>
				<p className="text-xs text-muted-foreground">
					Verification runs in this tab. Supply the intermediate configurations for a multi-hop
					chain. For captured status, include status with attester, uri, jwt and retrievedAt (Unix
					seconds) in the evidence JSON.
				</p>
				<Button type="submit" disabled={op.loading}>
					Verify offline
				</Button>
			</form>
			{submitted && op.error && <p role="alert">{describeFailure(op.error)}</p>}
			{submitted && op.result && (
				<div>
					<p>
						{kind === "sd" || kind === "vc"
							? "Credential issuer binding verified"
							: "Verification result"}
					</p>
					<dl className="my-2 grid gap-x-3 text-sm sm:grid-cols-[auto_1fr]">
						{Object.entries(op.result)
							.filter(
								([key, value]) =>
									[
										"anchor",
										"issuer",
										"provider",
										"signer",
										"verifier",
										"expiresAt",
										"nonceCheck",
										"mode",
										"outerProof",
										"verifiedSignatureIndex",
										"scope",
										"checks",
									].includes(key) &&
									(typeof value === "number" || typeof value === "string"),
							)
							.map(([key, value]) => (
								<div key={key} className="contents">
									<dt>{receiptLabels[key]}</dt>
									<dd className="break-all">
										{key === "expiresAt"
											? new Date(Number(value) * 1000).toUTCString()
											: String(value)}
									</dd>
								</div>
							))}
					</dl>
					<details>
						<summary>Verified evidence</summary>
						<JsonTree data={op.result} />
					</details>
				</div>
			)}
		</>
	);
}
