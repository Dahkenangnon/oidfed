/** Examine OIDC and Wallet participants using their federation trust evidence. */
import { Button, Input } from "@oidfed/ui";
import { useEffect } from "react";
import { Link, useSearchParams } from "react-router";
import { AnchorSelect } from "@/components/shared/anchor-select";
import { LookupProgress } from "@/components/shared/explorer-brand";
import { JsonTree } from "@/components/shared/json-tree";
import { useSettings } from "@/hooks/use-settings";
import { useToolOperation } from "@/hooks/use-tool-operation";
import { toolUrl } from "@/lib/navigation";
import { inspectParticipant, registrationMethods, walletRelationship } from "@/lib/participant";

import { WalletArtifact } from "./wallet-artifact";

type Participant = Awaited<ReturnType<typeof inspectParticipant>>;
export function ParticipantPage({
	profile,
	compare = false,
}: {
	profile: "wallet" | "oidc";
	compare?: boolean;
}) {
	const [params, setParams] = useSearchParams();
	const [settings] = useSettings();
	const operation =
		useToolOperation<
			(
				| { value: Participant; error?: undefined }
				| { value?: undefined; error: string; id: string }
			)[]
		>();
	const { run } = operation;
	const entity = params.get("entity"),
		anchor = params.get("anchor"),
		peer = profile === "wallet" ? params.get("related") : params.get("op"),
		kind = params.get("kind") === "server" ? "server" : "provider",
		expectedRole = params.get("role");
	useEffect(() => {
		if (!entity || !anchor || (compare && !peer)) return;
		const ids =
			(compare || profile === "wallet") && peer && peer !== entity ? [entity, peer] : [entity];
		run(entity, (options) =>
			Promise.all(
				ids.map(async (id) => {
					try {
						return { value: await inspectParticipant(profile, id, anchor, settings, options) };
					} catch (error) {
						return {
							id,
							error: error instanceof Error ? error.message : "Participant lookup failed",
						};
					}
				}),
			),
		);
	}, [entity, anchor, peer, compare, run, profile, settings]);
	const rp = operation.result?.[0]?.value,
		op = peer === entity ? rp : operation.result?.[1]?.value;
	const sharedMethods = compare && rp && op ? registrationMethods(rp, op) : undefined;
	const title = compare
		? "Compare RP and OP trust"
		: profile === "wallet"
			? "Wallet participant trust"
			: "OpenID Connect participant trust";
	return (
		<section className="space-y-5">
			<h1 className="text-2xl font-semibold">{title}</h1>
			<p className="text-muted-foreground">
				{compare
					? "Validate both participants against the same pinned anchor and compare advertised registration methods."
					: "Resolve a participant to your pinned anchor and check its effective role metadata."}
			</p>
			<form
				className="grid max-w-2xl gap-3"
				onSubmit={(event) => {
					event.preventDefault();
					const next = new URLSearchParams();
					for (const [key, value] of new FormData(event.currentTarget))
						if (typeof value === "string" && value.trim()) next.set(key, value.trim());
					setParams(next);
				}}
			>
				{expectedRole && <input type="hidden" name="role" value={expectedRole} />}
				<label>
					{compare ? "Relying Party Entity ID" : "Entity ID"}
					<Input name="entity" type="url" required defaultValue={params.get("entity") || ""} />
				</label>
				{compare && (
					<label>
						OpenID Provider Entity ID
						<Input name="op" type="url" defaultValue={peer || ""} required />
					</label>
				)}
				{profile === "wallet" && (
					<details open={Boolean(peer)}>
						<summary>Check a related participant</summary>
						<div className="grid gap-2 sm:grid-cols-2">
							<label>
								Relationship
								<select
									className="block rounded border bg-background p-2"
									name="kind"
									defaultValue={kind}
								>
									<option value="provider">Verifier Provider</option>
									<option value="server">Authorization Server</option>
								</select>
							</label>
							<label>
								Related Entity ID
								<Input name="related" type="url" defaultValue={peer ?? ""} />
							</label>
						</div>
					</details>
				)}
				<AnchorSelect initial={params.get("anchor")} />
				<Button className="justify-self-start" type="submit">
					Check trust
				</Button>
			</form>
			{operation.loading && <LookupProgress>Validating federation evidence…</LookupProgress>}
			{operation.error && <p role="alert">{operation.error}</p>}
			{rp && op && profile === "wallet" && (
				<p role="status" className="rounded border p-3">
					{walletRelationship(rp, op, kind)}
				</p>
			)}
			{compare && rp && op && (
				<p>
					Shared advertised registration methods:{" "}
					{sharedMethods
						? sharedMethods.join(", ") || "None"
						: "Cannot compare. Both participants need valid role metadata and published registration methods."}
				</p>
			)}
			{operation.result?.map((outcome, i) => {
				if (!outcome.value)
					return (
						<p role="alert" key={outcome.id}>
							{outcome.id} · {outcome.error}
						</p>
					);
				const item = outcome.value;
				return (
					<article key={i === 0 ? "first" : "second"} className="space-y-2 rounded-lg border p-4">
						<h2 className="break-all font-semibold">{item.entity}</h2>
						<p>
							Chain validated to {item.anchor} · Expires{" "}
							{new Date(item.expiresAt * 1000).toISOString()}
						</p>
						{i === 0 &&
							params.get("role") &&
							!item.roles.some((role) => role.type === params.get("role")) && (
								<p role="alert">
									The expected {params.get("role")} role is absent from the effective metadata.
								</p>
							)}
						{!item.roles.length && <p>No applicable role metadata on this chain.</p>}
						{item.roles.map((role) => (
							<details key={role.type}>
								<summary>
									{role.type} · {role.issues.length ? "Metadata needs attention" : "Metadata valid"}
								</summary>
								{role.issues.map((issue) => (
									<p key={issue}>{issue}</p>
								))}
								<JsonTree data={role.metadata} />
							</details>
						))}
						{item.roles.flatMap((role) => {
							const servers =
								role.type === "openid_credential_issuer"
									? (role.metadata.authorization_servers ?? [item.entity])
									: undefined;
							const providers =
								role.type === "openid_credential_verifier"
									? (role.metadata.credential_verifier_providers ??
										(item.roles.some((r) => r.type === "openid_credential_verifier_provider")
											? [item.entity]
											: undefined))
									: undefined;
							const related = servers ?? providers;
							if (!Array.isArray(related)) return [];
							return related
								.filter((id): id is string => typeof id === "string")
								.map((id) => (
									<p key={role.type + id}>
										<Link
											className="underline"
											to={`${toolUrl("/wallet", item.entity, item.anchor)}&related=${encodeURIComponent(id)}&kind=${servers ? "server" : "provider"}`}
										>
											Check {servers ? "Authorization Server" : "Verifier Provider"}: {id}
										</Link>
									</p>
								));
						})}
						{item.marks.length > 0 && (
							<details>
								<summary>Trust Mark evaluations</summary>
								<JsonTree data={item.marks} />
							</details>
						)}
						<Link className="underline" to={toolUrl("/chain", item.entity, item.anchor)}>
							Inspect trust chain
						</Link>
					</article>
				);
			})}
			{profile === "wallet" && <WalletArtifact />}
		</section>
	);
}
