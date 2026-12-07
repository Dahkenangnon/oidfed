/** Configure a session-only test identity and confirm what an authenticated lookup will disclose. */
import { Button, Input, Textarea } from "@oidfed/ui";
import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { extensionMethods, credentialSession as session } from "@/lib/endpoint-credentials";

export function ClientCredentials() {
	useSyncExternalStore(session.subscribe, session.snapshot);
	const loading = useRef<AbortController | null>(null);
	useEffect(() => () => loading.current?.abort(), []);
	const dialog = useRef<HTMLDialogElement>(null);
	const input = useRef<HTMLTextAreaElement>(null);
	const file = useRef<HTMLInputElement>(null);
	const [id, setId] = useState("");
	const [error, setError] = useState("");
	const intent = session.request(),
		client = session.current();
	function clear() {
		loading.current?.abort();
		if (input.current) input.current.value = "";
		if (file.current) file.current.value = "";
		setError("");
	}
	return (
		<>
			<Button
				size="sm"
				variant="outline"
				className={intent && !intent.optional ? "border-amber-500" : ""}
				onClick={() => dialog.current?.showModal()}
			>
				{intent && !intent.optional ? "Authentication required" : "Client credentials"}
			</Button>
			<dialog
				ref={dialog}
				onClose={() => {
					clear();
					for (const form of dialog.current?.querySelectorAll("form") ?? []) form.reset();
				}}
				aria-label="Client credentials"
				className="fixed inset-0 m-auto max-h-[90vh] w-[min(30rem,94vw)] space-y-3 overflow-auto rounded-lg border bg-background p-5 text-foreground backdrop:bg-black/40"
			>
				<h2 className="text-lg font-semibold">Client credentials</h2>
				{client ? (
					<div className="space-y-2 break-all text-sm">
						<p>{client.clientId}</p>
						<p>
							{client.key.alg} · {client.key.kid}
						</p>
						<code>{client.fingerprint}</code>
						<div>
							<Button
								variant="outline"
								onClick={() => {
									session.forget();
									clear();
								}}
							>
								Forget credentials
							</Button>
						</div>
					</div>
				) : (
					(!intent || intent.target.methods?.includes("private_key_jwt")) && (
						<form
							className="grid gap-2"
							onSubmit={async (e) => {
								e.preventDefault();
								try {
									loading.current?.abort();
									const controller = new AbortController();
									loading.current = controller;
									const f = file.current?.files?.[0];
									if (f && f.size > 65536) throw new Error();
									await session.load(
										id.trim(),
										f ? await f.text() : (input.current?.value ?? ""),
										controller.signal,
									);
									clear();
								} catch {
									setError(
										"Check the client Entity ID and private signing JWK, including its kid and alg.",
									);
								}
							}}
						>
							<label>
								Client Entity ID
								<Input type="url" value={id} onChange={(e) => setId(e.target.value)} required />
							</label>
							<label>
								Test private JWK file
								<Input type="file" ref={file} accept=".json,.jwk" />
							</label>
							<label>
								Or paste private JWK
								<Textarea ref={input} maxLength={65536} autoComplete="off" spellCheck={false} />
							</label>
							<p className="text-xs">
								Use a test identity. The signing key stays in this tab until forgotten or reloaded.
							</p>
							<Button type="submit">Load credentials</Button>
						</form>
					)
				)}
				{error && <p role="alert">{error}</p>}
				{intent && (
					<div className="space-y-2 break-all text-sm">
						<p>
							{intent.optional
								? "Optional client authentication"
								: "Client authentication required"}
						</p>
						<p>
							{intent.target.operation} · {intent.target.responder}
						</p>
						<code>{intent.target.endpoint}</code>
						{intent.target.selectors && (
							<details>
								<summary>Request parameters</summary>
								<code>{intent.target.selectors}</code>
							</details>
						)}
						<p>Advertised methods: {intent.target.methods?.join(", ") || "None supplied"}</p>
						{intent.target.challenge && <p>HTTP challenge: {intent.target.challenge}</p>}
						{extensionMethods(intent.target.methods).length > 0 &&
							(intent.target.mode === "relay" ? (
								<p>
									To send extension credentials directly, choose Browser only in the lookup menu and
									repeat the lookup.
								</p>
							) : (
								<form
									key={JSON.stringify(intent.target)}
									className="grid gap-2"
									onSubmit={(e) => {
										e.preventDefault();
										const form = e.currentTarget,
											data = new FormData(form);
										try {
											session.approveExtension(
												intent,
												String(data.get("method")),
												String(data.get("caller")),
												String(data.get("carrier")),
												String(data.get("fields")),
											);
											form.reset();
											dialog.current?.close();
										} catch {
											setError(
												"Check the caller, method and credential fields. Select a dedicated credential header or non-selector form fields.",
											);
										}
									}}
								>
									<label>
										Extension method
										<select name="method">
											{extensionMethods(intent.target.methods).map((m) => (
												<option key={m}>{m}</option>
											))}
										</select>
									</label>
									<label>
										Authenticated caller Entity ID
										<Input required type="url" name="caller" />
									</label>
									<label>
										Credential placement
										<select name="carrier">
											<option value="header">HTTP headers</option>
											<option value="form">POST form</option>
										</select>
									</label>
									<label>
										Credential fields (JSON)
										<Input
											type="password"
											name="fields"
											placeholder='{"Authorization":"…"}'
											maxLength={16384}
											required
											autoComplete="off"
										/>
									</label>
									<Button type="submit">Approve browser request</Button>
								</form>
							))}
						{!intent.target.methods?.some(
							(m) => m === "private_key_jwt" || extensionMethods([m]).length,
						) && <p>This endpoint has no supported advertised credential method.</p>}
						{intent.target.methods?.includes("private_key_jwt") && (
							<>
								<p>
									{intent.target.mode === "relay"
										? "Your private key stays in this tab. The relay can read the signed assertion and the endpoint response."
										: "The browser sends the signed assertion directly to this endpoint."}
								</p>
								<Button
									disabled={!client}
									onClick={() => {
										session.approve(intent);
										dialog.current?.close();
									}}
								>
									Run authenticated lookup
								</Button>
							</>
						)}
					</div>
				)}
				{session.lastUse() && (
					<p className="break-all text-xs">Last signed request: {session.lastUse()}</p>
				)}
				<Button variant="outline" onClick={() => dialog.current?.close()}>
					Close
				</Button>
			</dialog>
		</>
	);
}
