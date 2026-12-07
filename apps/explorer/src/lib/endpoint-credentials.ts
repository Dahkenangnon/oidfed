/** Keep a tab-local test signer and explicit, operation-scoped authorization for federation lookups. */
import {
	createClientAssertion,
	isReservedEndpointParameter,
	jwkThumbprint,
	validateEntityId,
} from "@oidfed/core";
import { CLASSICAL_ALGORITHMS, type KeyringEntry, StaticKeyring } from "@oidfed/crypto";
import { SoftwareSigner } from "@oidfed/crypto/web";
import { engine } from "./crypto";
import { type LookupMode, subscribeLookupMode } from "./lookup-mode";

export interface AuthTarget {
	responder: string;
	endpoint: string;
	operation: string;
	mode: LookupMode;
	selectors?: string;
	methods?: readonly string[] | undefined;
	challenge?: string | undefined;
	algorithms?: readonly string[] | undefined;
}
/** Static extension methods must be explicitly advertised for this exact request. */
export function extensionMethods(methods: readonly string[] = []) {
	return methods.filter(
		(m) =>
			![
				"none",
				"private_key_jwt",
				"client_secret_jwt",
				"tls_client_auth",
				"self_signed_tls_client_auth",
				"attest_jwt_client_auth",
			].includes(m),
	);
}
type Extension = {
	method: string;
	clientId: string;
	headers: Headers;
	parameters: URLSearchParams;
};
let extension: { owner: string; scope: string; value: Extension } | undefined;
type Credential = { clientId: string; entry: KeyringEntry; fingerprint: string };
type Intent = {
	target: AuthTarget;
	retry: () => void;
	active: () => boolean;
	owner: string;
	optional: boolean;
};
let credential: Credential | undefined;
let intent: Intent | undefined;
const grants = new Map<string, Set<string>>();
let lastUse: string | undefined;
let revision = 0;
const listeners = new Set<() => void>();
function changed() {
	revision++;
	for (const listener of listeners) listener();
}
const key = (target: AuthTarget) =>
	JSON.stringify([
		target.responder,
		target.endpoint,
		target.operation,
		target.mode,
		target.selectors,
		target.methods,
	]);
export const credentialSession = {
	subscribe(listener: () => void) {
		listeners.add(listener);
		return () => {
			listeners.delete(listener);
		};
	},
	snapshot: () => revision,
	current: () =>
		credential && {
			clientId: credential.clientId,
			key: credential.entry.signer.publicJwk,
			fingerprint: credential.fingerprint,
		},
	request: () => (intent?.active() ? intent : undefined),
	lastUse: () => lastUse,
	async load(clientId: string, input: string, signal?: AbortSignal) {
		if (!validateEntityId(clientId).ok)
			throw new Error("Enter the caller’s full Federation Entity ID.");
		const jwk = JSON.parse(input);
		if (!jwk || !CLASSICAL_ALGORITHMS.includes(jwk.alg) || typeof jwk.kid !== "string" || !jwk.kid)
			throw new Error("Supply a private signing JWK with kid and a supported signing algorithm.");
		const signer = new SoftwareSigner(jwk);
		const entry = await new StaticKeyring({ signers: { federation: signer } }).entry("federation");
		const fingerprint = await jwkThumbprint(signer.publicJwk, engine);
		signal?.throwIfAborted();
		extension = undefined;
		credential = { clientId, entry, fingerprint };
		grants.clear();
		lastUse = undefined;
		changed();
	},
	forget() {
		extension = undefined;
		credential = undefined;
		grants.clear();
		lastUse = undefined;
		changed();
	},
	offer(value: Intent) {
		if (value.optional && intent && !intent.optional && intent.active()) return;
		intent = value;
		changed();
	},
	release(owner: string) {
		if (extension?.owner === owner) extension = undefined;
		if (intent?.owner === owner) {
			intent = undefined;
			changed();
		}
		grants.delete(owner);
	},
	approveExtension(
		displayed: Intent,
		method: string,
		clientId: string,
		carrier: string,
		raw: string,
	) {
		if (
			intent !== displayed ||
			!intent.active() ||
			intent.target.mode !== "browser" ||
			!extensionMethods(intent.target.methods).includes(method)
		)
			throw new Error("Select an advertised method in Browser only mode.");
		if (!validateEntityId(clientId).ok) throw new Error("Enter the caller’s full Entity ID.");
		if (raw.length > 16384 || !["header", "form"].includes(carrier))
			throw new Error("Invalid credential fields.");
		const fields: unknown = JSON.parse(raw);
		if (
			!fields ||
			typeof fields !== "object" ||
			Array.isArray(fields) ||
			!Object.keys(fields).length
		)
			throw new Error("Supply a JSON object of credential fields.");
		const headers = new Headers(),
			parameters = new URLSearchParams();
		for (const [name, value] of Object.entries(fields)) {
			if (typeof value !== "string" || !value || /[\r\n]/.test(value))
				throw new Error("Invalid credential value.");
			if (carrier === "header") {
				if (
					!/^(authorization|x-[a-z0-9-]+)$/i.test(name) ||
					/(?:forward|proxy|method|rewrite|original|redirect|host|url|uri)/i.test(name)
				)
					throw new Error("Use Authorization or a dedicated credential header.");
				headers.set(name, value);
			} else {
				if (
					!/^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$/.test(name) ||
					(isReservedEndpointParameter(name) && name !== "client_id" && name !== "client_secret") ||
					new URL(intent.target.endpoint).searchParams.has(name) ||
					new URLSearchParams(intent.target.selectors).has(name) ||
					(name === "client_id" && value !== clientId)
				)
					throw new Error("Credentials cannot replace request parameters or caller identity.");
				parameters.set(name, value);
			}
		}
		extension = {
			scope: key(intent.target),
			owner: intent.owner,
			value: { method, clientId, headers, parameters },
		};
		const retry = intent.retry;
		intent = undefined;
		changed();
		retry();
	},
	takeExtension(target: AuthTarget, owner: string) {
		if (target.mode !== "browser" || extension?.owner !== owner || extension.scope !== key(target))
			return;
		const value = extension.value;
		extension = undefined;
		return value;
	},
	approve(displayed: Intent | undefined) {
		if (displayed !== intent) return;
		if (!intent?.active() || !credential || !intent.target.methods?.includes("private_key_jwt"))
			return;
		extension = undefined;
		const approved = grants.get(intent.owner) ?? new Set();
		approved.add(key(intent.target));
		grants.set(intent.owner, approved);
		const retry = intent.retry;
		intent = undefined;
		changed();
		retry();
	},
	permitted(target: AuthTarget, owner: string) {
		return !!credential && grants.get(owner)?.has(key(target)) === true;
	},
	async sign(target: AuthTarget, owner: string, signal: AbortSignal) {
		const current = credential;
		if (!current || !this.permitted(target, owner))
			throw new Error("Confirm this authenticated request first.");
		const alg = current.entry.signer.publicJwk.alg;
		if (target.algorithms && !target.algorithms.includes(alg))
			throw new Error("The responder does not advertise the configured key’s algorithm.");
		const assertion = await createClientAssertion(
			current.clientId,
			target.responder,
			current.entry,
			{ engine, expiresInSeconds: 60, signal },
		);
		signal.throwIfAborted();
		if (!this.permitted(target, owner) || credential !== current)
			throw new Error("Credential approval changed.");
		lastUse = `${current.clientId} · ${target.operation} · ${target.responder} · ${target.mode === "relay" ? "Server-side relay" : "Browser only"}`;
		changed();
		return assertion;
	},
};
subscribeLookupMode(() => {
	extension = undefined;
	grants.clear();
	intent = undefined;
	lastUse = undefined;
	changed();
});
