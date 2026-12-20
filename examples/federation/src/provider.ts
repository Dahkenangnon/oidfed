/** Connect validated federation registrations to an isolated OpenID Provider for a synthetic demo account. */
import { randomBytes } from "node:crypto";
import { OidcProviderRole, type ProcessedPushedAuthorizationRequest } from "@oidfed/oidc";
import express from "express";
import { UnsecuredJWT } from "jose";
import Provider, { type JWKS } from "oidc-provider";
import { demoAdapter } from "./adapter.js";
import { limitStarts } from "./admission.js";
import type { ParticipantKeys } from "./keys.js";

import { escapeHtml, loginDetails, loginPage } from "./login-page.js";

/** Create the provider and the federation role that admits clients into its OIDC adapter. */
export function openIdProvider(
	id: string,
	keys: ParticipantKeys,
	metadata: Record<string, unknown>,
	clients: ReadonlySet<string>,
): { role: OidcProviderRole; app: express.Express } {
	const protocol = keys.protocol;
	if (!protocol) throw new Error("Missing provider signing key");
	const adapters = demoAdapter();
	const adapter = adapters("Client");
	const provider = new Provider(id, {
		adapter: adapters,
		responseTypes: ["code"],
		clientAuthMethods: ["private_key_jwt"],
		enabledJWA: {
			clientAuthSigningAlgValues: ["ES256"],
			requestObjectSigningAlgValues: ["ES256"],
			idTokenSigningAlgValues: ["RS256", "ES256"],
		},
		pkce: { required: () => true },
		ttl: {
			Session: 600,
			Grant: 600,
			Interaction: 300,
			AuthorizationCode: 60,
			AccessToken: 300,
			IdToken: 300,
		},
		jwks: { keys: [protocol, ...(keys.additionalProtocol ? [keys.additionalProtocol] : [])] },
		cookies: {
			keys: [randomBytes(32).toString("base64url")],
			long: { secure: true, sameSite: "none" },
		},
		enableHttpPostMethods: true,
		scopes: ["openid", "profile", "email"],
		findAccount: async (_ctx, sub) => ({ accountId: sub, claims: async () => ({ sub }) }),
		features: {
			devInteractions: { enabled: false },
			registration: { enabled: false },
			clientIdMetadataDocument: { enabled: false },
			requestObjects: { enabled: true },
			pushedAuthorizationRequests: { enabled: true },
		},
		interactions: { url: (_ctx, interaction) => `/interaction/${interaction.uid}` },
	});
	provider.proxy = true;

	const role = new OidcProviderRole({
		metadata,
		...(metadata.federation_registration_endpoint
			? {
					registrationPath: "/federation_registration",
					registrationResponseTtlSeconds: 300,
					onRegistrationInvalidation: (sub: string) => adapter.destroy(sub),
				}
			: { registrationPath: false }),
		onRegistration: async (sub, approved) => {
			if (
				!clients.has(sub) ||
				!Array.isArray(approved.redirect_uris) ||
				!approved.redirect_uris.every((uri) => uri === `${sub}/callback`) ||
				!approved.jwks ||
				typeof approved.jwks !== "object" ||
				!("keys" in approved.jwks) ||
				!Array.isArray(approved.jwks.keys)
			)
				throw new Error("RP outside this demo");
			// Store only fields used by this authorization-code demo, after federation validation.
			await adapter.upsert(
				sub,
				{
					client_id: sub,
					redirect_uris: approved.redirect_uris,
					response_types: ["code"],
					grant_types: ["authorization_code"],
					token_endpoint_auth_method: "private_key_jwt",
					token_endpoint_auth_signing_alg: "ES256",
					request_object_signing_alg: "ES256",
					id_token_signed_response_alg: protocol.alg,
					jwks: approved.jwks as JWKS,
				},
				300,
			);
		},
	});
	const app = express();
	app.get("/interaction/:uid", async (req, res) => {
		const details = await provider.interactionDetails(req, res);
		const prompt = details.prompt.name;
		if (details.uid !== req.params.uid || (prompt !== "login" && prompt !== "consent")) {
			res.sendStatus(400);
			return;
		}
		const login = prompt === "login";
		const fields = { "OpenID Provider": id, "Relying party": String(details.params.client_id) };
		loginPage(
			res,
			login ? "Sign in to the demo" : "Allow this sign-in?",
			(login
				? "<p>Use the shared demo account to try this federation. No password is needed.</p>"
				: "<p>The relying party is asking this provider to confirm your identity.</p>") +
				loginDetails(
					login
						? fields
						: {
								...fields,
								Account: String(details.session?.accountId),
								"Requested scope": String(details.params.scope),
							},
				) +
				`<form method="post"><input type="hidden" name="prompt" value="${escapeHtml(prompt)}"><button name="decision" value="continue">${login ? "Continue as demo-user" : "Allow sign-in"}</button><button name="decision" value="cancel">Cancel</button></form>`,
		);
	});
	app.post(
		"/interaction/:uid",
		express.urlencoded({ extended: false, limit: "1kb" }),
		async (req, res) => {
			if (req.get("origin") !== id) {
				res.sendStatus(403);
				return;
			}
			const details = await provider.interactionDetails(req, res);
			if (
				details.uid !== req.params.uid ||
				details.prompt.name !== req.body?.prompt ||
				!["login", "consent"].includes(details.prompt.name)
			) {
				res.sendStatus(400);
				return;
			}
			if (req.body.decision === "cancel") {
				await provider.interactionFinished(
					req,
					res,
					{ error: "access_denied", error_description: "The visitor cancelled the demo sign-in." },
					{ mergeWithLastSubmission: false },
				);
				return;
			}
			if (req.body.decision !== "continue") {
				res.sendStatus(400);
				return;
			}
			if (details.prompt.name === "login") {
				await provider.interactionFinished(
					req,
					res,
					{ login: { accountId: "demo-user" } },
					{ mergeWithLastSubmission: false },
				);
			} else if (details.prompt.name === "consent") {
				const grant = details.grantId
					? await provider.Grant.find(details.grantId)
					: new provider.Grant({
							accountId: details.session?.accountId,
							clientId: String(details.params.client_id),
						});
				if (!grant) {
					res.sendStatus(400);
					return;
				}
				grant.addOIDCScope(String(details.params.scope));
				await provider.interactionFinished(
					req,
					res,
					{ consent: { grantId: await grant.save() } },
					{ mergeWithLastSubmission: true },
				);
			} else res.sendStatus(400);
		},
	);
	const accept: express.RequestHandler = async (req, res, next) => {
		const jwt = req.method === "POST" ? req.body?.request : req.query.request;
		if (jwt === undefined) {
			next();
			return;
		}
		if (typeof jwt !== "string") {
			res.sendStatus(400);
			return;
		}
		const result = await role.processAutomaticRegistration(jwt);
		if (!result.ok) {
			res.status(400).json({ error: result.error.code });
			return;
		}
		next();
	};
	const admit = limitStarts();
	app.get("/auth", admit, accept);
	app.post("/auth", admit, express.urlencoded({ extended: false, limit: "56kb" }), accept);
	// The SDK authenticates both a signed Request Object and private_key_jwt PAR.
	// Persist only its verified parameters in the provider's single-use PAR record.
	app.post(
		"/request",
		admit,
		express.raw({ type: "application/x-www-form-urlencoded", limit: "56kb" }),
		async (req, res) => {
			if (!Buffer.isBuffer(req.body)) {
				res.sendStatus(415);
				return;
			}
			const headers = new Headers();
			for (const [name, value] of Object.entries(req.headers))
				if (typeof value === "string") headers.set(name, value);
			const result = await role.processPushedAuthorizationRequest(
				new Request(`${id}/request`, { method: "POST", headers, body: req.body.toString("utf8") }),
			);
			if (!result.ok) {
				res.status(400).json({ error: result.error.code });
				return;
			}
			const handle = await storeValidatedRequest(provider, id, result.value);
			if (!handle) {
				res.status(400).json({ error: "invalid_request" });
				return;
			}
			res.status(201).set("cache-control", "no-store").json(handle);
		},
	);
	app.use(provider.callback());
	return { role, app };
}

/** Bridge an SDK-authenticated PAR result to oidc-provider's internal single-use handle. */
async function storeValidatedRequest(
	provider: Provider,
	id: string,
	validated: ProcessedPushedAuthorizationRequest,
) {
	const { parameters, rpEntityId, authenticationExpiresAt } = validated;
	const now = Math.floor(Date.now() / 1000);
	const ttl = Math.min(60, authenticationExpiresAt - now);
	if (
		ttl <= 0 ||
		parameters.response_type !== "code" ||
		parameters.redirect_uri !== `${rpEntityId}/callback` ||
		parameters.code_challenge_method !== "S256" ||
		typeof parameters.code_challenge !== "string"
	) {
		return undefined;
	}
	const stored = new UnsecuredJWT({ ...parameters })
		.setIssuer(rpEntityId)
		.setAudience(id)
		.setIssuedAt(now)
		.setExpirationTime(now + ttl)
		.encode();
	const record = new provider.PushedAuthorizationRequest({
		request: stored,
		// @ts-expect-error oidc-provider 9.15.1 stores a boolean here; its declarations describe interaction records.
		trusted: true,
	});
	const handle = await record.save(ttl);
	return { request_uri: `urn:ietf:params:oauth:request_uri:${handle}`, expires_in: ttl };
}
