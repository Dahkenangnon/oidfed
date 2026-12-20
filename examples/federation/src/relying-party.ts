/** Sign a federated authorization request and finish the browser login against validated OP metadata. */

import {
	type CryptoContext,
	discoverEntity,
	entityId,
	type HttpClient,
	InternalErrorCode,
	resolveTrustChains,
	type TrustAnchorSet,
	validateTrustChain,
} from "@oidfed/core";
import type { OidcRelyingPartyRole } from "@oidfed/oidc";
import express from "express";
import * as client from "openid-client";
import { admissionSlots, clientBucket, limitStarts } from "./admission.js";

import { escapeHtml, loginDetails, loginPage } from "./login-page.js";

/** Only these operator-readable reasons may be written to the service log. */
export class LoginFailure extends Error {
	constructor(
		readonly reason:
			| "discovery_failed"
			| "metadata_incomplete"
			| "unexpected_endpoint"
			| "registration_refused"
			| "registration_expired"
			| "request_signing_failed",
	) {
		super(reason);
	}
}

/** Mount login only where the scenario names a demo OP. Session secrets remain in the RP process. */
export function loginApp(
	id: string,
	op: string,
	mode: "automatic" | "explicit",
	rp: OidcRelyingPartyRole,
	crypto: CryptoContext,
	anchors: TrustAnchorSet,
	httpClient: HttpClient,
	lesson: { offerProfile?: boolean; untrustedPeer?: string | undefined; showAnchor?: boolean } = {},
): express.Express {
	const { offerProfile, untrustedPeer } = lesson;
	const app = express();
	const transactions = new Map<
		string,
		{
			state: string;
			nonce: string;
			verifier: string;
			expires: number;
			config: client.Configuration;
			trustAnchor: string;
		}
	>();
	app.get("/", (_req, res) =>
		res
			.type("html")
			.send(
				`<a href="/start-login">Sign in</a>${offerProfile ? ' · <a href="/start-login/profile">Sign in with profile</a>' : ""}`,
			),
	);
	const reservations = admissionSlots(500, 10);
	if (untrustedPeer)
		app.get("/check-cross-federation", limitStarts(), async (_req, res) => {
			const options = { engine: crypto.engine, httpClient };
			const { chains, errors, incomplete } = await resolveTrustChains(
				entityId(untrustedPeer),
				anchors,
				options,
			);
			for (const chain of chains) {
				const checked = await validateTrustChain(chain.statements, anchors, {
					...options,
					entityConfigurations: chain.entityConfigurations,
				});
				if (checked.valid) {
					res.json({ provider: untrustedPeer, result: "trusted" });
					return;
				}
			}
			const unavailable =
				incomplete || errors.some((error) => error.code !== InternalErrorCode.TrustChainInvalid);
			res.status(unavailable ? 503 : 403).json({
				provider: untrustedPeer,
				result: unavailable ? "discovery_unavailable" : "no_valid_path_to_trusted_anchor",
			});
		});
	app.get(
		offerProfile ? ["/start-login", "/start-login/profile"] : "/start-login",
		limitStarts(),
		async (req, res) => {
			const now = Date.now();

			for (const [key, tx] of transactions) if (tx.expires <= now) transactions.delete(key);
			const handle = client.randomState();
			const status = reservations.reserve(handle, clientBucket(req), now, now + 300_000);
			if (status !== 200) {
				res.set("retry-after", "300").sendStatus(status);
				return;
			}
			try {
				const discovery = await discoverEntity(entityId(op), anchors, {
					engine: crypto.engine,
					httpClient,
				});
				if (!discovery.ok) throw new LoginFailure("discovery_failed");
				const metadata = discovery.value.resolvedMetadata.openid_provider;
				if (
					!metadata ||
					metadata.issuer !== op ||
					typeof metadata.token_endpoint !== "string" ||
					typeof metadata.jwks_uri !== "string"
				)
					throw new LoginFailure("metadata_incomplete");
				const scope = req.path === "/start-login/profile" ? "openid profile" : "openid";
				const supported = metadata.scopes_supported;
				if (
					offerProfile &&
					(!Array.isArray(supported) || !scope.split(" ").every((s) => supported.includes(s)))
				) {
					res.vary("Accept");
					if (req.accepts(["json", "html"]) === "html") {
						loginPage(
							res.status(403),
							"This scope is unavailable",
							"<p>The relying party checked the provider’s effective metadata before starting sign-in.</p>" +
								loginDetails({
									"Requested scope": scope,
									"Permitted scopes": Array.isArray(supported)
										? supported.join(", ")
										: "None declared",
									"Trust anchor": discovery.value.trustChain.trustAnchorId,
								}) +
								'<a href="/start-login">Sign in with openid</a>',
						);
						return;
					}
					res.status(403).json({
						error: "scope_unavailable",
						message: `This operation requires ${scope}. The selected path permits ${Array.isArray(supported) ? supported.join(", ") : "no declared scopes"}.`,
						required: scope,
						effectiveScopes: metadata.scopes_supported ?? [],
						trustAnchor: discovery.value.trustChain.trustAnchorId,
					});
					return;
				}
				const tokenEndpoint = metadata.token_endpoint;
				if (
					typeof metadata.authorization_endpoint !== "string" ||
					[metadata.authorization_endpoint, tokenEndpoint, metadata.jwks_uri].some(
						(endpoint) => new URL(endpoint).origin !== op,
					)
				)
					throw new LoginFailure("unexpected_endpoint");
				let clientId = id;
				let deadline = Math.min(now + 300_000, discovery.value.trustChain.expiresAt * 1000);
				if (mode === "explicit") {
					// This lesson registers on each visit. A persistent RP can reuse the registration until either expiry.
					const registered = await rp.explicitlyRegister(entityId(op), { trustAnchors: anchors });
					if (!registered.ok) throw new LoginFailure("registration_refused");
					clientId = registered.value.clientId;
					deadline = Math.min(
						deadline,
						registered.value.expiresAt * 1000,
						registered.value.trustChainExpiresAt * 1000,
					);
				}
				const config = new client.Configuration(
					{ ...metadata, issuer: op },
					clientId,
					{ id_token_signed_response_alg: "RS256" },
					async (as, registered, body) => {
						body.set("client_id", registered.client_id);
						body.set(
							"client_assertion_type",
							"urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
						);
						body.set(
							"client_assertion",
							await rp.createClientAssertion(as.issuer, { clientId: registered.client_id }),
						);
					},
				);

				config[client.customFetch] = (url, options) =>
					httpClient(url.toString(), {
						method: options.method,
						headers: options.headers,
						...(options.body !== undefined
							? {
									body:
										options.body instanceof Uint8Array
											? new Uint8Array(options.body)
											: options.body,
								}
							: {}),
						...(options.signal ? { signal: options.signal } : {}),
					});
				client.enableNonRepudiationChecks(config);
				const state = client.randomState(),
					nonce = client.randomNonce(),
					verifier = client.randomPKCECodeVerifier();
				const params = {
					client_id: clientId,
					response_type: "code",
					prompt: "login consent",
					redirect_uri: `${id}/callback`,
					scope,
					state,
					nonce,
					code_challenge: await client.calculatePKCECodeChallenge(verifier),
					code_challenge_method: "S256",
				};
				const save = () => {
					if (deadline <= Date.now()) throw new LoginFailure("registration_expired");
					transactions.set(handle, {
						state,
						nonce,
						verifier,
						config,
						expires: deadline,
						trustAnchor: discovery.value.trustChain.trustAnchorId,
					});
					res.cookie("__Host-demo-login", handle, {
						httpOnly: true,
						secure: true,
						sameSite: "lax",
						path: "/",
						maxAge: Math.max(0, deadline - Date.now()),
					});
					res.set("cache-control", "no-store");
				};
				if (mode === "explicit") {
					save();
					res.redirect(client.buildAuthorizationUrl(config, params).href);
					return;
				}
				const signed = await rp.createAuthorizationRequest(discovery.value, params, anchors, {
					requestDelivery: "form_post",
				});
				if (!signed.ok || signed.value.delivery !== "form_post")
					throw new LoginFailure("request_signing_failed");
				save();
				res.type("html").send(
					'<form method="post" action="' +
						escapeHtml(signed.value.authorizationEndpoint) +
						'">' +
						Object.entries(signed.value.formParams)
							.map(
								([k, v]) =>
									`<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`,
							)
							.join("") +
						"<button>Continue to provider</button></form><script>document.forms[0].submit()</script>",
				);
			} finally {
				if (!transactions.has(handle)) reservations.release(handle);
			}
		},
	);
	app.get("/callback", async (req, res) => {
		const handle = req.headers.cookie
			?.split(/;\s*/)
			.find((value) => value.startsWith("__Host-demo-login="))
			?.slice("__Host-demo-login=".length);
		const tx = handle ? transactions.get(handle) : undefined;
		if (!handle || !tx || tx.expires <= Date.now() || req.query.state !== tx.state) {
			res.sendStatus(400);
			return;
		}
		transactions.delete(handle);
		reservations.release(handle);
		res.clearCookie("__Host-demo-login", { secure: true, path: "/" });
		res.vary("Accept");
		const browser = req.accepts(["json", "html"]) === "html";
		if (req.query.error) {
			if (browser) {
				loginPage(
					res.status(400),
					req.query.error === "access_denied" ? "Sign-in cancelled" : "Sign-in failed",
					'<a href="/start-login">Try again</a>',
				);
				return;
			}
			res.status(400).set("cache-control", "no-store").json({ error: "authorization_failed" });
			return;
		}
		try {
			const tokens = await client.authorizationCodeGrant(tx.config, new URL(id + req.originalUrl), {
				expectedState: tx.state,
				expectedNonce: tx.nonce,
				pkceCodeVerifier: tx.verifier,
				idTokenExpected: true,
			});
			const subject = tokens.claims()?.sub;
			if (browser && subject) {
				loginPage(
					res,
					"Sign-in complete",
					"<p>The relying party exchanged the authorization code and verified the ID token.</p>" +
						loginDetails({
							Issuer: op,
							Subject: subject,
							Registration: mode,
							...(lesson.showAnchor ? { "Trust anchor": tx.trustAnchor } : {}),
						}) +
						'<a href="/start-login">Sign in again</a>',
				);
				return;
			}
			res.set("cache-control", "no-store").json({
				issuer: op,
				subject,
				registration: mode,
				...(lesson.showAnchor ? { trustAnchor: tx.trustAnchor } : {}),
			});
		} catch (error) {
			if (!(error instanceof client.ResponseBodyError || error instanceof client.ClientError))
				throw error;
			const refused = error instanceof client.ResponseBodyError && error.error === "invalid_grant";
			res
				.status(refused ? 400 : 502)
				.set("cache-control", "no-store")
				.json({ error: refused ? "authorization_grant_rejected" : "provider_response_invalid" });
		}
	});
	return app;
}
