import { encodeBase64url, jwkThumbprint, utf8Encode } from "@oidfed/crypto";
import { createWebCryptoEngine } from "@oidfed/crypto/web";
import { decodeJwt } from "jose";
import type QUnit from "qunit";
import * as C from "../../../../packages/core/src/index.js";
import { MemoryReplayStore } from "../../../../packages/core/src/storage/replay-memory.js";
import { replayStorage } from "../../../storage-fixtures.js";
import {
	generateSigningKey,
	SigningEntryFixture,
	testEngine,
} from "../../fixtures/software-crypto.js";

const audience = "https://issuer.example";
const request = {
	endpoint: "authorization-server",
	method: "POST",
	url: `${audience}/token?tenant=demo`,
} as const;
const options = {
	profile: "draft-12",
	engine: testEngine,
	clock: { now: () => 1500 },
	clockSkewSeconds: 0,
} as const;
function value<T>(result: C.Result<T>): T {
	if (!result.ok) throw new Error(result.error.description);
	return result.value;
}
async function fixture() {
	const attester = new SigningEntryFixture((await generateSigningKey()).privateKey);
	const client = new SigningEntryFixture((await generateSigningKey()).privateKey);
	const signed = (
		key: SigningEntryFixture,
		typ: string,
		claims: Record<string, unknown>,
		header: Record<string, unknown> = {},
	) => key.signJwt(utf8Encode(JSON.stringify(claims)), { alg: key.alg, typ, ...header });
	const attestation = {
		sub: "instance",
		exp: 1800,
		iat: 1490,
		cnf: { jwk: client.signer.publicJwk },
	};
	const proof = { aud: audience, iat: 1500, jti: "proof-id" };
	const attestationJwt = await signed(attester, "oauth-client-attestation+jwt", attestation);
	const popJwt = await signed(client, "oauth-client-attestation-pop+jwt", proof);
	const verifier = {
		...options,
		audience,
		clientId: "instance",
		getAttester: () => C.ok({ jwks: attester.publishedJwks }),
		acceptClient: () => true,
		storage: replayStorage(new MemoryReplayStore(options)),
	};
	return { attester, client, attestation, proof, attestationJwt, popJwt, verifier, signed };
}
export default (Q: QUnit) => {
	Q.module("core / client attestation request", () => {
		for (const profile of ["draft-07", "draft-12"] as const) {
			Q.test(
				`${profile} retains a dedicated proof's replay record across attestation renewal`,
				async (t) => {
					const f = await fixture();
					let now = 1500;
					const clock = { now: () => now };
					const verifier = {
						...f.verifier,
						clock,
						storage: replayStorage(new MemoryReplayStore({ clock, engine: testEngine })),
					};
					const attest = (exp: number) =>
						f.signed(f.attester, "oauth-client-attestation+jwt", {
							...f.attestation,
							...(profile === "draft-07" && { iss: "attester" }),
							iat: now,
							exp,
						});
					const proof =
						profile === "draft-07"
							? await f.signed(f.client, "oauth-client-attestation-pop+jwt", {
									...f.proof,
									iss: "instance",
								})
							: f.popJwt;
					const check = (attestationJwt: string) =>
						profile === "draft-07"
							? C.authenticateClientAttestation(attestationJwt, proof, { ...verifier, profile })
							: C.authenticateClientAttestationRequest(
									value(C.createClientAttestationRequestHeaders({ attestationJwt, popJwt: proof })),
									verifier,
								);
					const first = await check(await attest(1510));
					t.equal(
						first.ok && first.value.expiresAt,
						1510,
						"authentication ends with the attestation",
					);
					now = 1511;
					const renewed = await check(await attest(1800));
					t.true(
						!renewed.ok && renewed.error.description.includes("already used"),
						"the proof is still consumed",
					);
				},
			);
		}

		Q.test(
			"challenge consumption lasts until the earlier proof or challenge deadline, including skew",
			async (t) => {
				const f = await fixture();
				const attestationJwt = await f.signed(f.attester, "oauth-client-attestation+jwt", {
					...f.attestation,
					exp: 1510,
				});
				for (const [proofExp, challengeExp, expected] of [
					[1530, 1540, 1535],
					[1560, 1540, 1545],
				] as const) {
					const popJwt = await f.signed(f.client, "oauth-client-attestation-pop+jwt", {
						...f.proof,
						challenge: "current",
						exp: proofExp,
					});
					let retainUntil: number | undefined;
					const verified = await C.authenticateClientAttestationRequest(
						value(C.createClientAttestationRequestHeaders({ attestationJwt, popJwt })),
						{
							...f.verifier,
							clockSkewSeconds: 5,
							freshness: {
								mode: "challenge",
								verify: () => C.ok({ issuedAt: 1490, expiresAt: challengeExp }),
							},
							replay: {
								mode: "challenge",
								consume: (_, expiresAt) => {
									retainUntil = expiresAt;
									return true;
								},
							},
						},
					);
					t.equal(value(verified).expiresAt, 1515);
					t.equal(retainUntil, expected);
				}
			},
		);

		Q.test(
			"dedicated proof accepts an independently signed issuerless pair only under the configured profile",
			async (t) => {
				const f = await fixture();
				const check = (attestationJwt: string, popJwt: string) =>
					C.authenticateClientAttestationRequest(
						value(C.createClientAttestationRequestHeaders({ attestationJwt, popJwt })),
						f.verifier,
					);
				t.false(
					(
						await C.verifyClientAttestation(f.attestationJwt, {
							engine: testEngine,
							getAttester: f.verifier.getAttester,
						})
					).ok,
				);
				for (const claims of [
					{ ...f.proof, aud: [audience, "https://other.example"] },
					{ ...f.proof, aud: "https://other.example" },
					{ ...f.proof, iat: 900 },
				]) {
					t.false(
						(
							await check(
								f.attestationJwt,
								await f.signed(f.client, "oauth-client-attestation-pop+jwt", claims),
							)
						).ok,
					);
				}
				const { iat: _, ...missingTime } = f.attestation;
				t.false(
					(
						await check(
							await f.signed(f.attester, "oauth-client-attestation+jwt", missingTime),
							f.popJwt,
						)
					).ok,
				);
				t.false(
					(
						await check(
							await f.signed(f.client, "oauth-client-attestation+jwt", f.attestation),
							f.popJwt,
						)
					).ok,
				);
				const headers = value(C.createClientAttestationRequestHeaders(f));
				t.false(
					(
						await C.authenticateClientAttestationRequest(headers, {
							...f.verifier,
							clientId: "another",
						})
					).ok,
				);
				for (const content of [
					`"${f.popJwt}"`,
					`${f.popJwt};q=1`,
					`${f.popJwt}, ${f.popJwt}`,
					`${f.attestationJwt}~${f.popJwt}`,
				]) {
					headers.set("OAuth-Client-Attestation-PoP", content);
					t.false((await C.authenticateClientAttestationRequest(headers, f.verifier)).ok);
				}
				const good = await check(f.attestationJwt, f.popJwt);
				t.true(good.ok, JSON.stringify(good));
				t.false((await check(f.attestationJwt, f.popJwt)).ok, "one-time proof");
			},
		);
		Q.test(
			"combined proof binds the attested key, method, target, nonce and replay decision",
			async (t) => {
				const f = await fixture();
				const dpop = { request, expectedNonce: "current" };
				const verifier = { ...f.verifier, proofMethod: "dpop_combined", dpop } as const;
				const claims = {
					htm: "POST",
					htu: `${audience}/token`,
					iat: 1500,
					jti: "unique",
					nonce: "current",
				};
				const check = async (
					payload: Record<string, unknown>,
					key = f.client,
					jwk = key.signer.publicJwk,
				) => {
					const dpopJwt = await f.signed(key, "dpop+jwt", payload, { jwk });
					const headers = value(
						C.createClientAttestationRequestHeaders({
							attestationJwt: f.attestationJwt,
							proofMethod: "dpop_combined",
							dpopJwt,
						}),
					);
					return C.authenticateClientAttestationRequest(headers, verifier);
				};
				const { kid: _kid, ...wireKey } = f.client.signer.publicJwk;
				const external = await f.signed(
					f.client,
					"dpop+jwt",
					{ ...claims, jti: "kidless" },
					{ jwk: wireKey },
				);
				const fields = value(
					C.createClientAttestationRequestHeaders({
						attestationJwt: f.attestationJwt,
						proofMethod: "dpop_combined",
						dpopJwt: external,
					}),
				);
				t.true((await C.authenticateClientAttestationRequest(fields, verifier)).ok);
				for (const overrides of [
					{ htm: "GET" },
					{ htu: `${audience}/other` },
					{ htu: request.url },
					{ iat: 1801 },
					{ iat: 1100 },
					{ jti: "" },
				])
					t.false((await check({ ...claims, ...overrides })).ok);
				const wrongMethod = await check({ ...claims, htm: "GET" });
				t.equal(!wrongMethod.ok && wrongMethod.error.attestationError, "invalid_dpop_proof");
				const wrongNonce = await check({ ...claims, nonce: "old" });
				t.equal(!wrongNonce.ok && wrongNonce.error.attestationError, "use_dpop_nonce");
				t.false((await check(claims, f.attester)).ok);
				t.false((await check(claims, f.attester, f.client.signer.publicJwk)).ok);
				const result = await check(claims);
				t.true(result.ok, JSON.stringify(result));
				t.false((await check(claims)).ok, "replay");
				const bare = new Headers({ "OAuth-Client-Attestation": f.attestationJwt });
				t.false((await C.authenticateClientAttestationRequest(bare, verifier)).ok);
				bare.set(
					"DPoP",
					value(await C.createDpopProof(request, f.client, { ...options, nonce: "current" })),
				);
				bare.set("OAuth-Client-Attestation-PoP", f.popJwt);
				t.false((await C.authenticateClientAttestationRequest(bare, verifier)).ok);
			},
		);
		Q.test(
			"independent resource DPoP binds its own key to the access token alongside the dedicated proof",
			async (t) => {
				const f = await fixture();
				const resource = {
					endpoint: "protected-resource",
					method: "GET",
					url: "https://resource.example/items",
					accessToken: "opaque-token",
				} as const;
				const key = new SigningEntryFixture((await generateSigningKey()).privateKey);
				const tokenKeyThumbprint = encodeBase64url(
					await jwkThumbprint(testEngine, key.signer.publicJwk),
				);
				const popJwt = value(
					await C.createClientAttestationProof({ audience: resource.url }, f.client, options),
				);
				t.strictEqual(decodeJwt(popJwt).iss, undefined);
				const dpopJwt = value(await C.createDpopProof(resource, key, options));
				const headers = value(C.createClientAttestationRequestHeaders({ ...f, popJwt, dpopJwt }));
				const verifier = { ...f.verifier, audience: resource.url };
				const dpop = { request: { ...resource, tokenKeyThumbprint } };
				for (const auth of [
					null,
					"Bearer opaque-token",
					"DPoP other",
					"DPoP opaque-token, DPoP opaque-token",
				]) {
					if (auth !== null) headers.set("Authorization", auth);
					t.false(
						(await C.authenticateClientAttestationRequest(headers, { ...verifier, dpop })).ok,
					);
				}
				headers.set("Authorization", "dPoP opaque-token");
				for (const change of [{ accessToken: "other" }, { tokenKeyThumbprint: "other" }]) {
					t.false(
						(
							await C.authenticateClientAttestationRequest(headers, {
								...verifier,
								dpop: { request: { ...resource, tokenKeyThumbprint, ...change } },
							})
						).ok,
					);
				}
				t.false(
					(await C.authenticateClientAttestationRequest(headers, verifier)).ok,
					"present DPoP requires verification",
				);
				const good = await C.authenticateClientAttestationRequest(headers, {
					...verifier,
					dpop: { request: { ...resource, tokenKeyThumbprint } },
				});
				t.equal(value(good).dpop?.keyThumbprint, tokenKeyThumbprint);
				const instanceKey = encodeBase64url(
					await jwkThumbprint(testEngine, value(good).attestation.cnf.jwk),
				);
				t.equal(
					instanceKey,
					encodeBase64url(await jwkThumbprint(testEngine, f.client.signer.publicJwk)),
				);
				t.notEqual(
					instanceKey,
					tokenKeyThumbprint,
					"refresh binding uses the attested instance key",
				);
				const attestation = value(
					await C.createClientAttestation(
						undefined,
						{ subject: "instance", confirmationKey: f.client.signer.publicJwk, expiresAt: 1800 },
						f.attester,
						options,
					),
				);
				t.equal(decodeJwt(attestation).iat, 1500);
				t.strictEqual(decodeJwt(attestation).iss, undefined);
			},
		);
		Q.test(
			"challenge endpoint can deliver both freshness values or a DPoP nonce alone",
			async (t) => {
				for (const item of [
					{ dpopNonce: "only" },
					{ attestationChallenge: "dedicated", dpopNonce: "other" },
				]) {
					const response = C.createAttestationChallengeResponse(item);
					t.equal(response.headers.get("Cache-Control"), "no-store");
					const result = await C.fetchAttestationChallenges(`${audience}/challenge`, {
						...options,
						httpClient: async () => response,
					});
					t.deepEqual(value(result), item);
				}
				const response = C.endpointAuthenticationErrorResponse({
					code: "invalid_request",
					description: "nonce needed",
					authenticationResponse: { error: "use_dpop_nonce", headers: { "DPoP-Nonce": "fresh" } },
				});
				t.equal(response.status, 400);
				t.equal(response.headers.get("DPoP-Nonce"), "fresh");
			},
		);
		Q.test(
			"combined resource proof binds the incoming authorization credential before replay",
			async (t) => {
				const f = await fixture();
				const resource = {
					endpoint: "protected-resource",
					method: "GET",
					url: "https://resource.example/items",
					accessToken: "opaque-token",
				} as const;
				const tokenKeyThumbprint = encodeBase64url(
					await jwkThumbprint(testEngine, f.client.signer.publicJwk),
				);
				const verifier = {
					...f.verifier,
					audience: resource.url,
					proofMethod: "dpop_combined",
					dpop: { request: { ...resource, tokenKeyThumbprint } },
				} as const;
				const headers = value(
					C.createClientAttestationRequestHeaders({
						proofMethod: "dpop_combined",
						attestationJwt: f.attestationJwt,
						dpopJwt: value(await C.createDpopProof(resource, f.client, options)),
					}),
				);
				for (const auth of [
					null,
					"Bearer opaque-token",
					"DPoP other",
					"DPoP opaque-token, DPoP opaque-token",
				]) {
					if (auth) headers.set("Authorization", auth);
					t.false((await C.authenticateClientAttestationRequest(headers, verifier)).ok);
				}
				headers.set("Authorization", "DPoP opaque-token");
				t.false(
					(
						await C.authenticateClientAttestationRequest(headers, {
							...verifier,
							acceptClient: () => false,
						})
					).ok,
				);
				t.true((await C.authenticateClientAttestationRequest(headers, verifier)).ok);
			},
		);
		Q.test("claims both signed proofs only after trust and client acceptance", async (t) => {
			const f = await fixture();
			const dpopJwt = value(await C.createDpopProof(request, f.client, options));
			const headers = value(C.createClientAttestationRequestHeaders({ ...f, dpopJwt }));
			const claims: C.JtiReplayClaim[] = [];
			const store = new MemoryReplayStore(options);
			const verifier = {
				...f.verifier,
				dpop: { request },
				storage: replayStorage({
					async useJti(claim) {
						claims.push(claim);
						return store.useJti(claim);
					},
				}),
			};
			for (const overrides of [
				{
					getAttester: () =>
						C.err({ code: C.FederationErrorCode.InvalidRequest, description: "untrusted" }),
				},
				{ acceptClient: () => false },
				{ expectedAudience: "https://other.example" },
			])
				t.false(
					(await C.authenticateClientAttestationRequest(headers, { ...verifier, ...overrides })).ok,
				);
			const incorrectProof = new Headers(headers);
			incorrectProof.set(
				"OAuth-Client-Attestation-PoP",
				await f.signed(f.attester, "oauth-client-attestation-pop+jwt", f.proof),
			);
			t.false((await C.authenticateClientAttestationRequest(incorrectProof, verifier)).ok);
			t.equal(claims.length, 0);
			const pair = await Promise.all([
				C.authenticateClientAttestationRequest(headers, verifier),
				C.authenticateClientAttestationRequest(headers, verifier),
			]);
			t.equal(pair.filter((result) => result.ok).length, 1);
			t.equal(claims[0]?.jti, f.proof.jti);
			const freshDedicated = await f.signed(f.client, "oauth-client-attestation-pop+jwt", {
				...f.proof,
				jti: "another-proof",
			});
			const retry = value(
				C.createClientAttestationRequestHeaders({ ...f, popJwt: freshDedicated, dpopJwt }),
			);
			t.false(
				(await C.authenticateClientAttestationRequest(retry, verifier)).ok,
				"second claim already consumed",
			);
			retry.set("DPoP", value(await C.createDpopProof(request, f.client, options)));
			t.false(
				(await C.authenticateClientAttestationRequest(retry, verifier)).ok,
				"first claim remains consumed",
			);
		});
		Q.test("refresh requests prove possession of the original client instance key", async (t) => {
			const f = await fixture();
			const refresh = async (key: SigningEntryFixture) => {
				const attestationJwt = await f.signed(f.attester, "oauth-client-attestation+jwt", {
					...f.attestation,
					cnf: { jwk: key.signer.publicJwk },
				});
				const popJwt = value(await C.createClientAttestationProof({ audience }, key, options));
				const verified = value(
					await C.authenticateClientAttestationRequest(
						value(C.createClientAttestationRequestHeaders({ attestationJwt, popJwt })),
						f.verifier,
					),
				);
				return {
					sub: verified.attestation.sub,
					key: encodeBase64url(await jwkThumbprint(testEngine, verified.attestation.cnf.jwk)),
				};
			};
			const issued = await refresh(f.client);
			t.deepEqual(await refresh(f.client), issued);
			const rotated = await refresh(
				new SigningEntryFixture((await generateSigningKey()).privateKey),
			);
			t.equal(rotated.sub, issued.sub);
			t.notEqual(rotated.key, issued.key);
		});
		Q.test(
			"the client acceptance decision can request a fresh attestation before replay is claimed",
			async (t) => {
				const f = await fixture();
				const dpopJwt = value(await C.createDpopProof(request, f.client, options));
				for (const combined of [false, true]) {
					const headers = value(
						C.createClientAttestationRequestHeaders(
							combined
								? { attestationJwt: f.attestationJwt, proofMethod: "dpop_combined", dpopJwt }
								: f,
						),
					);
					let claims = 0;
					const authenticate = (decision: unknown) => {
						const policy = {
							...f.verifier,
							acceptClient: async () => decision as C.ClientAcceptanceDecision,
							storage: replayStorage({
								useJti: async () => {
									claims++;
									return true;
								},
							}),
						};
						return C.authenticateClientAttestationRequest(
							headers,
							combined ? { ...policy, proofMethod: "dpop_combined", dpop: { request } } : policy,
						);
					};
					const refresh = await authenticate({ error: "use_fresh_attestation" });
					t.equal(!refresh.ok && refresh.error.attestationError, "use_fresh_attestation");
					for (const decision of [
						false,
						"true",
						{ error: "other" },
						{ error: "use_fresh_attestation", extra: true },
					]) {
						const denied = await authenticate(decision);
						t.equal(!denied.ok && denied.error.attestationError, "invalid_client_attestation");
					}
					t.equal(claims, 0);
					t.true((await authenticate(true)).ok);
					t.equal(claims, 1);
				}
			},
		);
		Q.test(
			"a deadline crossed during client acceptance or replay identifies the proof that expired",
			async (t) => {
				const f = await fixture();
				const boundary = 1505;
				for (const cause of ["attestation", "dedicated", "challenge", "nonce", "dpop"] as const) {
					const attestationJwt = await f.signed(f.attester, "oauth-client-attestation+jwt", {
						...f.attestation,
						exp: cause === "attestation" ? boundary : 1800,
					});
					const popJwt = await f.signed(f.client, "oauth-client-attestation-pop+jwt", {
						...f.proof,
						challenge: "fresh",
						exp: cause === "dedicated" ? boundary : 1800,
					});
					const dpopJwt = await f.signed(
						f.client,
						"dpop+jwt",
						{
							htm: "POST",
							htu: `${audience}/token`,
							iat: 1500,
							jti: "dpop",
							nonce: "fresh",
							exp: cause === "dpop" ? boundary : 1800,
						},
						{ jwk: f.client.signer.publicJwk },
					);
					const dpop: C.DpopVerificationPolicy = {
						request,
						freshness: {
							mode: "nonce",
							verify: () =>
								C.ok({
									issuedAt: 1500,
									expiresAt: ["nonce", "attestation"].includes(cause) ? boundary : 1800,
								}),
						},
					};
					const recovery = {
						attestation: "use_fresh_attestation",
						dedicated: "invalid_client_attestation",
						challenge: "use_attestation_challenge",
						nonce: "use_dpop_nonce",
						dpop: "invalid_dpop_proof",
					}[cause];
					for (const combined of [false, true]) {
						if (combined && (cause === "dedicated" || cause === "challenge")) continue;
						const headers = value(
							C.createClientAttestationRequestHeaders(
								combined
									? { attestationJwt, proofMethod: "dpop_combined", dpopJwt }
									: { attestationJwt, popJwt, dpopJwt },
							),
						);
						const lastWrite = combined ? 1 : 2;
						for (let crossing = 0; crossing <= lastWrite; crossing++) {
							for (const stored of crossing === 0 ? [true] : [false, true]) {
								let now = 1500;
								let writes = 0;
								const policy = {
									...f.verifier,
									dpop,
									clock: { now: () => now },
									acceptClient: () => {
										if (crossing === 0) now = boundary;
										return true;
									},
									storage: replayStorage({
										useJti: async () => {
											writes++;
											if (writes === crossing) {
												now = boundary;
												return stored;
											}
											return true;
										},
									}),
								};
								const result = await C.authenticateClientAttestationRequest(
									headers,
									combined
										? { ...policy, proofMethod: "dpop_combined" }
										: {
												...policy,
												freshness: {
													mode: "challenge",
													verify: () =>
														C.ok({
															issuedAt: 1500,
															expiresAt: cause === "challenge" ? boundary : 1800,
														}),
												},
											},
								);
								t.equal(
									!result.ok && result.error.attestationError,
									recovery,
									`${cause} at checkpoint ${crossing}`,
								);
								t.equal(writes, crossing);
							}
						}
					}
				}
			},
		);
		Q.test("DPoP distinguishes invalid server policies from client proof errors", async (t) => {
			const f = await fixture();
			const jwt = value(await C.createDpopProof(request, f.client, options));
			const headers = value(C.createClientAttestationRequestHeaders({ ...f, dpopJwt: jwt }));
			const check = (dpop: C.DpopVerificationPolicy) =>
				C.authenticateClientAttestationRequest(headers, { ...f.verifier, dpop });
			for (const dpop of [
				{ request, maxAgeSeconds: NaN },
				{ request, allowedAlgorithms: [] },
			]) {
				const result = await check(dpop);
				t.equal(!result.ok && result.error.code, C.FederationErrorCode.ServerError);
				t.strictEqual(!result.ok && result.error.attestationError, undefined);
			}
			for (const [dpop, expected] of [
				[{ request, allowedAlgorithms: ["RS256"] }, "invalid_dpop_proof"],
				[{ request, expectedNonce: "new-nonce" }, "use_dpop_nonce"],
			] as const) {
				const result = await check(dpop);
				t.equal(!result.ok && result.error.code, C.FederationErrorCode.InvalidRequest);
				t.equal(!result.ok && result.error.attestationError, expected);
			}
		});
		Q.test("server nonce window controls freshness and replay lifetime", async (t) => {
			const f = await fixture();
			const replayDeadlines: number[] = [];
			const verify = (nonce: string) =>
				nonce === "current"
					? C.ok({ issuedAt: 1495, expiresAt: 1510 })
					: C.err({ code: C.FederationErrorCode.InvalidRequest, description: "unknown nonce" });
			const freshness = { mode: "nonce", verify } as const;
			const check = async (claims: Record<string, unknown>, dpop: C.DpopVerificationPolicy) => {
				const jwt = await f.signed(
					f.client,
					"dpop+jwt",
					{ htm: "POST", htu: `${audience}/token`, jti: "one", iat: 100, ...claims },
					{ jwk: f.client.signer.publicJwk },
				);
				const headers = value(
					C.createClientAttestationRequestHeaders({
						...f,
						popJwt: undefined,
						proofMethod: "dpop_combined",
						dpopJwt: jwt,
					}),
				);
				return C.authenticateClientAttestationRequest(headers, {
					...f.verifier,
					storage: replayStorage({
						useJti: async (claim) => {
							replayDeadlines.push(claim.expiresAt);
							return true;
						},
					}),
					proofMethod: "dpop_combined",
					dpop,
				});
			};
			for (const nonce of [undefined, "old"]) {
				const result = await check(nonce ? { nonce } : {}, { request, freshness });
				t.equal(!result.ok && result.error.attestationError, "use_dpop_nonce");
			}
			const expired = await check(
				{ nonce: "old" },
				{
					request,
					freshness: { mode: "nonce", verify: () => C.ok({ issuedAt: 100, expiresAt: 1500 }) },
				},
			);
			t.equal(!expired.ok && expired.error.attestationError, "use_dpop_nonce");
			t.false(
				(await check({ nonce: "current" }, { request, expectedNonce: "current" })).ok,
				"client clock used by default",
			);
			t.false(
				(await check({ nonce: "current" }, { request, freshness, expectedNonce: "current" })).ok,
				"conflicting policies",
			);
			t.equal(
				value(await check({ nonce: "current", exp: 1505 }, { request, freshness })).expiresAt,
				1505,
			);
			t.equal(
				value(await check({ nonce: "current", jti: "two" }, { request, freshness })).expiresAt,
				1510,
			);
			t.deepEqual(replayDeadlines, [1505, 1510]);
		});
		Q.test(
			"DPoP distinguishes unavailable replay storage and interrupted verification",
			async (t) => {
				const f = await fixture();
				const dpopJwt = value(await C.createDpopProof(request, f.client, options));
				const headers = value(C.createClientAttestationRequestHeaders({ ...f, dpopJwt }));
				const verifier = {
					...f.verifier,
					dpop: { request },
					replay: { mode: "freshness-only" } as const,
				};
				const failed = await C.authenticateClientAttestationRequest(headers, {
					...verifier,
					storage: replayStorage({
						useJti: async () => {
							throw new Error("offline");
						},
					}),
				});
				t.equal(!failed.ok && failed.error.code, "server_error");
				t.strictEqual(!failed.ok && failed.error.attestationError, undefined);
				const controller = new AbortController();
				const engine = {
					...testEngine,
					verify: async () => {
						controller.abort();
						return new Promise<boolean>(() => {});
					},
				};
				const cancelled = await C.authenticateClientAttestationRequest(headers, {
					...verifier,
					engine,
					signal: controller.signal,
				});
				t.equal(!cancelled.ok && cancelled.error.code, "server_error");
			},
		);
		Q.test("independent DPoP uses its own algorithm policy", async (t) => {
			const f = await fixture();
			const key = new SigningEntryFixture((await generateSigningKey("Ed25519")).privateKey);
			const engine = createWebCryptoEngine(undefined, { algorithms: ["ES256", "Ed25519"] });
			const jwt = value(
				await C.createDpopProof(request, key, {
					...options,
					engine,
					allowedAlgorithms: ["Ed25519"],
				}),
			);
			const headers = value(C.createClientAttestationRequestHeaders({ ...f, dpopJwt: jwt }));
			const verifier = { ...f.verifier, engine, dpop: { request, allowedAlgorithms: ["Ed25519"] } };
			t.false(
				(
					await C.authenticateClientAttestationRequest(headers, {
						...verifier,
						allowedAlgorithms: ["ES256"],
					})
				).ok,
			);
			t.true((await C.authenticateClientAttestationRequest(headers, verifier)).ok);
		});
		Q.test("dedicated challenges, compact segments and resource response headers", async (t) => {
			const f = await fixture();
			const token = f.popJwt.split(".");
			token[2] = "A";
			t.false(C.createClientAttestationRequestHeaders({ ...f, popJwt: token.join(".") }).ok);
			const fetchOptions = {
				...options,
				httpClient: async () =>
					Response.json(
						{ attestation_challenge: "dedicated" },
						{ headers: { "DPoP-Nonce": "bad value" } },
					),
			};
			t.equal(value(await C.fetchAttestationChallenge(audience, fetchOptions)), "dedicated");
			t.false((await C.fetchAttestationChallenges(audience, fetchOptions)).ok);
			for (const status of [400, 401] as const) {
				const response = C.endpointAuthenticationErrorResponse({
					code: "invalid_request",
					description: "challenge required",
					authenticationResponse: {
						status,
						error: "use_attestation_challenge",
						headers: { "OAuth-Client-Attestation-Challenge": "fresh" },
					},
				});
				t.equal(response.status, status);
				t.equal(response.headers.get("OAuth-Client-Attestation-Challenge"), "fresh");
				t.strictEqual(
					response.headers.get("WWW-Authenticate"),
					status === 401 ? 'Bearer error="use_attestation_challenge"' : null,
				);
			}
			const response = C.endpointAuthenticationErrorResponse({
				code: "invalid_request",
				description: "nonce required",
				authenticationResponse: {
					status: 401,
					error: "use_dpop_nonce",
					headers: {
						"DPoP-Nonce": "fresh",
						"WWW-Authenticate":
							'Bearer realm="other", DPoP realm="one,two", error="old", algs="ES256"',
					},
				},
			});
			t.equal(
				response.headers.get("WWW-Authenticate"),
				'Bearer realm="other", DPoP realm="one,two", algs="ES256", error="use_dpop_nonce"',
			);
			t.equal(response.headers.get("DPoP-Nonce"), "fresh");
		});
		Q.test("a resource nonce challenge can select a realm when schemes repeat", (t) => {
			for (const swapped of [false, true]) {
				const challenges = ['DPoP realm="one"', 'DPoP realm="two,three", error="old"'];
				if (swapped) challenges.reverse();
				const protocol = {
					error: "use_dpop_nonce" as const,
					headers: {
						"DPoP-Nonce": "fresh",
						"WWW-Authenticate": challenges.join(", "),
					},
				};
				const error = { code: "invalid_request" as const, description: "nonce required" };
				const result = C.endpointAuthenticationErrorResponse(
					{
						...error,
						authenticationResponse: { ...protocol, realm: "two,three" },
					},
					"protected-resource",
				);
				t.equal(result.status, 401);
				t.equal(result.headers.get("DPoP-Nonce"), "fresh");
				t.equal(
					result.headers.get("WWW-Authenticate"),
					challenges.join(", ").replace('error="old"', 'error="use_dpop_nonce"'),
				);
				const ambiguous = C.endpointAuthenticationErrorResponse(
					{ ...error, authenticationResponse: protocol },
					"protected-resource",
				);
				t.strictEqual(ambiguous.headers.get("WWW-Authenticate"), null);
				const token = C.endpointAuthenticationErrorResponse(
					{
						...error,
						authenticationResponse: { error: "use_dpop_nonce", headers: { "DPoP-Nonce": "fresh" } },
					},
					"authorization-server",
				);
				t.equal(token.status, 400);
				t.strictEqual(token.headers.get("WWW-Authenticate"), null);
			}
		});
		Q.test("token form client_id binds both proof methods when present", async (t) => {
			for (const combined of [false, true])
				for (const clientId of ["instance", "different", undefined]) {
					const f = await fixture();
					const { clientId: _id, ...receiver } = f.verifier;
					const policy = { ...receiver, ...(clientId !== undefined && { clientId }) };
					const proofMethod = "dpop_combined" as const;
					const fields = combined
						? {
								attestationJwt: f.attestationJwt,
								proofMethod,
								dpopJwt: value(await C.createDpopProof(request, f.client, options)),
							}
						: f;
					const result = await C.authenticateClientAttestationRequest(
						value(C.createClientAttestationRequestHeaders(fields)),
						combined ? { ...policy, proofMethod, dpop: { request } } : policy,
					);
					t.equal(result.ok, clientId !== "different");
				}
		});
		Q.test(
			"a protected resource attaches the error to the request's authentication scheme",
			(t) => {
				for (const first of ["Bearer", "DPoP"]) {
					const second = first === "Bearer" ? "DPoP" : "Bearer";
					const initial = [first, second].map((scheme) => `${scheme} realm="issuer, tenant"`);
					for (const scheme of ["Bearer", "DPoP"] as const) {
						for (const error of [
							"use_fresh_attestation",
							"use_dpop_nonce",
							"invalid_dpop_proof",
						] as const) {
							const response = C.endpointAuthenticationErrorResponse({
								code: "invalid_request",
								description: "denied",
								authenticationResponse: {
									error,
									scheme,
									status: 401,
									headers: { "WWW-Authenticate": initial.join(", "), "DPoP-Nonce": "fresh" },
								},
							});
							const target = error === "use_fresh_attestation" ? scheme : "DPoP";
							t.equal(
								response.headers.get("WWW-Authenticate"),
								initial
									.map((field) => (field.startsWith(target) ? `${field}, error="${error}"` : field))
									.join(", "),
							);
						}
					}
				}
			},
		);
		Q.test("the host-selected profile and proof policy never fall back", async (t) => {
			const f = await fixture();
			const dpopJwt = value(await C.createDpopProof(request, f.client, options));
			const combined = value(
				C.createClientAttestationRequestHeaders({
					proofMethod: "dpop_combined",
					attestationJwt: f.attestationJwt,
					dpopJwt,
				}),
			);
			t.false((await C.authenticateClientAttestationRequest(combined, f.verifier)).ok);
			const headers = value(C.createClientAttestationRequestHeaders(f));
			const method = { proofMethod: "dpop_combined" as const, dpop: { request } };
			t.false(
				(await C.authenticateClientAttestationRequest(headers, { ...f.verifier, ...method })).ok,
			);
			const incompatibleChallenges = {
				...f.verifier,
				...method,
				expectedChallenge: "wrong channel",
			};
			t.false((await C.authenticateClientAttestationRequest(combined, incompatibleChallenges)).ok);
			const { profile: _, ...original } = f.verifier;
			const incompatible = { ...original, ...method };
			const issued = await f.signed(f.attester, "oauth-client-attestation+jwt", {
				...f.attestation,
				iss: "known-attester",
			});
			const dedicated = await f.signed(f.client, "oauth-client-attestation-pop+jwt", {
				...f.proof,
				iss: f.attestation.sub,
			});
			t.false((await C.authenticateClientAttestation(issued, dedicated, incompatible)).ok);
			t.true(
				(await C.authenticateClientAttestation(issued, dedicated, original)).ok,
				"the same pair works with its intended profile",
			);
			const resourceError = C.endpointAuthenticationErrorResponse({
				code: "invalid_request",
				description: "nonce required",
				authenticationResponse: {
					status: 401,
					error: "use_dpop_nonce",
					headers: { "DPoP-Nonce": "fresh" },
				},
			});
			t.equal(resourceError.headers.get("WWW-Authenticate"), 'DPoP error="use_dpop_nonce"');
		});
		Q.test(
			"effective metadata distinguishes token authentication, extra signals and extension methods",
			(t) => {
				const base = {
					issuer: audience,
					response_types_supported: ["code"],
					authorization_endpoint: `${audience}/authorize`,
					token_endpoint: `${audience}/token`,
				};
				const parses = (fields: Record<string, unknown>) =>
					C.parseOAuthAuthorizationServerMetadata({ ...base, ...fields }).success;
				for (const url of [
					"http://as.example/challenge",
					"mailto:as@example.org",
					"https://as.example/#fragment",
					"https://u:p@as.example/c",
					"invalid",
				]) {
					t.false(parses({ challenge_endpoint: url }));
					t.false(C.AttestationServerMetadataSchema.safeParse({ challenge_endpoint: url }).success);
				}
				t.true(parses({ challenge_endpoint: "https://as.example/challenge?tenant=a" }));
				for (const field of [
					"client_attestation_signing_alg_values_supported",
					"client_attestation_pop_signing_alg_values_supported",
					"dpop_signing_alg_values_supported",
					"client_attestation_pop_methods_supported",
				]) {
					for (const invalid of ["", "  "]) t.false(parses({ [field]: [invalid] }));
					t.true(parses({ [field]: ["future-extension"] }));
				}
				t.true(parses({ client_attestation_pop_methods_supported: ["none", "external_method"] }));
				t.false(parses({ client_attestation_pop_methods_supported: [] }));
				t.false(parses({ token_endpoint_auth_methods_supported: ["attest_jwt_client_auth_dpop"] }));
				t.true(
					parses({
						client_attestation_pop_methods_supported: ["dpop_combined"],
						dpop_signing_alg_values_supported: ["ES256"],
					}),
				);
				t.false(parses({ client_attestation_pop_methods_supported: ["attestation_pop_jwt"] }));
			},
		);
	});
};
