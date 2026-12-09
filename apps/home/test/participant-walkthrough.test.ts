/** Typecheck the displayed SDK calls against the public packages with application-owned inputs. */
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { test } from "node:test";
import ts from "typescript";
import { operations, tracks } from "../app/lib/participant-walkthrough";

test("the production showcase uses public SDK contracts for all three protocol roles", () => {
	const inputs = `
import { createTrustAnchorSet, discoverEntity, type CryptoContext, type EntityId,
  type FederationStorage, type JWKSet, type EntityStatementMetadata } from "@oidfed/core";
import type { RotatingKeyring, Signer, CryptoEngine } from "@oidfed/crypto";
import { TrustAnchor, type Intermediate } from "@oidfed/authority";
import { Leaf } from "@oidfed/leaf";
import { OidcRelyingPartyRole } from "@oidfed/oidc";
import { CredentialVerifierRole, CredentialIssuerRole, WalletInstance } from "@oidfed/wallet";

declare const anchorId: EntityId, participantId: EntityId, superiorId: EntityId, opEntityId: EntityId,
  authorizationServerId: EntityId;
declare const approvedAnchorKeys: JWKSet, approvedFederationKeys: JWKSet, credentialSigningKeys: JWKSet;
declare const engine: CryptoEngine, authorityCrypto: CryptoContext;
declare const participantStorage: FederationStorage, authorityStorage: FederationStorage;
declare const nextSigner: Signer, keyring: RotatingKeyring;
declare const fetchEndpoint: string, listEndpoint: string, callbackUri: string, responseUri: string,
  credentialEndpoint: string, state: string, nonce: string;
declare const supportedFormats: Record<string, unknown>, credentialTypes: Record<string, unknown>;
declare const participantMetadata: EntityStatementMetadata, superior: TrustAnchor | Intermediate;
`;
	const files = new Map(
		Object.entries(tracks).map(([id, track]) => [
			resolve(import.meta.dirname, `showcase-${id}.mts`),
			[
				inputs,
				track.roleSource,
				operations.join,
				operations.establish,
				operations.custody,
				operations.publish,
				operations.enroll,
				track.operation,
				operations.inspect,
				operations.rotate,
			].join("\n"),
		]),
	);
	const options: ts.CompilerOptions = {
		target: ts.ScriptTarget.ES2022,
		module: ts.ModuleKind.NodeNext,
		strict: true,
		noEmit: true,
		skipLibCheck: true,
	};
	const host = ts.createCompilerHost(options);
	const read = host.readFile.bind(host);
	host.readFile = (path) => files.get(path) ?? read(path);
	const program = ts.createProgram([...files.keys()], options, host);
	const diagnostics = ts.getPreEmitDiagnostics(program);
	assert.equal(diagnostics.length, 0, ts.formatDiagnosticsWithColorAndContext(diagnostics, host));
});
