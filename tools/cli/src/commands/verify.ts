/** Verify a JWT signature against a JWKS. */

import {
	decodeEntityConfiguration,
	decodeEntityStatement,
	err,
	FederationErrorCode,
	federationError,
	fetchEntityConfiguration,
	type HttpClient,
	type JWKSet,
	ok,
	type Result,
	verifyEntityStatement,
} from "@oidfed/core";
import { type BuiltinJwsAlgorithm, CLASSICAL_ALGORITHMS } from "@oidfed/crypto";
import { createWebCryptoEngine } from "@oidfed/crypto/web";
import type { Command } from "commander";
import type { OutputFormatter } from "../output/index.js";
import { isCliAlgorithm } from "../util/crypto.js";
import { parseEntityIdOrError } from "../util/entity-id.js";
import type { Logger } from "../util/logger.js";

export interface VerifyDeps {
	readonly httpClient: HttpClient;
	readonly formatter: OutputFormatter;
	readonly logger: Logger;
	readonly readFile: (path: string) => Promise<string>;
}

export interface VerifyArgs {
	readonly jwt: string;
	readonly algorithm?: string | undefined;
	readonly configurationAlgorithm?: string | undefined;
	readonly jwksFile?: string | undefined;
	readonly entityId?: string | undefined;
}

function verificationPolicy(allowedFederationAlgorithms: readonly BuiltinJwsAlgorithm[]) {
	return {
		engine: createWebCryptoEngine(undefined, { algorithms: allowedFederationAlgorithms }),
		allowedFederationAlgorithms,
	};
}

export async function handler(args: VerifyArgs, deps: VerifyDeps): Promise<Result<string>> {
	if (args.algorithm !== undefined && !isCliAlgorithm(args.algorithm))
		return err(
			federationError(
				FederationErrorCode.InvalidRequest,
				`Unsupported algorithm: ${args.algorithm}`,
			),
		);
	if (args.configurationAlgorithm !== undefined && !isCliAlgorithm(args.configurationAlgorithm))
		return err(
			federationError(
				FederationErrorCode.InvalidRequest,
				`Unsupported configuration algorithm: ${args.configurationAlgorithm}`,
			),
		);
	if (args.jwksFile !== undefined && args.configurationAlgorithm !== undefined)
		return err(
			federationError(
				FederationErrorCode.InvalidRequest,
				"--configuration-algorithm requires a discovered Entity Configuration",
			),
		);
	const targetAlgorithms = args.algorithm ? [args.algorithm] : CLASSICAL_ALGORITHMS;
	let jwks: JWKSet;

	if (args.jwksFile) {
		let raw: string;
		try {
			raw = await deps.readFile(args.jwksFile);
		} catch {
			return err(
				federationError(
					FederationErrorCode.InvalidRequest,
					`Cannot read JWKS file: ${args.jwksFile}`,
				),
			);
		}
		try {
			jwks = JSON.parse(raw) as JWKSet;
		} catch {
			return err(
				federationError(FederationErrorCode.InvalidRequest, "JWKS file is not valid JSON"),
			);
		}
	} else {
		// Determine entity ID: from --entity-id or from JWT iss claim
		let eid: string;
		if (args.entityId) {
			eid = args.entityId;
		} else {
			const decoded = decodeEntityStatement(args.jwt);
			if (!decoded.ok) return decoded;
			eid = (decoded.value.payload as Record<string, unknown>).iss as string;
			if (!eid) {
				return err(
					federationError(
						FederationErrorCode.InvalidRequest,
						"JWT has no iss claim; specify --jwks-file or --entity-id",
					),
				);
			}
		}

		const validEidResult = parseEntityIdOrError(eid);
		if (!validEidResult.ok) return validEidResult;
		const validEid = validEidResult.value;

		const configurationAlgorithms = args.configurationAlgorithm
			? [args.configurationAlgorithm]
			: [...new Set([...CLASSICAL_ALGORITHMS, ...targetAlgorithms])];
		const policy = verificationPolicy(configurationAlgorithms);
		const ecResult = await fetchEntityConfiguration(validEid, {
			httpClient: deps.httpClient,
			...policy,
		});
		if (!ecResult.ok) return ecResult;
		const ec = decodeEntityConfiguration(ecResult.value);
		if (!ec.ok) return ec;
		const payload = ec.value.payload;
		if (payload.iss !== validEid || payload.sub !== validEid)
			return err(
				federationError(
					FederationErrorCode.InvalidRequest,
					"Fetched configuration identifies another entity",
				),
			);
		const configuration = await verifyEntityStatement(ecResult.value, payload.jwks, policy);
		if (!configuration.ok) return configuration;
		jwks = payload.jwks;
	}

	const verified = await verifyEntityStatement(
		args.jwt,
		jwks,
		verificationPolicy(targetAlgorithms),
	);
	if (!verified.ok) return verified;

	return ok(
		deps.formatter.format({ header: verified.value.header, payload: verified.value.payload }),
	);
}

export function register(program: Command, deps: VerifyDeps): void {
	program
		.command("verify")
		.description("Verify a JWT signature against a JWKS")
		.argument("<jwt>", "JWT string to verify")
		.option("-a, --algorithm <alg>", "Require this signing algorithm for the target statement")
		.option(
			"--configuration-algorithm <alg>",
			"Require this signing algorithm for the fetched Entity Configuration",
		)
		.option("--jwks-file <path>", "Path to JWKS JSON file")
		.option("--entity-id <url>", "Fetch JWKS from this entity's configuration")
		.action(async (jwt: string, opts: Omit<VerifyArgs, "jwt">) => {
			const result = await handler({ jwt, ...opts }, deps);
			if (result.ok) {
				process.stdout.write(`${result.value}\n`);
			} else {
				deps.logger.error(result.error.description);
				process.exitCode = 1;
			}
		});
}
