import { type HttpClient, signEntityStatement } from "@oidfed/core";
import { Command } from "commander";
import { describe, expect, it, vi } from "vitest";
import {
	generateSigningKey,
	SigningEntryFixture,
} from "../../../../tests/tap/fixtures/software-crypto.js";
import { handler, register } from "../../src/commands/verify.js";
import { JsonFormatter } from "../../src/output/json.js";
import { createLogger } from "../../src/util/logger.js";

const logger = createLogger({ quiet: true, verbose: false });
const formatter = new JsonFormatter();

async function makeSignedJwt(claims?: Record<string, unknown>) {
	const key = await generateSigningKey("ES256");
	const jwt = await signEntityStatement(
		{
			iss: "https://ta.example.com",
			sub: "https://ta.example.com",
			iat: 1000,
			exp: 9999999999,
			jwks: { keys: [key.publicKey] },
			...claims,
		},
		new SigningEntryFixture(key.privateKey),
	);
	return { jwt, key };
}

describe("verify handler", () => {
	it("honors --algorithm through the CLI entry point", async () => {
		const { jwt, key } = await makeSignedJwt();
		const program = new Command();
		register(program, {
			httpClient: async () => new Response(null, { status: 404 }),
			formatter,
			logger,
			readFile: async () => JSON.stringify({ keys: [key.publicKey] }),
		});
		const previousExitCode = process.exitCode;
		const stdout = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
		try {
			await program.parseAsync(["verify", jwt, "--algorithm", "PS256", "--jwks-file", "keys"], {
				from: "user",
			});
			expect(process.exitCode).toBe(1);
			expect(stdout).not.toHaveBeenCalled();
		} finally {
			stdout.mockRestore();
			process.exitCode = previousExitCode;
		}
	});

	it("verifies JWT with inline JWKS file", async () => {
		const { jwt, key } = await makeSignedJwt();
		const jwks = JSON.stringify({ keys: [key.publicKey] });

		const result = await handler(
			{ jwt, jwksFile: "/tmp/jwks.json" },
			{
				httpClient: async () => new Response("", { status: 404 }),
				formatter,
				logger,
				readFile: async () => jwks,
			},
		);
		expect(result.ok).toBe(true);
		if (result.ok) {
			const parsed = JSON.parse(result.value);
			expect(parsed.payload.iss).toBe("https://ta.example.com");
		}
	});

	it("verifies JWT by fetching JWKS from entity ID", async () => {
		const { jwt, key } = await makeSignedJwt();
		const ecJwt = await signEntityStatement(
			{
				iss: "https://ta.example.com",
				sub: "https://ta.example.com",
				iat: 1000,
				exp: 9999999999,
				jwks: { keys: [key.publicKey] },
			},
			new SigningEntryFixture(key.privateKey),
		);

		const client: HttpClient = async () =>
			new Response(ecJwt, {
				status: 200,
				headers: { "Content-Type": "application/entity-statement+jwt" },
			});

		const result = await handler(
			{ jwt, entityId: "https://ta.example.com" },
			{ httpClient: client, formatter, logger, readFile: async () => "" },
		);
		expect(result.ok).toBe(true);
		if (result.ok) {
			const parsed = JSON.parse(result.value);
			expect(parsed.payload.iss).toBe("https://ta.example.com");
		}
	});

	it.each([{}, { entityId: "https://ta.example.com" }])(
		"validates the discovered configuration without an algorithm flag (%j)",
		async (source) => {
			const { jwt, key } = await makeSignedJwt();
			const signer = new SigningEntryFixture(key.privateKey);
			const claims = {
				iss: "https://ta.example.com",
				sub: "https://ta.example.com",
				iat: 1000,
				exp: 9999999999,
				jwks: { keys: [key.publicKey] },
			};
			const other = new SigningEntryFixture((await generateSigningKey("ES256")).privateKey);
			for (const configuration of [
				await signEntityStatement(claims, other),
				await signEntityStatement(
					{ ...claims, iss: "https://other.example", sub: "https://other.example" },
					signer,
				),
				await signEntityStatement({ ...claims, sub: "https://other.example" }, signer),
				await signEntityStatement({ ...claims, exp: undefined }, signer),
				await signEntityStatement({ ...claims, iat: undefined }, signer),
			]) {
				const result = await handler(
					{ jwt, ...source },
					{
						httpClient: async () =>
							new Response(configuration, {
								headers: { "content-type": "application/entity-statement+jwt" },
							}),
						formatter,
						logger,
						readFile: async () => "",
					},
				);
				expect(result.ok).toBe(false);
			}
		},
	);

	it("auto-fetches JWKS from iss when no source specified", async () => {
		const { jwt, key } = await makeSignedJwt();
		const ecJwt = await signEntityStatement(
			{
				iss: "https://ta.example.com",
				sub: "https://ta.example.com",
				iat: 1000,
				exp: 9999999999,
				jwks: { keys: [key.publicKey] },
			},
			new SigningEntryFixture(key.privateKey),
		);

		const client: HttpClient = async () =>
			new Response(ecJwt, {
				status: 200,
				headers: { "Content-Type": "application/entity-statement+jwt" },
			});

		const result = await handler(
			{ jwt },
			{ httpClient: client, formatter, logger, readFile: async () => "" },
		);
		expect(result.ok).toBe(true);
	});

	it("returns error for invalid JWKS file", async () => {
		const { jwt } = await makeSignedJwt();
		const result = await handler(
			{ jwt, jwksFile: "/nonexistent" },
			{
				httpClient: async () => new Response("", { status: 404 }),
				formatter,
				logger,
				readFile: async () => {
					throw new Error("ENOENT");
				},
			},
		);
		expect(result.ok).toBe(false);
	});

	it("returns error when verification fails (wrong key)", async () => {
		const { jwt } = await makeSignedJwt();
		const otherKey = await generateSigningKey("ES256");
		const jwks = JSON.stringify({ keys: [otherKey.publicKey] });

		const result = await handler(
			{ jwt, jwksFile: "/tmp/jwks.json" },
			{
				httpClient: async () => new Response("", { status: 404 }),
				formatter,
				logger,
				readFile: async () => jwks,
			},
		);
		expect(result.ok).toBe(false);
	});
});
