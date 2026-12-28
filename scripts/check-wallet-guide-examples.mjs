/** Typecheck and execute the public examples from the Wallet guides in disposable ESM modules. */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const sources = [
	"docs/features/8.2.caching.md",
	"docs/features/16.2.wallet-discovery.md",
	"docs/features/16.13.wallet-offline.md",
	"docs/features/16.4.wallet-attestation-issuance.md",
	"docs/features/16.5.wallet-attestation-verification.md",
	"docs/features/16.8.wallet-request-validation.md",
	"packages/wallet/README.md",
];
const dir = mkdtempSync(join(tmpdir(), "oidfed-wallet-guides-"));
try {
	symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "dir");
	writeFileSync(join(dir, "package.json"), '{"type":"module"}');
	writeFileSync(
		join(dir, "tsconfig.json"),
		JSON.stringify({
			compilerOptions: {
				target: "ES2022",
				module: "NodeNext",
				strict: true,
				exactOptionalPropertyTypes: true,
				skipLibCheck: true,
				types: [],
				outDir: "out",
			},
			include: ["*.ts"],
		}),
	);
	const examples = [];
	for (const source of sources) {
		const lines = readFileSync(join(root, source), "utf8").split("\n");
		let heading = "";
		for (let i = 0; i < lines.length; i++) {
			if (/^#{1,6} /.test(lines[i])) heading = lines[i].replace(/^#+ /, "");
			if (!/^```(?:ts|typescript|js|javascript)\b/i.test(lines[i])) continue;
			const start = ++i;
			while (i < lines.length && !/^```\s*$/.test(lines[i])) i++;
			const label = `${source}:${start} · ${heading}`;
			if (i === lines.length) throw new Error(`Unclosed fence at ${label}`);
			const code = lines.slice(start, i).join("\n");
			const name = code.match(/^(?:export )?(?:async )?function (\w+)\(/m)?.[1];
			if (!name || examples.some((example) => example.name === name))
				throw new Error(`Missing unique example at ${label}`);
			writeFileSync(join(dir, name + ".ts"), code + `\nexport { ${name} as example };\n`);
			examples.push({ name, label });
		}
	}
	if (!examples.length) throw new Error("No Wallet guide examples found");
	execFileSync(join(root, "node_modules/.bin/tsc"), ["-p", dir], { stdio: "inherit" });
	let failures = 0;
	for (const { name, label } of examples) {
		try {
			execFileSync(
				process.execPath,
				[
					"--import",
					"tsx",
					"tests/docs/wallet-guide-cases.mjs",
					name,
					join(dir, "out", name + ".js"),
				],
				{ cwd: root, stdio: "inherit" },
			);
			console.log(`PASS types + runtime: ${label} (${name})`);
		} catch {
			failures++;
			console.error(`FAIL runtime: ${label} (${name})`);
		}
	}
	if (failures) throw new Error(`${failures} of ${examples.length} Wallet guide examples failed`);
} finally {
	rmSync(dir, { recursive: true, force: true });
}
