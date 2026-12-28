/** Build reference pages from the libraries' published entry points, including Crypto subpaths. */
import {
	mkdirSync,
	mkdtempSync,
	readFileSync,
	readdirSync,
	renameSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { Application, Comment, CommentTag } from "typedoc";
import ts from "typescript";
import { apiSourceLinks } from "./api-source-links.mjs";

const home = fileURLToPath(new URL("../", import.meta.url));
const root = resolve(home, "../..");
const config = join(home, "tsconfig.docs.json");
const sourceUrl = apiSourceLinks(root, process.env.GITHUB_SHA);
const settings = ts.getParsedCommandLineOfConfigFile(
	config,
	{},
	{
		...ts.sys,
		onUnRecoverableConfigFileDiagnostic(diagnostic) {
			throw new Error(ts.flattenDiagnosticMessageText(diagnostic.messageText, "\n"));
		},
	},
);
if (settings.errors.length)
	throw new Error(
		ts.formatDiagnosticsWithColorAndContext(settings.errors, {
			getCurrentDirectory: () => home,
			getCanonicalFileName: (name) => name,
			getNewLine: () => "\n",
		}),
	);
const program = ts.createProgram(settings.fileNames, settings.options);
const checker = program.getTypeChecker();
const entries = [];
for (const name of ["wallet", "crypto", "core", "authority", "leaf", "oidc"]) {
	const dir = join(root, "packages", name);
	const manifest = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
	for (const [subpath, target] of Object.entries(manifest.exports)) {
		const module = target.import.types.replace(/^\.\/dist\//, "").replace(/\.d\.ts$/, "");
		const sourceFile = program.getSourceFile(join(dir, "src", module + ".ts"));
		if (!sourceFile) throw new Error(`Missing source for ${manifest.name}/${module}`);
		entries.push({ program, sourceFile, displayName: manifest.name + subpath.slice(1) });
	}
}

// The declaration of a schema-derived alias alone can hide all its public metadata fields.
function describeSchemaFields(module, entry) {
	const exports = checker.getExportsOfModule(checker.getSymbolAtLocation(entry.sourceFile));
	for (const member of module.children) {
		const exported = exports.find((symbol) => symbol.name === member.name);
		const symbol =
			exported && exported.flags & ts.SymbolFlags.Alias
				? checker.getAliasedSymbol(exported)
				: exported;
		const alias = symbol?.declarations?.find(ts.isTypeAliasDeclaration);
		if (!alias || !/\bz\.(?:infer|output)</.test(alias.type.getText())) continue;
		const type = checker.getTypeFromTypeNode(alias.type);
		if (checker.isArrayType(type) || type.isUnion()) continue;
		const rows = type.getProperties().map((field) => {
			const value = checker.getTypeOfSymbolAtLocation(field, alias);
			const display = checker.typeToString(value, alias).replaceAll("|", "\\|");
			return `| \`${field.name}\` | ${field.flags & ts.SymbolFlags.Optional ? "Optional" : "Required"} | \`${display}\` |`;
		});
		if (!rows.length) continue;
		member.comment ??= new Comment();
		member.comment.blockTags.push(
			new CommentTag("@remarks", [
				{
					kind: "text",
					text: [
						"Declared fields of the parsed value.",
						"",
						"| Field | Presence | Type |",
						"|---|---|---|",
						...rows,
					].join("\n"),
				},
			]),
		);
	}
}

const output = join(root, "docs/.api-reference");
const staging = mkdtempSync(join(tmpdir(), "oidfed-api-"));
try {
	const app = await Application.bootstrapWithPlugins({
		plugin: ["typedoc-plugin-markdown"],
		name: "OidFed API reference",
		tsconfig: config,
		readme: "none",
		excludePrivate: true,
		excludeProtected: true,
		excludeExternals: true,
		hideBreadcrumbs: true,
		hidePageHeader: true,
		parametersFormat: "table",
		sourceLinkTemplate: "https://github.com/Dahkenangnon/oidfed/blob/{gitRevision}/{path}#L{line}",
		gitRevision: "HEAD",
		disableGit: true,
		displayBasePath: root,
		basePath: root,
		outputs: [{ name: "markdown", path: staging }],
	});
	await app.initializeRepositories(entries);
	const project = app.converter.convert(entries);
	for (const reflection of Object.values(project.reflections)) {
		for (const source of reflection.sources ?? []) {
			const url = sourceUrl(source.fileName);
			source.url = url ? `${url}#L${source.line}` : undefined;
		}
	}
	const exportsByPackage = {};
	for (const entry of entries) {
		const module = project.children.find((child) => child.name === entry.displayName);
		describeSchemaFields(module, entry);
		exportsByPackage[entry.displayName] = [
			...new Set(module.children.map((member) => member.name)),
		].sort();
	}
	await app.generateOutputs(project);
	if (app.logger.hasErrors()) throw new Error("API documentation generation failed");
	for (const entry of entries) {
		const path = relative(root, entry.sourceFile.fileName).split(sep).join("/");
		const url = sourceUrl(path);
		const readme = join(staging, entry.displayName, "README.md");
		writeFileSync(readme, `\nDefined in: ${url ? `[${path}](${url})` : path}\n`, { flag: "a" });
	}
	const descriptions = {
		"@oidfed/authority": "Run a Trust Anchor or Intermediate and enroll subordinates.",
		"@oidfed/core": "Discover and validate trust chains, metadata policies, and Trust Marks.",
		"@oidfed/crypto": "Configure crypto engines, signers, keyrings, and compact JWS operations.",
		"@oidfed/crypto/web": "Use the Web Crypto engine and software signer.",
		"@oidfed/crypto/jose": "Use the optional JOSE adapter.",
		"@oidfed/leaf": "Publish a Leaf's signed Entity Configuration and attach roles.",
		"@oidfed/oidc": "Integrate OpenID Connect registration and OAuth roles.",
		"@oidfed/wallet": "Integrate wallet, issuer, and verifier roles and check attestations.",
	};
	const modules = Object.keys(exportsByPackage).sort().map((name) => {
		if (!descriptions[name]) throw new Error(`Missing API module description: ${name}`);
		return `- [${name}](${name}/README.md) — ${descriptions[name]}`;
	});
	writeFileSync(join(staging, "README.md"), ["# OidFed API reference", "", "## Modules", "", ...modules, ""].join("\n"));
	writeFileSync(join(staging, "exports.json"), JSON.stringify(exportsByPackage));

	// Readers can continue serving the previous build until each replacement page is complete.
	mkdirSync(output, { recursive: true });
	const files = readdirSync(staging, { recursive: true }).filter((name) =>
		/\.(?:md|json)$/.test(name),
	);
	for (const file of files) {
		const target = join(output, file);
		mkdirSync(dirname(target), { recursive: true });
		writeFileSync(target + "." + process.pid, readFileSync(join(staging, file)));
		renameSync(target + "." + process.pid, target);
	}
	const published = new Set(files);
	for (const file of readdirSync(output, { recursive: true })) {
		if (file.endsWith(".md") && !published.has(file)) rmSync(join(output, file), { force: true });
	}
} finally {
	rmSync(staging, { recursive: true, force: true });
}
