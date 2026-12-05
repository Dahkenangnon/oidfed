/** Report npm's OIDC exchange stage without printing credentials, URLs or registry response bodies. */
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export function describeNpmAuthentication(log) {
	const exchange = log.match(/http fetch POST (\d{3}) https:\/\/registry\.npmjs\.org\/-\/npm\/v1\/oidc\/token\/exchange\/package\//);
	if (log.includes("verbose oidc Successfully retrieved and set token"))
		return "npm obtained a publish token from the registry. Check the upload result and the publisher's allowed actions.";
	if (exchange)
		return `npm requested a GitHub identity and contacted the registry. The OIDC exchange returned HTTP ${exchange[1]}.`;
	if (log.includes("oidc Failed token exchange request"))
		return "npm obtained an identity, but its registry token exchange failed.";
	if (/oidc (?:Skipped because|Failed to fetch id_token from GitHub)/.test(log))
		return "npm could not obtain an identity for trusted publishing. Check the workflow's id-token permission.";
	return "The npm log contains no recognized OIDC exchange result.";
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	const directory = process.argv[2];
	const files = existsSync(directory) ? readdirSync(directory).filter(name => name.endsWith("-debug-0.log")) : [];
	const logs = files.map(name => readFileSync(join(directory, name), "utf8")).join("\n");
	console.log(describeNpmAuthentication(logs));
}
