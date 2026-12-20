/** Render the public keys belonging to one catalog anchor, including its full JWKS for Explorer. */
import { assertPublicJwk, type Jwk } from "@oidfed/crypto";
import { escapeHtml } from "./html.js";

export function anchorRow(
	scenario: string,
	title: string,
	entityId: string,
	jwks: { keys: Jwk[] },
) {
	if (!jwks.keys.length) throw new Error(`No public keys for ${entityId}`);
	const keys = jwks.keys.map((key) => assertPublicJwk(key));
	const ids = keys.map((key) => `<code>${escapeHtml(key.kid ?? "No key ID")}</code>`).join("<br>");
	return `<tr><th scope="row"><a href="/${escapeHtml(scenario)}/">${escapeHtml(title)}</a></th>
		<td><code>${escapeHtml(entityId)}</code></td><td>${ids}
		<details><summary>View public JWKS</summary><pre>${escapeHtml(JSON.stringify({ keys }, null, 2))}</pre></details></td></tr>`;
}
