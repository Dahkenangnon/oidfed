/** Inspect issuer and owner policy for each declared Trust Mark type. */

import { EntityIdList } from "@/components/shared/entity-id-list";
import { EntityLink } from "@/components/shared/entity-link";

interface TrustMarkIssuersPanelProps {
	readonly trustMarkIssuers?: Record<string, string[]> | undefined;
	readonly trustMarkOwners?: Record<string, { sub: string; jwks: unknown }> | undefined;
}

export function TrustMarkIssuersPanel({
	trustMarkIssuers,
	trustMarkOwners,
}: TrustMarkIssuersPanelProps) {
	const types = [
		...new Set([...Object.keys(trustMarkIssuers ?? {}), ...Object.keys(trustMarkOwners ?? {})]),
	];
	if (!types.length) return null;
	return (
		<details className="rounded-lg border px-4 text-sm">
			<summary className="cursor-pointer py-3 font-medium">
				Trust Mark policy{" "}
				<span className="text-muted-foreground">
					· {types.length} {types.length === 1 ? "type" : "types"}
				</span>
			</summary>
			{types.map((type) => {
				const issuers = Object.hasOwn(trustMarkIssuers ?? {}, type)
					? trustMarkIssuers?.[type]
					: undefined;
				const owner = Object.hasOwn(trustMarkOwners ?? {}, type)
					? trustMarkOwners?.[type]
					: undefined;
				const keys = (owner?.jwks as { keys?: unknown[] } | undefined)?.keys;
				return (
					<details key={type} className="border-t py-2">
						<summary className="cursor-pointer break-all">
							<code>{type}</code>
							{issuers && (
								<span className="ml-2 text-xs text-muted-foreground">
									{issuers.length
										? `${issuers.length} listed issuer${issuers.length === 1 ? "" : "s"}`
										: "Any issuer with a valid path"}
								</span>
							)}
						</summary>
						<div className="space-y-2 py-2 pl-3">
							{issuers && (
								<div>
									<p className="font-medium">Authorized issuers</p>
									{issuers.length ? (
										<EntityIdList ids={issuers} />
									) : (
										"Any issuer with a valid path to this anchor"
									)}
								</div>
							)}
							{owner && (
								<div className="break-all">
									<p className="font-medium">Trust Mark owner</p>
									<EntityLink entityId={owner.sub} /> · {keys?.length ?? 0}{" "}
									{(keys?.length ?? 0) === 1 ? "key" : "keys"}
								</div>
							)}
						</div>
					</details>
				);
			})}
		</details>
	);
}
