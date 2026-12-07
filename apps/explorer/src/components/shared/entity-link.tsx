/** Link an Entity Identifier to its Explorer inspection page. */

import { ExternalLink } from "lucide-react";
import { Link, useSearchParams } from "react-router";
import { toolUrl } from "@/lib/navigation";

interface EntityLinkProps {
	readonly entityId: string;
	readonly className?: string;
}

export function EntityLink({ entityId, className }: EntityLinkProps) {
	const [params] = useSearchParams();

	return (
		<Link
			to={toolUrl("/entity", entityId, params.get("anchor"))}
			className={`inline-flex items-center gap-1 font-mono text-sm text-brand-500 hover:text-brand-600 hover:underline ${className ?? ""}`}
		>
			{entityId}
			<ExternalLink className="size-3" />
		</Link>
	);
}
