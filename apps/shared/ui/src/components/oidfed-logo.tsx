/** Display OidFed branding in site navigation and while an operation is pending. */

import type { ReactNode } from "react";
import { cn } from "../lib/utils";

export function OidfedLogoMark({ label = "OidFed" }: { label?: string }) {
	return <img src="/icon-192.png" width="28" height="28" alt={label} />;
}

export function OidfedLogo({
	app,
	compact = false,
}: {
	app?: "Explorer" | "Learn";
	compact?: boolean;
}) {
	if (compact) return <OidfedLogoMark label={app ? `OidFed ${app}` : "OidFed"} />;
	return (
		<span className="inline-flex shrink-0 items-center gap-2">
			<span className="oidfed-wordmark" aria-hidden="true" />
			<span className="sr-only">OidFed</span>
			{app && <span className="text-sm font-medium">{app}</span>}
		</span>
	);
}

export function OidfedProgress({
	children,
	className,
}: {
	children: ReactNode;
	className?: string;
}) {
	return (
		<p
			role="status"
			className={cn("flex items-center gap-2 text-sm text-muted-foreground", className)}
		>
			<span className="oidfed-loading-mark" aria-hidden="true" />
			{children}
		</p>
	);
}
