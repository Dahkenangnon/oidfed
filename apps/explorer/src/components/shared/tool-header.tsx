/** Give Explorer tools a consistent heading and optional instructions. */
import type { ReactNode } from "react";

export function ToolHeader({ title, children }: { title: string; children?: ReactNode }) {
	return (
		<header className="space-y-1.5">
			<div aria-hidden="true" className="mb-2 h-1 w-8 rounded-full bg-brand-500" />
			<h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
			{children && (
				<p className="max-w-prose text-sm leading-relaxed text-muted-foreground">{children}</p>
			)}
		</header>
	);
}
