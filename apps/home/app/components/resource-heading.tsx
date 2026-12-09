/** Present the title, introduction and optional actions of a project reference page. */
import type { ReactNode } from "react";

export function ResourceHeading({
	title,
	description,
	children,
}: {
	title: string;
	description: string;
	children?: ReactNode;
}) {
	return (
		<header className="resource-hero site-hero mb-8 rounded-lg px-5 py-7 sm:px-8 sm:py-10">
			<div className="site-hero-shapes" aria-hidden="true" />
			<div className="docs-article"><h1>{title}</h1></div>
			<p className="mt-3 max-w-[58ch] text-lg leading-relaxed text-muted-foreground">{description}</p>
			{children}
		</header>
	);
}
