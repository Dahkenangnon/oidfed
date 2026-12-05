import { ChevronRight, Pencil } from "lucide-react";
import { useEffect, useRef } from "react";
import { isRouteErrorResponse, Link, useLocation } from "react-router";
import { movedFragments } from "../lib/api-bookmarks.server";
import { DocsArticle } from "../components/docs-article";
import { guideCatalog, packagePages, renderDocumentation } from "../lib/docs.server";
import { docsSeo } from "../lib/docs-meta";
import { buildMeta, DOMAIN } from "../lib/seo";
import type { Route } from "./+types/docs";
import "./docs.css";

const packages = [
	["Core", "/docs/api/core"],
	["Crypto", "/docs/api/crypto"],
	["Authority", "/docs/api/authority"],
	["Leaf", "/docs/api/leaf"],
	["OIDC", "/docs/api/oidc"],
	["Wallet", "/docs/api/wallet"],
] as const;

const featureIndex = "/docs/features";
type DocsNavigation = Pick<Route.ComponentProps["loaderData"], "path" | "topics" | "apiPages">;

export function loader({ params }: Route.LoaderArgs) {
	const path = params["*"] ? `/docs/${params["*"].replace(/\/$/, "")}` : "/docs";
	const page = renderDocumentation(path);
	if (!page) throw new Response("Documentation page not found", { status: 404 });
	return { ...page, path, previous: movedFragments(path), topics: guideCatalog, apiPages: packagePages };
}

export function meta({ loaderData }: Route.MetaArgs) {
	if (!loaderData) {
		return buildMeta({
			title: "Documentation page not found",
			description:
				"Browse the OidFed documentation to find an OpenID Federation feature guide, a package API reference, or the v3 migration notes.",
			path: "/docs",
			noindex: true,
		});
	}
	const { title, description, section, breadcrumbs } = docsSeo({
		heading: loaderData.title,
		description: loaderData.description,
		path: loaderData.path,
	});
	const url = `${DOMAIN}${loaderData.path}`;
	return buildMeta({
		title,
		description,
		path: loaderData.path,
		ogType: "article",
		jsonLd: [
			{
				"@context": "https://schema.org",
				"@type": "TechArticle",
				"@id": `${url}#article`,
				headline: title,
				description,
				url,
				inLanguage: "en",
				articleSection: section,
				about: { "@type": "Thing", name: "OpenID Federation" },
				isPartOf: { "@id": `${DOMAIN}/#website` },
				publisher: { "@id": `${DOMAIN}/#organization` },
			},
			{
				"@context": "https://schema.org",
				"@type": "BreadcrumbList",
				"@id": `${url}#breadcrumbs`,
				itemListElement: breadcrumbs.map(({ name, path }, index) => ({
					"@type": "ListItem",
					position: index + 1,
					name,
					item: `${DOMAIN}${path}`,
				})),
			},
		],
	});
}

export default function Documentation({ loaderData }: Route.ComponentProps) {
	const { headings, html, path, edit, topics, apiPages } = loaderData;
	const sidebar = useRef<HTMLElement>(null);
	const { hash } = useLocation();
	useEffect(() => {
		const id = hash.slice(1);
		if (id && Object.hasOwn(loaderData.previous, id) && !document.getElementById(id)) {
			window.location.replace(loaderData.previous[id]!);
		}
	}, [hash, loaderData.previous]);

	useEffect(() => {
		const rail = sidebar.current;
		const active = rail?.querySelector('[aria-current="page"]');
		if (!rail || !active || !rail.clientHeight) return;
		const railBounds = rail.getBoundingClientRect();
		const linkBounds = active.getBoundingClientRect();
		if (linkBounds.top < railBounds.top || linkBounds.bottom > railBounds.bottom) {
			rail.scrollTop += linkBounds.top - railBounds.top - rail.clientHeight / 2;
		}
	}, [path]);

	return (
		<div className="docs-layout px-5 py-10 sm:px-6 sm:py-14">
			<details key={path} className="docs-sidebar" open={path === featureIndex}>
				<summary>Documentation menu</summary>
				<DocumentationNav path={path} topics={topics} apiPages={apiPages} />
			</details>
			<aside ref={sidebar} className="docs-sidebar-desktop">
				<DocumentationNav key={path} path={path} topics={topics} apiPages={apiPages} />
			</aside>
			<div className="docs-main min-w-0" data-entry={path === "/docs" || undefined}>
				{/* Precedes the article so it shares the first line of the rendered h1. */}
				{edit && <a
					href={edit}
					target="_blank"
					rel="noopener noreferrer"
					className="docs-edit site-link"
				>
					<Pencil aria-hidden className="size-3.5" /> {!edit.includes("/edit/") ? "View source" : "Edit on GitHub"}
				</a>}
				<DocsArticle html={html} />
			</div>
			{headings.length > 0 && (
				<nav aria-label="On this page" className="docs-outline">
					<p className="mb-3 text-sm font-semibold">On this page</p>
					<ul className="space-y-2 text-sm text-muted-foreground">
						{headings.map(({ id, label, level }) => (
							<li key={id} className={level === 3 ? "pl-3" : undefined}>
								<a
									href={`#${id}`}
									className="wrap-break-word hover:text-site-accent hover:underline"
								>
									{outlineLabel(label)}
								</a>
							</li>
						))}
					</ul>
				</nav>
			)}
		</div>
	);
}

function DocumentationNav({ path, topics, apiPages }: DocsNavigation) {
	return (
		<nav aria-label="Documentation" className="docs-nav">
			<section aria-label="Get started">
				<h2 className="docs-nav-heading">Get started</h2>
				<ul>
					<li>
						<DocumentationLink href="/docs" label="Overview" />
					</li>
					<li>
						<DocumentationLink href="/docs/api/migration-v3" label="Migrate to v3" />
					</li>
					<li>
						<DocumentationLink href="/docs/api/react-native" label="React Native" />
					</li>
				</ul>
			</section>
			<section aria-label="Feature guides">
				<details
					className="docs-nav-branch docs-nav-section"
					open={path === featureIndex || path.startsWith(`${featureIndex}/`)}
				>
					<summary className="docs-nav-heading">
						Feature guides <ChevronRight aria-hidden />
					</summary>
					<ul>
						<li>
							<DocumentationLink href={featureIndex} label="Guide index" />
						</li>
						{topics.map((topic) => {
							const label = guideLabel(topic.label);
							const current =
								path === topic.path || topic.guides.some((guide) => guide.path === path);
							return (
								<li key={topic.path}>
									{topic.guides.length === 0 ? (
										<DocumentationLink href={topic.path} label={label} />
									) : (
										<details
											className="docs-nav-branch"
											open={current}
											data-current={current || undefined}
										>
											<summary>
												<span>{label}</span> <ChevronRight aria-hidden />
											</summary>
											<ul>
												<li>
													<DocumentationLink
														href={topic.path}
														label="Overview"
														accessibleLabel={`${label} overview`}
													/>
												</li>
												{topic.guides.map((guide) => (
													<li key={guide.path}>
														<DocumentationLink href={guide.path} label={guideLabel(guide.label)} />
													</li>
												))}
											</ul>
										</details>
									)}
								</li>
							);
						})}
					</ul>
				</details>
			</section>
			<section aria-label="API reference">
				<h2 className="docs-nav-heading">API reference</h2>
				<ul>
					<li>
						<DocumentationLink href="/docs/api" label="API index" />
					</li>
					{packages.map(([label, href]) => {
						const pages = apiPages.filter((page) => page.path.startsWith(`${href}/`));
						const current = path === href || pages.some((page) => page.path === path);
						return (
							<li key={href} className="docs-nav-package" data-current={current || undefined}>
								<DocumentationLink href={href} label={label} />
								{pages.length > 0 && (
									<details className="docs-nav-branch" open={current}>
										<summary aria-label={`${label} reference pages`}>
											<ChevronRight aria-hidden />
										</summary>
										<ul>
											{pages.map((page) => (
												<li key={page.path}>
													<DocumentationLink href={page.path} label={page.label} />
												</li>
											))}
										</ul>
									</details>
								)}
							</li>
						);
					})}
				</ul>
			</section>
		</nav>
	);
}

/**
 * Offers a break before a `Type#member` separator so a long outline entry wraps
 * at the member boundary. Paired with `wrap-break-word`, which breaks a word
 * only when it cannot fit a line on its own, this keeps an identifier intact
 * unless it is genuinely wider than the rail.
 */
function outlineLabel(label: string) {
	const separator = label.indexOf("#");
	if (separator <= 0) return label;
	return (
		<>
			{label.slice(0, separator)}
			<wbr />
			{label.slice(separator)}
		</>
	);
}

function guideLabel(title: string) {
	return title.replace(/^\d+(?:\.\d+)*\.\s+/, "");
}

function DocumentationLink({
	href,
	label,
	accessibleLabel,
}: {
	href: string;
	label: string;
	accessibleLabel?: string;
}) {
	const current = useLocation().pathname.replace(/\/$/, "") === href;
	return (
		<Link
			to={href}
			aria-current={current ? "page" : undefined}
			aria-label={accessibleLabel}
			className="docs-nav-link"
		>
			{label}
		</Link>
	);
}

export function ErrorBoundary({ error }: Route.ErrorBoundaryProps) {
	const missing = isRouteErrorResponse(error) && error.status === 404;
	return (
		<section className="mx-auto max-w-3xl px-5 py-20 sm:px-8">
			<h1 className="site-section-title">
				{missing ? "Documentation page not found" : "Unable to load documentation"}
			</h1>
			<Link to="/docs" className="site-link mt-5 inline-block">
				Back to documentation
			</Link>
		</section>
	);
}
