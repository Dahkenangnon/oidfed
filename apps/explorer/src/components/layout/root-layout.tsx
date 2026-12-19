/** Wrap Explorer routes with shared navigation and layout controls. */

import { IntegrationContact, Separator, SidebarProvider, SidebarTrigger } from "@oidfed/ui";
import { Link, Outlet, useLocation } from "react-router";
import { BrowserAccessHelp } from "@/components/shared/browser-access-help";
import { ClientCredentials } from "@/components/shared/client-credentials";
import { ExplorerBrand } from "@/components/shared/explorer-brand";
import { PublicLookupBoundary } from "@/hooks/use-public-lookup";
import { useRouteMetadata } from "@/hooks/use-route-metadata";
import { AppSidebar } from "./app-sidebar";
import { ThemeToggle } from "./theme-toggle";

function getSidebarDefault(): boolean {
	const match = document.cookie.match(/(?:^|; )sidebar_state=([^;]*)/);
	return match?.[1] ? decodeURIComponent(match[1]) !== "false" : true;
}

export function RootLayout() {
	const location = useLocation();
	useRouteMetadata(location.pathname);
	return (
		<SidebarProvider defaultOpen={getSidebarDefault()} className="h-svh overflow-hidden">
			<AppSidebar />
			<div className="relative flex h-full min-w-0 flex-1 flex-col overflow-hidden bg-background">
				<PublicLookupBoundary key={location.key}>
					<header className="flex min-h-12 shrink-0 flex-wrap items-center gap-x-2 px-4 py-1 md:px-6 lg:px-8">
						<SidebarTrigger className="md:hidden" />
						<Separator orientation="vertical" className="h-4 md:hidden" />
						<Link to="/" className="md:hidden" aria-label="@oidfed Explorer — home">
							<ExplorerBrand />
						</Link>
						<div className="ml-auto flex flex-wrap items-center gap-2">
							<ClientCredentials />
							<BrowserAccessHelp />
						</div>
						<ThemeToggle />
					</header>
					<main className="flex-1 overflow-auto px-4 pb-8 md:px-6 lg:px-8">
						<div className="mx-auto max-w-6xl">
							<Outlet />
						</div>
					</main>
				</PublicLookupBoundary>
				<footer className="shrink-0 border-t px-4 py-2 md:px-6 lg:px-8">
					<p className="text-center text-xs leading-snug text-muted-foreground">
						The relay sees lookup URLs and parameters. Authenticated relay requests also disclose
						the assertion and response. Private keys stay in your tab.{" "}
						<a
							href="https://github.com/Dahkenangnon/oidfed/tree/main/apps/explorer"
							className="underline underline-offset-2 hover:text-foreground"
						>
							Audit the source
						</a>
						{" or "}
						<a
							href="https://github.com/Dahkenangnon/oidfed/blob/main/apps/explorer/docs/README.md#deploy-on-cloudflare-pages"
							className="underline underline-offset-2 hover:text-foreground"
						>
							self-host Explorer
						</a>
						.
						{" · "}
						<IntegrationContact />
					</p>
					<p className="text-center text-xs text-muted-foreground">
						By{" "}
						<a
							href="https://github.com/Dahkenangnon"
							target="_blank"
							rel="noopener noreferrer"
							className="underline underline-offset-2 hover:text-foreground"
						>
							Justin Dah-kenangnon
						</a>
						{" · "}
						<a
							href="https://github.com/Dahkenangnon/oidfed"
							target="_blank"
							rel="noopener noreferrer"
							className="underline underline-offset-2 hover:text-foreground"
						>
							Repos
						</a>
						{" · "}
						<a
							href="https://github.com/Dahkenangnon/oidfed/issues"
							target="_blank"
							rel="noopener noreferrer"
							className="underline underline-offset-2 hover:text-foreground"
						>
							Issues
						</a>
						{" · "}
						<IntegrationContact />
					</p>
				</footer>
			</div>
		</SidebarProvider>
	);
}
