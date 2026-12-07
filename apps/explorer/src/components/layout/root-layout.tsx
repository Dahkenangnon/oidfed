/** Wrap Explorer routes with shared navigation and layout controls. */

import { OidfedLogo, Separator, SidebarProvider, SidebarTrigger } from "@oidfed/ui";
import { Link, Outlet, useLocation } from "react-router";
import { BrowserAccessHelp } from "@/components/shared/browser-access-help";
import { LookupNotices, PublicLookupBoundary } from "@/hooks/use-public-lookup";
import { AppSidebar } from "./app-sidebar";
import { ThemeToggle } from "./theme-toggle";

function getSidebarDefault(): boolean {
	const match = document.cookie.match(/(?:^|; )sidebar_state=([^;]*)/);
	return match?.[1] ? decodeURIComponent(match[1]) !== "false" : true;
}

export function RootLayout() {
	const location = useLocation();
	return (
		<SidebarProvider defaultOpen={getSidebarDefault()} className="h-svh overflow-hidden">
			<AppSidebar />
			<div className="relative flex h-full min-w-0 flex-1 flex-col overflow-hidden bg-background">
				<PublicLookupBoundary key={location.key}>
					<header className="flex min-h-12 shrink-0 flex-wrap items-center gap-x-2 px-4 py-1 md:px-6 lg:px-8">
						<SidebarTrigger className="md:hidden" />
						<Separator orientation="vertical" className="h-4 md:hidden" />
						<Link to="/" className="md:hidden" aria-label="@oidfed Explorer — home">
							<OidfedLogo
								label="OidFed Explorer"
								markClassName="size-7"
								labelClassName="text-[14px]"
							/>
						</Link>
						<LookupNotices />
						<div className="ml-auto">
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
						The relay sees lookup URLs and parameters. Keep credentials and private keys out of
						lookups.{" "}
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
					</p>
				</footer>
			</div>
		</SidebarProvider>
	);
}
