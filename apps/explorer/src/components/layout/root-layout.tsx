/** Wrap Explorer routes with shared navigation and layout controls. */

import {
	GitHubIcon,
	IntegrationContact,
	PopoverCreateHandle,
	PopoverTrigger,
	Separator,
	SidebarProvider,
	SidebarTrigger,
	Tooltip,
	TooltipPopup,
	TooltipTrigger,
} from "@oidfed/ui";
import { useRef, useState } from "react";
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
	const [lookupHelp] = useState(() => PopoverCreateHandle());
	const lookupButton = useRef<HTMLButtonElement>(null);
	useRouteMetadata(location.pathname);
	return (
		<SidebarProvider defaultOpen={getSidebarDefault()} className="md:h-svh md:overflow-hidden">
			<AppSidebar />
			<div className="relative flex min-w-0 flex-1 flex-col bg-background md:h-full md:overflow-hidden">
				<PublicLookupBoundary key={location.key}>
					<header className="grid min-h-12 shrink-0 grid-cols-[1fr_auto] items-center gap-1 md:flex md:gap-x-2 px-4 py-1 md:px-6 lg:px-8">
						<div className="flex min-w-0 items-center gap-2 md:hidden">
							<SidebarTrigger aria-label="Open navigation" className="md:hidden" />
							<Separator orientation="vertical" className="h-4 md:hidden" />
							<Link to="/" className="md:hidden" aria-label="@oidfed Explorer — home">
								<ExplorerBrand />
							</Link>
						</div>
						<div className="col-span-2 row-start-2 flex flex-wrap items-center justify-end gap-2 md:ml-auto">
							<ClientCredentials />
							<BrowserAccessHelp handle={lookupHelp} triggerRef={lookupButton} />
						</div>
						<div className="col-start-2 row-start-1 flex items-center gap-1">
							<ThemeToggle />
							<Tooltip>
								<TooltipTrigger
									render={
										<a
											href="https://github.com/Dahkenangnon/oidfed"
											target="_blank"
											rel="noopener noreferrer"
											aria-label="OidFed on GitHub"
											className="inline-flex size-9 items-center justify-center rounded-lg hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
										/>
									}
								>
									<GitHubIcon className="size-4" />
								</TooltipTrigger>
								<TooltipPopup>OidFed on GitHub</TooltipPopup>
							</Tooltip>
						</div>
					</header>
					<main className="min-w-0 flex-1 px-4 pb-8 pt-3 md:overflow-auto md:px-6 lg:px-8">
						<div className="mx-auto max-w-6xl">
							<Outlet />
						</div>
					</main>
				</PublicLookupBoundary>
				<footer className="flex shrink-0 flex-wrap items-baseline justify-center gap-x-2 border-t px-4 py-2 text-center text-xs leading-relaxed text-muted-foreground md:px-6 lg:px-8">
					<span>
						See the top bar for{" "}
						<PopoverTrigger
							handle={lookupHelp}
							className="cursor-pointer underline underline-offset-2 hover:text-foreground"
							onClick={() => lookupButton.current?.scrollIntoView({ block: "nearest" })}
						>
							privacy details
						</PopoverTrigger>
						.
					</span>
					<span aria-hidden="true" className="hidden md:inline">
						·
					</span>
					<IntegrationContact />
				</footer>
			</div>
		</SidebarProvider>
	);
}
