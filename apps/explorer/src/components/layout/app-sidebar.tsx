/** Organize Explorer tools and external resources in the navigation sidebar. */

import {
	GitHubIcon,
	Menu,
	MenuItem,
	MenuPopup,
	MenuTrigger,
	Separator,
	Sidebar,
	SidebarContent,
	SidebarFooter,
	SidebarGroup,
	SidebarGroupContent,
	SidebarGroupLabel,
	SidebarHeader,
	SidebarMenu,
	SidebarMenuButton,
	SidebarMenuItem,
	Tooltip,
	TooltipPopup,
	TooltipTrigger,
	useSidebar,
} from "@oidfed/ui";
import {
	BadgeCheck,
	BookOpen,
	ChevronUp,
	ExternalLink,
	FileSearch,
	Globe,
	Link,
	List,
	MoreHorizontal,
	PanelLeftClose,
	PanelLeftOpen,
	Settings,
} from "lucide-react";
import { useLocation, useNavigate } from "react-router";

import { ExplorerBrand } from "@/components/shared/explorer-brand";
import { entityFromLocation, toolUrl } from "@/lib/navigation";

interface NavItem {
	readonly label: string;
	readonly path: string;
	readonly icon: React.ComponentType<{ className?: string }>;
}

const workspaces = {
	federation: [
		{ label: "Entity Inspector", path: "/entity", icon: FileSearch },
		{ label: "Browse Entities", path: "/directory", icon: List },
		{ label: "Trust Chain", path: "/chain", icon: Link },
		{ label: "Trust Marks", path: "/trust-marks", icon: BadgeCheck },
	],
	oidc: [
		{ label: "Inspect participant", path: "/oidc", icon: FileSearch },
		{ label: "Compare RP and OP trust", path: "/oidc/compare", icon: Link },
	],
	wallet: [
		{ label: "Inspect participant trust", path: "/wallet", icon: FileSearch },
		{ label: "Discover participants", path: "/wallet/directory", icon: List },
	],
} satisfies Record<string, NavItem[]>;

const externalLinks = [
	{ label: "Home Page", href: "https://oidfed.com", icon: Globe },
	{ label: "fed.oidfed.com", href: "https://fed.oidfed.com", icon: Globe },
	{ label: "Learn OpenID Federation", href: "https://learn.oidfed.com", icon: BookOpen },
	{ label: "GitHub Repos", href: "https://github.com/Dahkenangnon/oidfed", icon: GitHubIcon },
] as const;

export function AppSidebar() {
	const location = useLocation();
	const navigate = useNavigate();
	const { state, isMobile, toggleSidebar, setOpenMobile } = useSidebar();
	const isCollapsed = !isMobile && state === "collapsed";
	const workspace = location.pathname.startsWith("/wallet")
		? "wallet"
		: location.pathname.startsWith("/oidc")
			? "oidc"
			: "federation";
	const entity = entityFromLocation(location.pathname, location.search);
	const anchor = new URLSearchParams(location.search).get("anchor");
	const go = (path: string) => {
		setOpenMobile(false);
		navigate(toolUrl(path, entity, anchor));
	};

	return (
		<Sidebar collapsible="icon">
			<SidebarHeader>
				<SidebarMenu>
					<SidebarMenuItem>
						<div className="flex items-center gap-1">
							<SidebarMenuButton
								size="lg"
								onClick={() => {
									setOpenMobile(false);
									navigate("/");
								}}
								className="cursor-pointer flex-1"
							>
								<ExplorerBrand compact={isCollapsed} />
							</SidebarMenuButton>
							{!isCollapsed && (
								<Tooltip>
									<TooltipTrigger
										render={
											<button
												type="button"
												aria-label="Collapse sidebar"
												onClick={toggleSidebar}
												className="flex size-8 items-center justify-center rounded-md text-sidebar-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground shrink-0"
											/>
										}
									>
										<PanelLeftClose className="size-4" />
									</TooltipTrigger>
									<TooltipPopup>Collapse sidebar</TooltipPopup>
								</Tooltip>
							)}
						</div>
					</SidebarMenuItem>
					{isCollapsed && (
						<SidebarMenuItem>
							<Tooltip>
								<TooltipTrigger
									render={
										<button
											type="button"
											aria-label="Expand sidebar"
											onClick={toggleSidebar}
											className="flex size-8 items-center justify-center rounded-md text-sidebar-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground w-full"
										/>
									}
								>
									<PanelLeftOpen className="size-4" />
								</TooltipTrigger>
								<TooltipPopup side="right">Expand sidebar</TooltipPopup>
							</Tooltip>
						</SidebarMenuItem>
					)}
				</SidebarMenu>
			</SidebarHeader>

			<SidebarContent>
				<SidebarGroup>
					<SidebarGroupLabel>Workspace</SidebarGroupLabel>
					<select
						aria-label="Workspace"
						className="w-full rounded border bg-background p-1 text-sm"
						value={workspace}
						onChange={(event) =>
							go(event.target.value === "federation" ? "/entity" : `/${event.target.value}`)
						}
					>
						<option value="federation">Federation</option>
						<option value="oidc">OpenID Connect</option>
						<option value="wallet">Wallet</option>
					</select>
					<SidebarGroupContent>
						<SidebarMenu>
							{workspaces[workspace].map((item) => (
								<SidebarMenuItem key={item.path}>
									<SidebarMenuButton
										aria-label={item.label}
										title={item.label}
										data-active={location.pathname.replace(/\/$/, "") === item.path}
										onClick={() => go(item.path)}
									>
										<item.icon className="size-4" />
										<span>{item.label}</span>
									</SidebarMenuButton>
								</SidebarMenuItem>
							))}
						</SidebarMenu>
						{workspace === "federation" && (
							<details className="mt-3 px-2 text-sm">
								<summary className="cursor-pointer">More tools</summary>
								{(
									[
										["/chain/supplied", "Validate supplied chain"],
										["/evidence", "Subordinate evidence"],
										["/resolve", "Query resolver"],
										["/diff", "Compare metadata"],
										["/health", "Endpoint health"],
										["/expiry", "Scan expiry"],
										["/policy", "Policy Simulator"],
									] as const
								).map(([path, label]) => (
									<button
										key={path}
										type="button"
										className="block py-1 text-left hover:underline"
										onClick={() => go(path)}
									>
										{label}
									</button>
								))}
							</details>
						)}
					</SidebarGroupContent>
				</SidebarGroup>
			</SidebarContent>

			<SidebarFooter>
				<SidebarMenu>
					<SidebarMenuItem>
						<Menu>
							<MenuTrigger
								render={
									<SidebarMenuButton aria-label="More OidFed links" className="cursor-pointer" />
								}
							>
								<MoreHorizontal aria-hidden="true" className="size-4" />
								<span>More</span>
								<ChevronUp
									aria-hidden="true"
									className="ml-auto size-3 opacity-50 group-data-[collapsible=icon]:hidden"
								/>
							</MenuTrigger>
							<MenuPopup
								align="start"
								className="w-60"
								side={isCollapsed ? "right" : "top"}
								sideOffset={8}
							>
								{externalLinks.map((item) => (
									<MenuItem
										closeOnClick
										key={item.href}
										render={<a href={item.href} target="_blank" rel="noopener noreferrer" />}
									>
										<item.icon aria-hidden="true" />
										<span>{item.label}</span>
										<ExternalLink aria-hidden="true" className="ml-auto size-3 opacity-50" />
									</MenuItem>
								))}
							</MenuPopup>
						</Menu>
					</SidebarMenuItem>
					<Separator className="my-1" />
					<SidebarMenuItem>
						<SidebarMenuButton
							data-active={location.pathname === "/settings"}
							onClick={() => go("/settings")}
							className="cursor-pointer border border-brand-500/25 bg-brand-500/10 text-brand-700 shadow-xs hover:bg-brand-500/15 hover:text-brand-800 dark:border-brand-400/25 dark:bg-brand-400/10 dark:text-brand-300 dark:hover:bg-brand-400/15 dark:hover:text-brand-200"
						>
							<Settings className="size-4 text-brand-600 dark:text-brand-300" />
							<span className="font-medium">Settings</span>
							<span className="ml-auto rounded-sm bg-brand-500 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wider text-white group-data-[collapsible=icon]:hidden dark:bg-brand-400 dark:text-neutral-950">
								Setup
							</span>
						</SidebarMenuButton>
					</SidebarMenuItem>
				</SidebarMenu>
			</SidebarFooter>
		</Sidebar>
	);
}
