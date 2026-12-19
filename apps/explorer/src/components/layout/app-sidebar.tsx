/** Navigate Explorer workspaces and tools in the desktop rail and mobile drawer. */

import {
	GitHubIcon,
	Menu,
	MenuItem,
	MenuPopup,
	MenuTrigger,
	Sidebar,
	SidebarContent,
	SidebarFooter,
	SidebarGroup,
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
	Link as ChainIcon,
	Check,
	ChevronDown,
	ExternalLink,
	FileSearch,
	Globe,
	KeyRound,
	List,
	Network,
	PanelLeftClose,
	PanelLeftOpen,
	Settings,
	Wallet,
	Wrench,
	X,
} from "lucide-react";
import { Link, useLocation } from "react-router";
import { ExplorerBrand } from "@/components/shared/explorer-brand";
import { entityFromLocation, toolUrl } from "@/lib/navigation";

const workspaces = [
	{
		label: "Federation",
		icon: Network,
		tools: [
			{ label: "Entity Inspector", path: "/entity", icon: FileSearch },
			{ label: "Browse Entities", path: "/directory", icon: List },
			{ label: "Trust Chain", path: "/chain", icon: ChainIcon },
			{ label: "Trust Marks", path: "/trust-marks", icon: BadgeCheck },
		],
	},
	{
		label: "OpenID Connect",
		icon: KeyRound,
		tools: [
			{ label: "Inspect participant", path: "/oidc", icon: FileSearch },
			{ label: "Compare RP and OP trust", path: "/oidc/compare", icon: ChainIcon },
		],
	},
	{
		label: "Wallet",
		icon: Wallet,
		tools: [
			{ label: "Inspect participant trust", path: "/wallet", icon: FileSearch },
			{ label: "Discover participants", path: "/wallet/directory", icon: List },
		],
	},
] as const;

const moreTools = [
	["/chain/supplied", "Validate supplied chain"],
	["/evidence", "Subordinate evidence"],
	["/resolve", "Query resolver"],
	["/diff", "Compare metadata"],
	["/health", "Endpoint health"],
	["/expiry", "Scan expiry"],
	["/policy", "Policy Simulator"],
] as const;

const resources = [
	{ label: "OidFed home", href: "https://oidfed.com", icon: Globe },
	{ label: "fed.oidfed.com", href: "https://fed.oidfed.com", icon: Network },
	{ label: "Learn OpenID Federation", href: "https://learn.oidfed.com", icon: BookOpen },
	{
		label: "Explorer source",
		href: "https://github.com/Dahkenangnon/oidfed/tree/main/apps/explorer",
		icon: GitHubIcon,
	},
	{
		label: "Self-host Explorer",
		href: "https://github.com/Dahkenangnon/oidfed/blob/main/apps/explorer/docs/README.md#deploy-on-cloudflare-pages",
		icon: BookOpen,
	},
	{
		label: "Report an issue",
		href: "https://github.com/Dahkenangnon/oidfed/issues",
		icon: GitHubIcon,
	},
];

export function AppSidebar() {
	const location = useLocation();
	const { state, isMobile, toggleSidebar, setOpenMobile } = useSidebar();
	const rail = !isMobile && state === "collapsed";
	const path = location.pathname.replace(/\/$/, "");
	const workspace = workspaces.find((w) => w.tools.some((t) => t.path === path)) ?? workspaces[0];
	const secondary = moreTools.some(([target]) => target === path);
	const entity = entityFromLocation(location.pathname, location.search);
	const anchor = new URLSearchParams(location.search).get("anchor");
	const url = (target: string) => toolUrl(target, entity, anchor);
	const closeDrawer = () => setOpenMobile(false);
	const activePath =
		!secondary && /^\/(entity|chain)\/[^/]+$/.test(path)
			? path.slice(0, path.lastIndexOf("/"))
			: path;
	const toggleLabel = isMobile ? "Close navigation" : rail ? "Expand sidebar" : "Collapse sidebar";
	const ToggleIcon = isMobile ? X : rail ? PanelLeftOpen : PanelLeftClose;
	const switchLabel = `Switch tools · ${workspace.label}`;

	return (
		<Sidebar collapsible="icon">
			<SidebarHeader className="border-b">
				<div className={rail ? "flex flex-col items-center gap-1" : "flex items-center gap-1"}>
					<SidebarMenuButton
						render={<Link to="/" onClick={closeDrawer} />}
						size="lg"
						aria-label="OidFed Explorer"
						aria-current={!path ? "page" : undefined}
						tooltip={rail ? "Explorer home" : ""}
						className={rail ? "justify-center" : "flex-1"}
					>
						<ExplorerBrand compact={rail} />
					</SidebarMenuButton>
					<Tooltip>
						<TooltipTrigger
							render={
								<button
									type="button"
									aria-label={toggleLabel}
									onClick={toggleSidebar}
									className="flex size-8 shrink-0 items-center justify-center rounded-lg hover:bg-sidebar-accent focus-visible:ring-2 focus-visible:ring-sidebar-ring"
								/>
							}
						>
							<ToggleIcon className="size-4" />
						</TooltipTrigger>
						<TooltipPopup side={rail ? "right" : "bottom"}>{toggleLabel}</TooltipPopup>
					</Tooltip>
				</div>
			</SidebarHeader>
			<SidebarContent>
				<nav aria-label="Explorer tools">
					<SidebarGroup>
						{!rail && <SidebarGroupLabel>Tools</SidebarGroupLabel>}
						<Menu>
							<MenuTrigger
								render={
									<SidebarMenuButton
										aria-label={switchLabel}
										tooltip={rail ? switchLabel : ""}
										className="border bg-background font-medium text-sidebar-accent-foreground"
									/>
								}
							>
								<workspace.icon />
								{!rail && (
									<>
										<span>{workspace.label}</span>
										<ChevronDown className="ml-auto size-3.5" />
									</>
								)}
							</MenuTrigger>
							<MenuPopup align="start" side={rail ? "right" : "bottom"} className="w-52">
								{workspaces.map((w) => (
									<MenuItem
										key={w.label}
										closeOnClick
										render={<Link to={url(w.tools[0].path)} onClick={closeDrawer} />}
										aria-label={w.label === workspace.label ? `${w.label}, current tools` : w.label}
									>
										<w.icon />
										<span>{w.label}</span>
										{w === workspace && <Check className="ml-auto size-4" />}
									</MenuItem>
								))}
							</MenuPopup>
						</Menu>
						<SidebarMenu className="mt-3">
							{workspace.tools.map((t) => (
								<SidebarMenuItem key={t.path}>
									<SidebarMenuButton
										render={<Link to={url(t.path)} onClick={closeDrawer} />}
										aria-label={t.label}
										isActive={activePath === t.path}
										aria-current={activePath === t.path ? "page" : undefined}
										tooltip={rail ? t.label : ""}
									>
										<t.icon />
										{!rail && <span>{t.label}</span>}
									</SidebarMenuButton>
								</SidebarMenuItem>
							))}
						</SidebarMenu>
						{workspace === workspaces[0] &&
							(rail ? (
								<Menu>
									<MenuTrigger
										render={
											<SidebarMenuButton
												className="mt-2"
												aria-label="More tools"
												tooltip="More tools"
												isActive={secondary}
											/>
										}
									>
										<Wrench />
									</MenuTrigger>
									<MenuPopup side="right" align="start" className="w-56">
										{moreTools.map(([target, label]) => (
											<MenuItem
												key={target}
												closeOnClick
												render={<Link to={url(target)} />}
												aria-current={target === path ? "page" : undefined}
											>
												{label}
												{target === path && <Check className="ml-auto size-4" />}
											</MenuItem>
										))}
									</MenuPopup>
								</Menu>
							) : (
								<details key={path} open={secondary} className="group/tools mt-2">
									<summary className="flex cursor-pointer list-none items-center gap-2 rounded-lg p-2 text-sm hover:bg-sidebar-accent focus-visible:ring-2 [&::-webkit-details-marker]:hidden">
										<Wrench className="size-4" />
										More tools
										<ChevronDown className="ml-auto size-3.5 group-open/tools:rotate-180" />
									</summary>
									<SidebarMenu className="ml-4 w-auto border-l pl-2">
										{moreTools.map(([target, label]) => (
											<SidebarMenuItem key={target}>
												<SidebarMenuButton
													render={<Link to={url(target)} onClick={closeDrawer} />}
													isActive={target === path}
													aria-current={target === path ? "page" : undefined}
												>
													{label}
												</SidebarMenuButton>
											</SidebarMenuItem>
										))}
									</SidebarMenu>
								</details>
							))}
					</SidebarGroup>
				</nav>
			</SidebarContent>
			<SidebarFooter className="border-t">
				<Menu>
					<MenuTrigger
						render={<SidebarMenuButton aria-label="Resources" tooltip={rail ? "Resources" : ""} />}
					>
						<BookOpen />
						{!rail && <span>Resources</span>}
					</MenuTrigger>
					<MenuPopup align="start" side={rail ? "right" : "top"} className="w-60">
						{resources.map((item) => (
							<MenuItem
								closeOnClick
								key={item.href}
								render={<a href={item.href} target="_blank" rel="noopener noreferrer" />}
							>
								<item.icon />
								<span>{item.label}</span>
								<ExternalLink className="ml-auto size-3 opacity-50" />
							</MenuItem>
						))}
					</MenuPopup>
				</Menu>
				<SidebarMenuButton
					render={<Link to={url("/settings")} onClick={closeDrawer} />}
					aria-label="Settings"
					tooltip={rail ? "Settings" : ""}
					isActive={path === "/settings"}
					aria-current={path === "/settings" ? "page" : undefined}
				>
					<Settings />
					{!rail && <span>Settings</span>}
				</SidebarMenuButton>
			</SidebarFooter>
		</Sidebar>
	);
}
