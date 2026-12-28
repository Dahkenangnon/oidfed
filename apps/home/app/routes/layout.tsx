import { GitHubIcon, IntegrationContact, OidfedLogo } from "@oidfed/ui";
import { Menu, X } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useMatch } from "react-router";
import footerLogo from "../../../shared/assets/logos/footer-dark.webp";
import { ThemeToggle } from "../components/theme-toggle";
import { DOCS, externalLinkProps, EXPLORER, FEDERATIONS, LEARN, REPOSITORY } from "../lib/links";

const primaryLinks: { label: string; href: `/${string}` }[] = [
	{ label: "Docs", href: DOCS },
	{ label: "Ecosystem", href: "/ecosystem" },
	{ label: "About", href: "/about" },
];

const footerLinks = [
	{ label: "API reference", href: `${DOCS}/api` },
	{ label: "Learn", href: LEARN },
	{ label: "Explorer", href: EXPLORER },
	{ label: "Demo federations", href: FEDERATIONS },
	{
		label: "OpenID Federation 1.1",
		href: "https://openid.net/specs/openid-federation-1_1-final.html",
	},
	{
		label: "OpenID Connect profile",
		href: "https://openid.net/specs/openid-federation-connect-1_1-final.html",
	},
	{ label: "About OidFed", href: "/about" },
	{
		label: "Wallet profile (Draft 06)",
		href: "https://openid.net/specs/openid-federation-wallet-1_0-06.html",
	},
];

export default function SiteLayout() {
	const home = Boolean(useMatch("/"));
	return (
		<div className="flex min-h-screen flex-col">
			<a
				href="#main-content"
				className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:m-2 focus:rounded-md focus:bg-background focus:p-3 focus:font-semibold"
			>
				Skip to content
			</a>
			<SiteHeader home={home} />
			<main id="main-content" tabIndex={-1} className="flex-1">
				<Outlet />
			</main>
			{home ? (
				<SiteFooter />
			) : (
				<footer className="reader-footer border-t border-border px-5 pt-0.5 pb-3.5 text-center text-xs text-muted-foreground">
					<FooterCredit />
				</footer>
			)}
		</div>
	);
}

function SiteHeader({ home }: { home: boolean }) {
	const location = useLocation();
	// The header is a full-width bar on every route. Documentation puts its
	// navigation rail and outline at the viewport edges, so sharing one gutter
	// lines the wordmark up with the rail and the actions up with the outline.
	const shell = "w-full px-5 sm:px-6";
	const menuId = useId();
	const [open, setOpen] = useState(false);
	const [scrolled, setScrolled] = useState(false);
	const toggle = useRef<HTMLButtonElement>(null);

	useEffect(() => {
		if (!home) return;
		const update = () => setScrolled(window.scrollY > 0);
		update();
		window.addEventListener("scroll", update, { passive: true });
		return () => window.removeEventListener("scroll", update);
	}, [home]);

	useEffect(() => {
		setOpen(false);
	}, [location.key]);

	// Escape closes the navigation disclosure and restores focus to the toggle.
	useEffect(() => {
		if (!open) return;
		const onKeyDown = (event: KeyboardEvent) => {
			if (event.key !== "Escape") return;
			setOpen(false);
			toggle.current?.focus();
		};
		document.addEventListener("keydown", onKeyDown);
		return () => document.removeEventListener("keydown", onKeyDown);
	}, [open]);

	return (
		<header
			className={home ? "site-header walk-home-nav" : "site-header reader-nav"}
			data-elevated={home && (scrolled || open) ? true : undefined}
		>
			<div>
				<div
					className={`flex min-h-16 items-center justify-between gap-5 ${shell}`}
				>
					<Link to="/" aria-label="OidFed home" className="shrink-0">
						<OidfedLogo />
					</Link>

					<nav aria-label="Primary" className="hidden items-center gap-5 lg:flex xl:gap-7">
						<PrimaryLinks />
					</nav>

					<div className="flex shrink-0 items-center gap-2">
						<Link
							to="/docs/quickstart"
							className="site-button hidden min-h-9 px-4 lg:inline-flex"
						>
							Get started
						</Link>
						<a
							href={REPOSITORY}
							target="_blank"
							rel="noopener noreferrer"
							aria-label="OidFed on GitHub"
							className="grid size-9 place-items-center rounded-md text-foreground hover:bg-muted"
						>
							<GitHubIcon aria-hidden className="size-5" />
						</a>
						<ThemeToggle />
						<button
							ref={toggle}
							type="button"
							className="grid size-9 place-items-center rounded-md border border-border lg:hidden"
							aria-label={open ? "Close navigation menu" : "Open navigation menu"}
							aria-expanded={open}
							aria-controls={menuId}
							onClick={() => setOpen(!open)}
						>
							{open ? (
								<X aria-hidden className="size-4" />
							) : (
								<Menu aria-hidden className="size-4" />
							)}
						</button>
					</div>
				</div>

				<nav
					id={menuId}
					aria-label="Primary mobile navigation"
					className={`flex-col gap-1 border-t border-border py-3 lg:hidden ${shell} ${open ? "flex" : "hidden"}`}
				>
					<PrimaryLinks mobile />
					<Link to="/docs/quickstart" className="site-button mt-2 w-full">
						Get started
					</Link>
				</nav>
			</div>
		</header>
	);
}

function PrimaryLinks({ mobile = false }: { mobile?: boolean }) {
	const style = mobile
		? "block rounded-md px-3 py-2.5 text-sm font-medium hover:bg-muted aria-[current=page]:text-site-accent"
		: "text-sm font-medium hover:text-site-accent aria-[current=page]:text-site-accent aria-[current=page]:underline underline-offset-6";

	return primaryLinks.map(({ label, href }) => (
		<NavLink key={href} to={href} className={style}>
			{label}
		</NavLink>
	));
}

function FooterCredit() {
	return (
		<span className="inline-flex flex-wrap justify-center gap-x-3">
			<span>© {new Date().getFullYear()} Yamonwan Justin Dah-kenangnon</span>
			<IntegrationContact />
		</span>
	);
}

function SiteFooter() {
	return (
		<footer className="site-footer">
			<div className="mx-auto max-w-6xl px-5 sm:px-8">
				<img
					src={footerLogo}
					alt="OidFed"
					width="1280"
					height="427"
					loading="lazy"
					decoding="async"
					className="mx-auto w-64 max-w-full py-4 sm:w-96"
				/>
				<nav aria-label="Footer" className="border-t border-border pt-3">
					<ul className="grid grid-cols-2 gap-x-4 text-center text-sm text-muted-foreground sm:flex sm:flex-wrap sm:justify-center sm:gap-x-5 lg:justify-between">
						{footerLinks.map(({ label, href }) => (
							<li key={href}>
								<Link to={href} {...externalLinkProps(href)} className="inline-block py-1 hover:text-foreground hover:underline">
									{label}
								</Link>
							</li>
						))}
					</ul>
				</nav>
				<p className="py-3 text-center text-xs text-muted-foreground">
					<FooterCredit />
				</p>
			</div>
		</footer>
	);
}
