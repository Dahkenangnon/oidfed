import { GitHubIcon, IntegrationContact, OidfedLogo } from "@oidfed/ui";
import { ArrowRight, Menu, X } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { Link } from "react-router";
import footerLogo from "../../../shared/assets/logos/footer-dark.webp";
import { ThemeToggle } from "~/components/theme-toggle";
import { getLessonsByPhase, lessons, phaseOrder, phases } from "~/data/lessons";
import { buildMeta, courseJsonLd, organizationJsonLd } from "~/lib/seo";
import type { Route } from "./+types/home";
import "./home.css";

export const handle = { lastUpdated: "2026-06-05" };

const projectLinks = [
	{ href: "https://oidfed.com", label: "Project home" },
	{ href: "https://explore.oidfed.com", label: "Explorer" },
	{ href: "https://fed.oidfed.com", label: "Federations" },
];
const specification = "https://openid.net/specs/openid-federation-1_0.html";

export function meta(_args: Route.MetaArgs) {
	return buildMeta({
		title: "Learn OpenID Federation 1.0 — Interactive Course | @oidfed",
		description:
			"Interactive OpenID Federation 1.0 course — 15 lessons from first principles to federation topology design. Trust Anchors, Entity Configurations, Trust Chains, Subordinate Statements, Metadata Policy, Trust Marks, Federation Endpoints, automatic + explicit client registration.",
		path: "/",
		jsonLd: [organizationJsonLd, courseJsonLd],
	});
}

export default function Home() {
	return (
		<div className="learn-home">
			<a className="learn-skip" href="#course">
				Skip to course
			</a>
			<AppHeader />
			<main id="course" tabIndex={-1}>
				<Hero />
				<Curriculum />
			</main>
			<Footer />
		</div>
	);
}

function AppHeader() {
	const menuId = useId();
	const toggle = useRef<HTMLButtonElement>(null);
	const [open, setOpen] = useState(false);

	useEffect(() => {
		if (!open) return;
		const closeOnEscape = (event: KeyboardEvent) => {
			if (event.key === "Escape") {
				setOpen(false);
				toggle.current?.focus();
			}
		};
		document.addEventListener("keydown", closeOnEscape);
		return () => document.removeEventListener("keydown", closeOnEscape);
	}, [open]);

	const links = (
		<>
			<a href="#curriculum" onClick={() => setOpen(false)}>
				Curriculum
			</a>
			{projectLinks.map(({ href, label }) => (
				<a
					key={href}
					href={href}
					target="_blank"
					rel="noopener noreferrer"
					onClick={() => setOpen(false)}
				>
					{label}
				</a>
			))}
		</>
	);

	return (
		<header className="sticky top-0 z-30 border-b border-border bg-background">
			<div className="flex min-h-16 items-center justify-between gap-3 px-5 sm:px-6">
				<Link to="/" aria-label="OidFed Learn home">
					<OidfedLogo app="Learn" />
				</Link>
				<nav className="learn-nav hidden items-center gap-6 lg:flex" aria-label="Course navigation">
					{links}
				</nav>
				<div className="flex items-center gap-2">
					<a
						href="https://github.com/Dahkenangnon/oidfed"
						target="_blank"
						rel="noopener noreferrer"
						aria-label="OidFed on GitHub"
						className="grid size-9 place-items-center rounded-md hover:bg-muted"
					>
						<GitHubIcon aria-hidden className="size-5" />
					</a>
					<ThemeToggle />
					<button
						type="button"
						ref={toggle}
						aria-label={open ? "Close navigation menu" : "Open navigation menu"}
						aria-expanded={open}
						aria-controls={menuId}
						onClick={() => setOpen(!open)}
						className="grid size-9 place-items-center rounded-md border border-border lg:hidden"
					>
						{open ? <X aria-hidden className="size-4" /> : <Menu aria-hidden className="size-4" />}
					</button>
				</div>
			</div>
			<nav
				id={menuId}
				hidden={!open}
				aria-label="Mobile course navigation"
				className="learn-nav absolute inset-x-0 top-full max-h-[calc(100dvh-4rem)] overflow-auto border-y border-border bg-background px-5 py-2 lg:hidden"
			>
				{links}
			</nav>
		</header>
	);
}

function Hero() {
	return (
		<section aria-labelledby="learn-title" className="learn-hero">
			<div className="learn-shell grid items-center gap-7 py-10 md:grid-cols-[1.2fr_1fr] md:gap-12 md:py-16">
				<div>
					<h1
						id="learn-title"
						className="font-heading text-[clamp(2.6rem,5.1vw,4.8rem)] leading-[1.04] font-bold tracking-[-0.04em]"
					>
						Learn OpenID <span className="block text-[var(--learn-accent)]">Federation 1.0</span>
					</h1>
					<p className="mt-5 max-w-[48ch] text-pretty text-base leading-relaxed text-muted-foreground sm:text-lg">
						Follow a trust chain, inspect signed statements and design your own federation through{" "}
						{lessons.length} hands-on lessons.
					</p>
					<div className="mt-8 flex flex-wrap gap-3">
						<Link className="learn-action" to="/lessons/what-is-federation">
							Start lesson 1 <ArrowRight aria-hidden className="size-4" />
						</Link>
						<a className="learn-action learn-secondary" href="#curriculum">
							View curriculum
						</a>
					</div>
				</div>
				<figure className="mx-auto w-full max-w-80 text-center md:max-w-96">
					<div className="mx-auto max-w-48 md:max-w-80">
						<TrustMarkSeal />
					</div>
					<figcaption className="mx-auto mt-2 max-w-[36ch] text-sm leading-relaxed text-muted-foreground">
						A Trust Mark is a signed statement that an entity meets a set of requirements.
					</figcaption>
				</figure>
			</div>
		</section>
	);
}

function TrustMarkSeal() {
	// 60 radial tick marks between r=170 and r=182 for a guilloché-style engraving
	const ticks = Array.from({ length: 60 }, (_, i) => {
		const angle = (i * Math.PI * 2) / 60 - Math.PI / 2;
		const x1 = Number((250 + Math.cos(angle) * 170).toFixed(3));
		const y1 = Number((250 + Math.sin(angle) * 170).toFixed(3));
		const x2 = Number((250 + Math.cos(angle) * 182).toFixed(3));
		const y2 = Number((250 + Math.sin(angle) * 182).toFixed(3));
		return { x1, y1, x2, y2, key: i };
	});

	return (
		<svg
			viewBox="0 0 500 500"
			fill="none"
			aria-hidden
			className="mx-auto block w-full max-w-[420px]"
		>
			<defs>
				{/* Top arc — text flows left→right over top, path at r=195 */}
				<path id="tm-arc-top" d="M 55 250 A 195 195 0 0 1 445 250" />
				{/* Bottom arc — text flows left→right under bottom */}
				<path id="tm-arc-bot" d="M 60 250 A 190 190 0 0 0 440 250" />

				{/* Shield gradient */}
				<linearGradient id="tm-shield" x1="0" y1="0" x2="0" y2="1">
					<stop offset="0%" className="[stop-color:var(--color-brand-400)]" />
					<stop offset="100%" className="[stop-color:var(--color-brand-600)]" />
				</linearGradient>

				{/* Soft radial glow behind seal */}
				<radialGradient id="tm-glow">
					<stop offset="0%" className="[stop-color:var(--color-brand-500)]" stopOpacity="0.18" />
					<stop offset="70%" className="[stop-color:var(--color-brand-500)]" stopOpacity="0" />
				</radialGradient>
			</defs>

			{/* Backdrop glow */}
			<circle cx="250" cy="250" r="230" fill="url(#tm-glow)" />

			{/* Outer double ring */}
			<circle
				cx="250"
				cy="250"
				r="220"
				className="stroke-brand-500/30 dark:stroke-brand-400/25"
				strokeWidth="1"
			/>
			<circle
				cx="250"
				cy="250"
				r="212"
				className="stroke-brand-500/20 dark:stroke-brand-400/15"
				strokeWidth="1"
			/>

			{/* Guilloché tick marks */}
			{ticks.map((t) => (
				<line
					key={t.key}
					x1={t.x1}
					y1={t.y1}
					x2={t.x2}
					y2={t.y2}
					className="stroke-brand-500/35 dark:stroke-brand-400/25"
					strokeWidth="0.8"
				/>
			))}

			{/* Inner boundary (the seal interior edge) */}
			<circle
				cx="250"
				cy="250"
				r="165"
				className="stroke-brand-500/50 dark:stroke-brand-400/40"
				strokeWidth="2"
			/>
			<circle cx="250" cy="250" r="160" className="fill-background/80" />

			{/* Cardinal decorative dots */}
			<circle cx="250" cy="32" r="2.5" className="fill-brand-500 dark:fill-brand-400" />
			<circle cx="468" cy="250" r="2.5" className="fill-brand-500 dark:fill-brand-400" />
			<circle cx="250" cy="468" r="2.5" className="fill-brand-500 dark:fill-brand-400" />
			<circle cx="32" cy="250" r="2.5" className="fill-brand-500 dark:fill-brand-400" />

			{/* Top arc text */}
			<text
				className="fill-muted-foreground font-mono"
				fontSize="13"
				letterSpacing="3.5"
				style={{ textTransform: "uppercase" }}
			>
				<textPath href="#tm-arc-top" startOffset="50%" textAnchor="middle">
					· OpenID Federation 1.0 · Trust Mark ·
				</textPath>
			</text>

			{/* Bottom arc text */}
			<text
				className="fill-muted-foreground font-mono"
				fontSize="11"
				letterSpacing="3"
				style={{ textTransform: "uppercase" }}
			>
				<textPath href="#tm-arc-bot" startOffset="50%" textAnchor="middle">
					Issued by a Trust Mark Issuer
				</textPath>
			</text>

			{/* Central shield — coat-of-arms style */}
			<path
				d="M 250 140 L 315 168 L 315 255 Q 315 320, 250 350 Q 185 320, 185 255 L 185 168 Z"
				fill="url(#tm-shield)"
				className="stroke-brand-600 dark:stroke-brand-300"
				strokeWidth="2.5"
				strokeLinejoin="round"
			/>

			{/* Inner shield bevel */}
			<path
				d="M 250 155 L 304 178 L 304 252 Q 304 310, 250 336 Q 196 310, 196 252 L 196 178 Z"
				fill="none"
				className="stroke-white/25"
				strokeWidth="1"
				strokeLinejoin="round"
			/>

			{/* Large checkmark */}
			<path
				d="M 212 248 L 240 277 L 292 212"
				fill="none"
				stroke="white"
				strokeWidth="9"
				strokeLinecap="round"
				strokeLinejoin="round"
			/>

			{/* Label under shield */}
			<text
				x="250"
				y="385"
				textAnchor="middle"
				className="fill-brand-600 dark:fill-brand-400 font-mono font-semibold"
				fontSize="11"
				letterSpacing="4"
			>
				TRUST MARK
			</text>
			<line
				x1="215"
				y1="395"
				x2="285"
				y2="395"
				className="stroke-brand-500/40 dark:stroke-brand-400/30"
				strokeWidth="0.8"
			/>
		</svg>
	);
}

function Curriculum() {
	return (
		<section
			id="curriculum"
			tabIndex={-1}
			aria-labelledby="curriculum-title"
			className="learn-shell scroll-mt-20 py-12 sm:py-16"
		>
			<h2 id="curriculum-title" className="text-3xl font-bold tracking-tight sm:text-4xl">
				Course curriculum
			</h2>
			<p className="mt-3 text-muted-foreground">
				Start with the foundations or go straight to a lesson.
			</p>
			{phaseOrder.map((phaseId) => {
				const phaseLessons = getLessonsByPhase(phaseId);
				return (
					<section
						key={phaseId}
						aria-labelledby={phaseId}
						className="mt-10 grid gap-x-8 gap-y-3 border-t border-border pt-5 md:grid-cols-[1fr_2fr]"
					>
						<h3
							id={phaseId}
							className="text-[clamp(1.25rem,2vw,1.7rem)] font-semibold tracking-tight text-[var(--learn-accent)]"
						>
							{phases[phaseId].label}
						</h3>
						<ol start={phaseLessons[0]?.number} className="divide-y divide-border">
							{phaseLessons.map((lesson) => (
								<li key={lesson.slug}>
									<Link
										to={`/lessons/${lesson.slug}`}
										className="group grid grid-cols-[auto_1fr_auto] items-baseline gap-3 rounded-md px-2 py-3 hover:bg-muted sm:gap-5"
									>
										<span
											aria-hidden
											className="font-mono text-sm tabular-nums text-muted-foreground"
										>
											{String(lesson.number).padStart(2, "0")}
										</span>
										<span>
											<span className="block font-semibold group-hover:underline">
												{lesson.title}
											</span>
											<span className="mt-1 block text-sm leading-relaxed text-muted-foreground">
												{lesson.subtitle}
											</span>
										</span>
										<ArrowRight
											aria-hidden
											className="size-4 self-center text-[var(--learn-accent)]"
										/>
									</Link>
								</li>
							))}
						</ol>
					</section>
				);
			})}
		</section>
	);
}

function Footer() {
	return (
		<footer className="learn-footer text-center">
			<div className="learn-shell py-5">
				<img
					src={footerLogo}
					alt="OidFed"
					width={1280}
					height={427}
					loading="lazy"
					decoding="async"
					className="mx-auto w-56 max-w-full"
				/>
				<nav
					aria-label="Footer"
					className="flex flex-wrap justify-center gap-x-5 gap-y-2 border-t border-border pt-4 text-sm"
				>
					{projectLinks.map(({ href, label }) => (
						<a key={href} href={href}>
							{label}
						</a>
					))}
					<a href={specification}>OpenID Federation 1.0 specification</a>
				</nav>
				<div className="mt-4 flex flex-wrap items-baseline justify-center gap-x-4 gap-y-2 text-sm">
					<span>
						By <a href="https://github.com/Dahkenangnon">Justin Dah-kenangnon</a>
					</span>
					<span>
						Last reviewed <time dateTime={handle.lastUpdated}>{handle.lastUpdated}</time>
					</span>
					<IntegrationContact />
				</div>
			</div>
		</footer>
	);
}
