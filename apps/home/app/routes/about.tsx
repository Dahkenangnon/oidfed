import { ArrowRight, Globe, Package, Terminal } from "lucide-react";
import { RowHeader, SectionIntro, SectionTitle } from "../components/section-ui";
import { ResourceHeading } from "../components/resource-heading";
import { DOCS, REPOSITORY } from "../lib/links";
import { buildMeta, DOMAIN } from "../lib/seo";

export function meta() {
	return buildMeta({
		title: "About OidFed: OpenID Federation libraries & tools",
		description:
			"OidFed is six OpenID Federation libraries, three apps, and a 17-command CLI. Apache-2.0 for the libraries and CLI; MIT for the apps.",
		path: "/about",
		jsonLd: {
			"@context": "https://schema.org",
			"@type": "AboutPage",
			"@id": `${DOMAIN}/about#webpage`,
			url: `${DOMAIN}/about`,
			name: "About OidFed",
			isPartOf: { "@id": `${DOMAIN}/#website` },
			mainEntity: { "@id": `${DOMAIN}/#organization` },
		},
	});
}

// ─────────────────────────────────────────────────────────────────────────────
// Data
// ─────────────────────────────────────────────────────────────────────────────

const architecture = [
	{
		Icon: Package,
		title: "Libraries",
		description:
			"Authority and Leaf provide federation hosts. Attach roles from OIDC or Wallet to the host. The libraries share core contracts and use standard Web APIs.",
		items: [
			{ name: "@oidfed/crypto", note: "JWS signing and verification" },
			{ name: "@oidfed/core", note: "Federation protocol primitives" },
			{ name: "@oidfed/authority", note: "Trust Anchors and Intermediates" },
			{ name: "@oidfed/leaf", note: "Federation leaf host" },
			{ name: "@oidfed/oidc", note: "OIDC and OAuth roles" },
			{ name: "@oidfed/wallet", note: "Wallet roles and attestations" },
		],
	},
	{
		Icon: Globe,
		title: "Apps",
		description:
			"Home page, an interactive 15-lesson course, and a visual federation topology explorer.",
		items: [
			{ name: "@oidfed/home", note: "SDK guides and reference" },
			{ name: "@oidfed/learn", note: "Interactive federation course" },
			{ name: "@oidfed/explorer", note: "Federation inspection and verification" },
		],
	},
	{
		Icon: Terminal,
		title: "Tools",
		description: "Inspect, validate, and debug federation deployments with 17 commands.",
		items: [{ name: "@oidfed/cli", note: "Federation command-line tools" }],
	},
];

// ─────────────────────────────────────────────────────────────────────────────
// Page
// ─────────────────────────────────────────────────────────────────────────────

export default function About() {
	return (
		<article className="relative">
			<Hero />
			<Architecture />
		</article>
	);
}

// ─────────────────────────────────────────────────────────────────────────────
// §01 · Hero
// ─────────────────────────────────────────────────────────────────────────────

function Hero() {
	return (
		<ResourceHeading
			title="About OidFed"
			description="OidFed is an open-source JavaScript and TypeScript project for building federations and understanding how trust flows between their participants."
		>
			<div className="mt-5 flex flex-wrap gap-3">
				<a href={`${DOCS}/api`} className="site-button">
					Browse the API
				</a>
				<a target="_blank" rel="noopener noreferrer" href={REPOSITORY} className="site-button site-button-outline">
					View on GitHub
				</a>
			</div>
		</ResourceHeading>
	);
}

// ─────────────────────────────────────────────────────────────────────────────
// §03 · Architecture
// ─────────────────────────────────────────────────────────────────────────────

function Architecture() {
	return (
		<section className="border-b border-border/60">
			<div className="max-w-6xl py-10">
				<div className="grid gap-10 lg:grid-cols-[1fr_1.6fr] lg:gap-16">
					{/* Left intro */}
					<div className="lg:sticky lg:top-24 lg:self-start">
						<SectionTitle>Libraries, apps, and tools</SectionTitle>
						<SectionIntro>
							Libraries are versioned and published independently and share core contracts.
							Applications connect them to their protocol implementations.
						</SectionIntro>
						<div className="mt-6 inline-flex items-center gap-3 font-mono text-[11px] uppercase tracking-[0.16em] text-muted-foreground">
							<span className="tabular-nums text-foreground">packages</span>
							<ArrowRight className="size-3" />
							<span className="tabular-nums text-foreground">apps</span>
							<ArrowRight className="size-3" />
							<span className="tabular-nums text-foreground">tools</span>
						</div>
					</div>

					{/* Right list */}
					<div className="space-y-14">
						{architecture.map((section) => {
							const { Icon } = section;
							const count = section.items.length;
							return (
								<div key={section.title}>
									<RowHeader
										icon={<Icon className="size-3.5" />}
										label={section.title}
										right={`${String(count).padStart(2, "0")} entr${count === 1 ? "y" : "ies"}`}
									/>
									<p className="mt-4 max-w-xl text-[15px] leading-relaxed text-muted-foreground">
										{section.description}
									</p>
									<ul className="mt-5 divide-y divide-border/60 rounded-xl border border-border/60 bg-card/40">
										{section.items.map((item) => (
											<li
												key={item.name}
												className="grid grid-cols-[auto_1fr] items-center gap-4 p-4 text-[13.5px] sm:grid-cols-[minmax(200px,1fr)_2fr] sm:gap-6"
											>
												<span className="font-mono font-semibold tracking-tight text-foreground">
													{item.name}
												</span>
												<span className="text-right text-[12px] text-muted-foreground sm:text-left">
													{item.note}
												</span>
											</li>
										))}
									</ul>
								</div>
							);
						})}
					</div>
				</div>
			</div>
		</section>
	);
}
