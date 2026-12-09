import { ArrowRight } from "lucide-react";
import { Link } from "react-router";
import { DOCS } from "../lib/links";
import { SiteHero } from "./site-hero";

export function HomeHero() {
	return (
		<SiteHero
			title={
				<>
					Join or run an OpenID Federation{" "}
					<span className="block text-site-accent">
						in <span className="whitespace-nowrap">TypeScript</span>
					</span>
				</>
			}
			description="Run a Trust Anchor, Intermediate Authority, or Leaf. Attach the OIDC, OAuth, or wallet roles your application needs, using your own keys and protocol stack."
			variant="home"
		>
			<div className="mt-8 flex flex-wrap items-center justify-center gap-3">
				<a href="#quickstart" className="site-button">
					Build with OidFed <ArrowRight aria-hidden className="size-4" />
				</a>
				<Link to={DOCS} className="site-button site-button-outline">
					Read the docs
				</Link>
			</div>
		</SiteHero>
	);
}
