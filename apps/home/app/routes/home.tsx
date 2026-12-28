/** Present the federation participant walkthrough on the public homepage. */
import { GitBranch } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { HighlightedCode } from "../components/highlighted-code";
import { FederationGlobe } from "../components/federation-globe";
import { HomeHero } from "../components/home-hero";
import { highlightCode } from "../lib/highlight.server";
import { EXPLORER, REPOSITORY } from "../lib/links";
import {
	anchorId,
	intermediateId,
	operations,
	tracks,
	type Track,
	type Topology,
} from "../lib/participant-walkthrough";
import {
	buildMeta,
	HOME_DESCRIPTION,
	organizationJsonLd,
	softwareSourceCodeJsonLd,
	websiteJsonLd,
} from "../lib/seo";
import type { Route } from "./+types/home";
import "./home.css";

export function meta() {
	return buildMeta({
		title: "OpenID Federation SDK for OIDC, OAuth & Wallets",
		description: HOME_DESCRIPTION,
		path: "/",
		jsonLd: [organizationJsonLd, websiteJsonLd, softwareSourceCodeJsonLd],
	});
}

function highlightSamples<T extends string>(samples: Record<T, string>): Record<T, string> {
	const result = { ...samples };
	for (const key in samples) result[key] = highlightCode(samples[key], "typescript");
	return result;
}

export function loader() {
	function profile(track: Track) {
		const { roleSource, operation } = tracks[track];
		return highlightSamples({ role: roleSource, operation });
	}
	return {
		common: highlightSamples(operations),
		oidc: profile("oidc"),
		presentation: profile("presentation"),
		issuance: profile("issuance"),
	};
}

function Api({ pkg, html }: { pkg: string; html: string }) {
	return (
		<figure className="walk-terminal">
			<figcaption>{pkg}</figcaption>
			<HighlightedCode html={html} />
		</figure>
	);
}

function Choice<T extends string>({
	label,
	values,
	value,
	change,
}: {
	label: string;
	values: readonly (readonly [T, string])[];
	value: T;
	change: (value: T) => void;
}) {
	return (
		<label className="walk-choice">
			<span>{label}</span>
			<select
				value={value}
				onChange={(event) => {
					const option = values[event.currentTarget.selectedIndex];
					if (option) change(option[0]);
				}}
			>
				{values.map(([id, text]) => (
					<option key={id} value={id}>{text}</option>
				))}
			</select>
		</label>
	);
}

function Step({
	id,
	title,
	children,
	artifact,
}: {
	id: string;
	title: string;
	children: ReactNode;
	artifact: ReactNode;
}) {
	return (
		<section id={id} tabIndex={-1} className="walk-step" aria-labelledby={id + "-title"}>
			<div className="walk-copy">
				<h3 id={id + "-title"}>{title}</h3>
				{children}
			</div>
			<div className="walk-art">{artifact}</div>
		</section>
	);
}

/** Show the participant’s position under its immediate superior. */
function PathDiagram({ track, topology }: { track: Track; topology: Topology }) {
	const nodes = [
		["Trust Anchor", anchorId],
		...(topology === "delegated" ? [["Intermediate", intermediateId]] : []),
		[tracks[track].role + " · Leaf", "https://" + tracks[track].host],
	];
	return (
		<figure className="walk-plate">
			<figcaption>
				<GitBranch size={16} /> Campus federation hierarchy
			</figcaption>
			<ol className="walk-tree">
				{nodes.map(([name, id]) => (
					<li key={id}>
						<strong>{name}</strong>
						<code>{id}</code>
					</li>
				))}
			</ol>
		</figure>
	);
}

export default function Home({ loaderData }: Route.ComponentProps) {
	const [protocol, setProtocol] = useState<"oidc" | "wallet">("oidc");
	const [walletUse, setWalletUse] = useState<"presentation" | "issuance">("presentation");
	const [framework, setFramework] = useState<"join" | "establish">("join");
	const [topology, setTopology] = useState<Topology>("direct");
	const track = protocol === "oidc" ? "oidc" : walletUse;
	const t = tracks[track];
	const joining = framework === "join";
	const superior = topology === "direct" ? "campus Trust Anchor" : "campus registry";
	const { common } = loaderData;
	return (
		<div className="walkthrough">
			<div className="walk-hero">
				<HomeHero />
				<FederationGlobe track={track} topology={topology} />
			</div>
			<div className="walk-steps">
				<section className="walk-chapter" aria-labelledby="choose-heading">
					<h2 id="choose-heading">Find your place in the federation</h2>
					<Step
						id="quickstart"
						title="Which service will your university run?"
						artifact={<Api pkg={t.pkg} html={loaderData[track].role} />}
					>
						<p>
							Suppose a group of universities wants students to use services across campuses.
							Choose the service your university will bring to their federation.
							{" "}<Link className="site-link" to="/docs/quickstart">Run the single-file Quickstart</Link>.
						</p>
						<div className="walk-choices">
							<Choice
								label="Federation profile"
								values={[
									["oidc", "OpenID Connect"],
									["wallet", "Wallet (Draft 06)"],
								]}
								value={protocol}
								change={setProtocol}
							/>
							{protocol === "wallet" && (
								<Choice
									label="Wallet role"
									values={[
										["presentation", "Credential Verifier"],
										["issuance", "Credential Issuer"],
									]}
									value={walletUse}
									change={setWalletUse}
								/>
							)}
						</div>
						<p>{t.job}</p>
					</Step>
					<Step
						id="hierarchy"
						title="Who vouches for the participant?"
						artifact={<PathDiagram track={track} topology={topology} />}
					>
						<p>
							The {t.service} runs as a Leaf with the {t.role} role. Its immediate superior
							signs the Subordinate Statement that links the Leaf to the federation.
						</p>
						<Choice
							label="Immediate superior"
							values={[
								["direct", "Trust Anchor"],
								["delegated", "Intermediate"],
							]}
							value={topology}
							change={setTopology}
						/>
						<p>
							{topology === "direct"
								? "The campus Trust Anchor can enroll your service directly."
								: "The campus registry is an Intermediate enrolled by the Trust Anchor. The registry can enroll your service."}
						</p>
					</Step>
					<Step
						id="framework"
						title={joining ? "Join under the operator’s rules" : "Establish a trust framework"}
						artifact={
							<Api pkg={joining ? "@oidfed/core" : "@oidfed/authority"} html={common[framework]} />
						}
					>
						<Choice
							label="Your university’s responsibility"
							values={[
								["join", "Join a federation"],
								["establish", "Run a federation"],
							]}
							value={framework}
							change={setFramework}
						/>
						<p>
							{joining
								? `Agree with the federation operator on the ${t.service}’s Entity ID, its role and enrollment with the ${superior}. Pin the campus Trust Anchor’s public keys using an independently authenticated source.`
								: `In this scenario, your university also operates the campus federation. Set the admission rules, run the Trust Anchor with durable storage and distribute its public keys to members. The ${t.service} still runs as a separate Leaf.`}
						</p>
					</Step>
				</section>
				<section className="walk-chapter" aria-labelledby="build-heading">
					<h2 id="build-heading">Put the participant into service</h2>
					<Step
						id="custody"
						title="Keep signing keys in your custody"
						artifact={<Api pkg="@oidfed/crypto" html={common.custody} />}
					>
						<p>
							Your university can keep its signing keys in AWS KMS, Google Cloud KMS, HashiCorp
							Vault Transit or a Thales Luna HSM. The {t.service} uses a federation signer for
							its Entity Configuration. Its superior needs only the public federation keys for enrollment.
						</p>
						<Link
							className="site-link"
							to="/docs/features/11.8.crypto-adapters#remote-p-256-signing-with-aws-kms"
						>
							See the AWS KMS adapter →
						</Link>
					</Step>
					<Step
						id="publish"
						title="Publish the Leaf’s Entity Configuration"
						artifact={<Api pkg="@oidfed/leaf" html={common.publish} />}
					>
						<p>
							Attach the {t.role} role to the Leaf and name the {superior} in its authority hints.
							Mount the Leaf’s handler to serve the signed Entity Configuration at the federation
							well-known endpoint. The {t.service} runs its own protocol endpoints.
						</p>
					</Step>
					<Step
						id="enroll"
						title={joining ? "Get the superior’s endorsement" : "Admit an approved participant"}
						artifact={<Api pkg="@oidfed/authority" html={common.enroll} />}
					>
						<p>
							{joining
								? `Your university submits the ${t.service}’s Entity ID and public federation keys to the ${superior}. Once the application is approved and the keys are authenticated, the superior records the enrollment and serves a signed Subordinate Statement.`
								: `Under your federation’s admission rules, the ${superior} checks the ${t.service}’s identity, role and public federation keys. Once approved, the superior records the enrollment and serves a signed Subordinate Statement.`}
						</p>
						<Link className="site-link" to="/docs/features/1.3.subordinate-enrollment">
							How enrollment works →
						</Link>
					</Step>
				</section>
				<section className="walk-chapter" aria-labelledby="operate-heading">
					<h2 id="operate-heading">Use and maintain trust</h2>
					<Step
						id="exchange"
						title={
							track === "oidc"
								? "Start sign-in at the portal"
								: track === "issuance"
									? "How the wallet finds the registrar"
									: "How the wallet checks the reader"
						}
						artifact={<Api pkg={t.pkg} html={loaderData[track].operation} />}
					>
						<p>{t.outcome}</p>
						<Link className="site-link" to={t.guide}>
							Read the protocol guide →
						</Link>
					</Step>
					<Step
						id="operate"
						title="Check what partners can verify"
						artifact={<Api pkg="@oidfed/core" html={common.inspect} />}
					>
						<p>
							After a change, resolve the {t.service} against the pinned campus Trust Anchor. Inspect
							the effective metadata and expiry for that chain. If the campus rules require Trust
							Marks, check their validation outcomes before accepting the service.
						</p>
						<a target="_blank" rel="noopener noreferrer" className="site-link" href={EXPLORER + t.explorerTool}>
							{t.explorerLabel} in Explorer →
						</a>
					</Step>
					<Step
						id="rollover"
						title="Rotate the Leaf’s federation key"
						artifact={<Api pkg="@oidfed/crypto · @oidfed/leaf" html={common.rotate} />}
					>
						<p>
							The {t.service} publishes the replacement public key while the current key still signs.
							Confirm the {superior} has endorsed the new key and allow partners to refresh their caches.
						</p>
						<p>
							Activate the new signer, then retire the previous key after the overlap period.
							Refresh the {t.service}’s signed Entity Configuration at each stage.
						</p>
						<Link className="site-link" to="/docs/features/9.5.key-rollover">
							Key rollover API →
						</Link>
					</Step>
				</section>
				<section id="monitor" className="walk-chapter" aria-labelledby="monitor-heading">
					<h2 id="monitor-heading">Monitor your federation</h2>
					<div className="walk-tools">
						<div className="walk-copy">
							<h3>Investigate in Explorer</h3>
							<p>
								If another university cannot validate the {t.service}, open its Entity ID in
								Explorer. Validate its chain against the campus Trust Anchor that the partner
								has pinned, then compare the effective metadata for that path.
							</p>
							<a target="_blank" rel="noopener noreferrer" className="site-link" href={EXPLORER + "/chain"}>
								Inspect a trust chain →
							</a>
						</div>
						<div className="walk-copy">
							<h3>Run scheduled checks with the CLI</h3>
							<p>
								Schedule <code>@oidfed/cli</code> checks for the {t.service}’s endpoint health,
								trust chain and statement expiry. Use the JSON results to alert your university’s
								operations team before a statement expires.
							</p>
							<a target="_blank" rel="noopener noreferrer" className="site-link" href={REPOSITORY + "/blob/main/tools/cli/docs/readme.md"}>
								CLI command reference →
							</a>
						</div>
					</div>
				</section>
			</div>
		</div>
	);
}
