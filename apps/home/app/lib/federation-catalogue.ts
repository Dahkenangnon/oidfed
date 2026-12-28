/** Primary publications grouped by publisher and maturity. SDK versions follow the root README. */
interface Publication {
	title: string;
	publisher: string;
	status: string;
	href: string;
	use: string;
	implemented?: string;
	companions?: { label: string; href: string }[];
}

export const catalogue: { title: string; publications: Publication[] }[] = [
	{
		title: "Final specifications",
		publications: [
			{
				title: "OpenID Federation 1.0",
				publisher: "OpenID Foundation",
				status: "Final",
				href: "https://openid.net/specs/openid-federation-1_0-final.html",
				use: "Establishes trust through signed Entity Statements and defines federation registration for OIDC and OAuth.",
				implemented: "1.0",
			},
			{
				title: "OpenID Federation 1.1",
				publisher: "OpenID Foundation",
				status: "Final",
				href: "https://openid.net/specs/openid-federation-1_1-final.html",
				use: "Defines the protocol-independent trust framework, including chains, metadata policy, and Trust Marks.",
				implemented: "1.1",
			},
			{
				title: "OpenID Federation for OpenID Connect 1.1",
				publisher: "OpenID Foundation",
				status: "Final",
				href: "https://openid.net/specs/openid-federation-connect-1_1-final.html",
				use: "Applies federation trust to OIDC and OAuth participants and their registration.",
				implemented: "1.1",
			},
			{
				title: "OpenID Connect Relying Party Metadata Choices 1.0",
				publisher: "OpenID Foundation",
				status: "Final",
				href: "https://openid.net/specs/openid-connect-rp-metadata-choices-1_0-final.html",
				use: "Lets an RP advertise several acceptable algorithms or authentication methods during automatic registration.",
			},
			{
				title: "OpenID for Verifiable Presentations 1.0",
				publisher: "OpenID Foundation",
				status: "Final",
				href: "https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#section-5.9.3",
				use: "The openid_federation: client ID prefix identifies a verifier whose effective metadata comes from a validated Trust Chain.",
			},
		],
	},
	{
		title: "OpenID Foundation and IETF working-group drafts",
		publications: [
			{
				title: "Extended Subordinate Listing 1.0",
				publisher: "OpenID Foundation",
				status: "Implementer’s Draft 1",
				href: "https://openid.net/specs/openid-federation-extended-listing-1_0-ID1.html",
				use: "Retrieves filtered, paginated subordinate listings with selected statement claims.",
				implemented: "Draft 03",
			},
			{
				title: "Subordinate Events Endpoint 1.0",
				publisher: "OpenID Foundation",
				status: "Implementer’s Draft 1",
				href: "https://openid.net/specs/openid-federation-subordinate-events-1_0-ID1.html",
				use: "Publishes signed lifecycle events for an authority’s immediate subordinates.",
				implemented: "Draft 01",
			},
			{
				title: "Entity Collection Endpoint 1.0",
				publisher: "OpenID Foundation",
				status: "Draft 02 · under review for first Implementer’s Draft",
				href: "https://openid.net/specs/openid-federation-entity-collection-1_0-02.html",
				use: "Discovers direct and indirect subordinates using filters and continuation tokens.",
				implemented: "Draft 01",
			},
			{
				title: "OpenID Federation for Wallet Architectures 1.0",
				publisher: "OpenID Foundation",
				status: "Draft 06 · under review for first Implementer’s Draft",
				href: "https://openid.net/specs/openid-federation-wallet-1_0-06.html",
				use: "Establishes trust among wallet providers, credential issuers, verifiers, and their instances.",
				implemented: "Draft 06 (experimental)",
			},
			{
				title: "OpenID Federation Well-Known Binding 1.0",
				publisher: "OpenID Foundation",
				status: "Draft 00",
				href: "https://openid.net/specs/openid-federation-well-known-binding-1_0-00.html",
				use: "Binds well-known documents and their referenced key sets to digests signed in an Entity Configuration.",
			},
			{
				title: "ACME with OpenID Federation 1.0",
				publisher: "IETF ACME Working Group",
				status: "Active WG draft · 01",
				href: "https://datatracker.ietf.org/doc/draft-ietf-acme-openid-federation/",
				use: "Uses federation trust when authorizing certificate issuance through ACME.",
			},
		],
	},
	{
		title: "Individual Internet-Drafts",
		publications: [
			{
				title: "OpenID Federation Node Administration Protocol",
				publisher: "H. Kodden",
				status: "Active individual draft · 00",
				href: "https://datatracker.ietf.org/doc/draft-kodden-oidfed-admin/",
				use: "Defines an administration API for the records used to publish statements, keys, and Trust Marks.",
			},
			{
				title: "OAuth Trust Framework for JWT Authorization Grants",
				publisher: "K. McGuinness",
				status: "Active individual draft · 01",
				href: "https://datatracker.ietf.org/doc/draft-mcguinness-oauth-id-assertion-framework/",
				use: "Describes how an authorization server publishes and applies its policy for trusting JWT grant issuers. A companion draft defines the OpenID Federation trust method.",
				companions: [
					{ label: "OpenID Federation trust method (editor’s draft)", href: "https://github.com/mcguinness/draft-mcguinness-oauth-id-assertion-framework/blob/main/draft-mcguinness-oauth-id-assertion-federation.md" },
				],
			},
			{
				title: "Credential Presentation to OIDC Claims Bridge",
				publisher: "M. Svensson, L. Johansson, and J. Rangsmo",
				status: "Active individual draft · 03",
				href: "https://datatracker.ietf.org/doc/draft-svensson-credential-oidc-bridge/",
				use: "Describes how an OIDC relying party can request credentials from specified trusted authorities using the openid_federation authority type.",
			},
		],
	},
	{
		title: "National and regional profiles",
		publications: [
			{
				title: "Swedish OpenID Federation Deployment and Interoperability Profile",
				publisher: "OIDC Sweden",
				status: "Version 1.0",
				href: "https://www.oidc.se/specifications/swedish-openid-federation-profile.html",
				use: "Constrains the base specification for deployment and covers participation by systems with limited federation support.",
			},
			{
				title: "Entity Configuration Hosting",
				publisher: "OIDC Sweden",
				status: "Version 1.0",
				href: "https://www.oidc.se/specifications/openid-federation-hosting-1_0.html",
				use: "Uses ec_location in a Subordinate Statement to identify where the subordinate’s Entity Configuration is hosted.",
			},
			{
				title: "Registration Policy",
				publisher: "OIDC Sweden",
				status: "Version 1.0",
				href: "https://www.oidc.se/specifications/openid-federation-registration-policy-1_0.html",
				use: "Records which registration policies the superior applied when admitting a subordinate.",
			},
			{
				title: "Organization Identifier Metadata Parameter",
				publisher: "OIDC Sweden",
				status: "Version 1.0",
				href: "https://www.oidc.se/specifications/openid-federation-organization-identifier-1_0.html",
				use: "Uses organization_identifier to identify the organization behind an Entity ID.",
			},
			{
				title: "Sweden Connect federation rules and policies",
				publisher: "Sweden Connect",
				status: "Operator rules 1.0",
				href: "https://docs.swedenconnect.se/federation/oidf-rules.html",
				use: "Defines admission and Trust Mark requirements. Companion documents describe the authorities and the metadata participants publish.",
				companions: [
					{ label: "Federation structure", href: "https://docs.swedenconnect.se/federation/oidf-structure.html" },
					{ label: "Sweden Connect technical framework", href: "https://docs.swedenconnect.se/technical-framework/index.html" },
					{ label: "Participant metadata requirements", href: "https://docs.swedenconnect.se/federation/oidc-metadata-requirements.html" },
				],
			},
			{
				title: "SPID and CIE federation technical rules",
				publisher: "AgID · Italy",
				status: "Published technical rules",
				href: "https://docs.italia.it/italia/spid/spid-cie-oidc-docs/it/versione-corrente/la_federazione_delle_identita.html",
				use: "Specifies how Italian identity providers and relying parties participate in the SPID and CIE federations.",
			},
			{
				title: "IT-Wallet trust infrastructure",
				publisher: "IT-Wallet · Italy",
				status: "Release 1.5.0",
				href: "https://italia.github.io/eid-wallet-it-docs/releases/1.5.0/en/infrastructure-trust.html",
				use: "Maps wallet participants to federation roles and combines national federation discovery with X.509 credential trust.",
			},
			{
				title: "Federation Master specification",
				publisher: "gematik · Germany",
				status: "Healthcare deployment specification",
				href: "https://gemspec.gematik.de/docs/gemSpec/gemSpec_IDP_FedMaster/latest/",
				use: "Specifies chain validation, key rollover, the Resolve service, and local rules for fetching Subordinate Statements.",
			},
		],
	},
	{
		title: "Community and sector profiles",
		publications: [
			{
				title: "AARC-G100",
				publisher: "AARC",
				status: "Final Call",
				href: "https://aarc-community.org/guidelines/aarc-g100/",
				use: "Defines basic trust between OAuth proxies using federation chains, and a finer-grained profile using Trust Marks and metadata policies.",
			},
			{
				title: "OpenID Federation Research and Education Implementation Profile",
				publisher: "GÉANT / eduGAIN",
				status: "Pilot implementation profile",
				href: "https://github.com/GEANT/edugain-openidfed/blob/main/OpenID4RS-OpenIDFederation.md",
				use: "Profiles OpenID Federation 1.0 for research and education and describes how to configure participating authorities.",
			},
			{
				title: "OpenID Federation Digital Credentials Profile",
				publisher: "FIDES Community",
				status: "DIIP v5 · Appendix B, draft 0.1.0",
				href: "https://fidescommunity.github.io/DIIP/latest/",
				use: "Defines optional trust establishment for credential issuers and verifiers against Federation Draft 42.",
			},
		],
	},
];
