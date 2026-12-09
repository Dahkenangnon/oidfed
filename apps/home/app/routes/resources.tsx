/** Give the project's reference pages the same reading layout as the documentation. */
import { NavLink, Outlet } from "react-router";
import "./docs.css";

const resources = [
	{ href: "/docs", label: "Documentation" },
	{ href: "/ecosystem", label: "Ecosystem" },
	{ href: "/about", label: "About OidFed" },
];

function ResourceNav() {
	return (
		<nav aria-label="Project resources" className="docs-nav">
			<ul>
				{resources.map(({ href, label }) => (
					<li key={href}><NavLink to={href} className="docs-nav-link">{label}</NavLink></li>
				))}
			</ul>
		</nav>
	);
}

export default function Resources() {
	return (
		<div className="docs-layout resource-layout px-5 py-10 sm:px-6 sm:py-14">
			<details className="docs-sidebar">
				<summary>Project resources</summary>
				<ResourceNav />
			</details>
			<aside className="docs-sidebar-desktop"><ResourceNav /></aside>
			<div className="min-w-0"><Outlet /></div>
		</div>
	);
}
