/** Project the illustrative campus network onto a rotating globe in the homepage. */
import { geoDistance, geoGraticule, geoOrthographic, geoPath } from "d3-geo";
import { Pause, Play } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import coastlines from "../lib/globe-land.json";
import { tracks, type Topology, type Track } from "../lib/participant-walkthrough";

// Public-domain Natural Earth 1:110m land, simplified for the hero's display size.
const land = { type: "MultiPolygon" as const, coordinates: coastlines };
const grid = geoGraticule().step([30, 30])();
type Position = [number, number];
const anchor: Position = [2, 48];
const registry: Position = [-17, 15];
const participant: Position = [-44, -22];

// Illustrative sites for regional meshes and long-haul links; these are not deployed entities.
const hubs = {
	newYork: [-74, 41], sanFrancisco: [-122, 38], honolulu: [-158, 21],
	lima: [-77, -12], santiago: [-71, -33], london: [0, 51], lagos: [3, 6],
	nairobi: [37, -1], capeTown: [18, -34], mumbai: [73, 19], tokyo: [140, 36],
	singapore: [104, 1], sydney: [151, -34], auckland: [175, -37], fiji: [178, -18],
} satisfies Record<string, Position>;
const sites: Position[] = [
	anchor, registry, participant, ...Object.values(hubs),
	// Americas and the North Atlantic
	[-150, 61], [-123, 49], [-114, 51], [-104, 40], [-97, 33], [-87, 42],
	[-79, 44], [-84, 34], [-80, 26], [-66, 18], [-99, 19], [-90, 15],
	[-80, 9], [-74, 5], [-79, -2], [-68, -16], [-58, -35], [-47, -16],
	[-60, -3], [-38, -4], [-52, 48], [-22, 64], [-52, 65], [-26, 38],
	// Europe, Africa and western Asia
	[-9, 39], [-4, 40], [5, 52], [13, 52], [12, 42], [18, 59], [25, 60],
	[24, 38], [29, 41], [37, 56], [-7, 34], [10, 37], [31, 30], [-2, 12],
	[-4, 5], [12, 4], [15, -4], [39, 9], [32, -26], [28, -26], [47, -19],
	[57, -20], [46, 25], [55, 25], [52, 36], [69, 41], [67, 25],
	// Asia and the Pacific
	[77, 29], [80, 13], [90, 24], [101, 14], [106, 21], [114, 22], [121, 31],
	[116, 40], [127, 38], [135, 35], [105, 48], [122, 14], [107, -6], [115, -9],
	[116, -32], [145, -38], [153, -27], [147, -9], [167, -22], [-172, -14],
	[-150, -18], [-140, -9], [-110, -27], [145, 13], [171, 7],
];
const links = {
	type: "MultiLineString" as const,
	coordinates: [
		[hubs.london, hubs.newYork], [registry, participant], [hubs.lagos, participant],
		[hubs.capeTown, hubs.mumbai], [hubs.nairobi, hubs.singapore],
		[hubs.sanFrancisco, hubs.tokyo], [hubs.honolulu, hubs.sydney],
		[hubs.auckland, hubs.santiago], [hubs.lima, hubs.honolulu],
	],
};
// Build regional links once. Both ends can choose one another, so emit each edge once.
const edges = new Set<string>();
for (const [i, site] of sites.entries()) {
	const nearest = sites.map((other, j) => ({ j, distance: geoDistance(site, other) }))
		.filter(({ j }) => j !== i)
		.sort((a, b) => a.distance - b.distance)
		.slice(0, 4);
	for (const { j } of nearest) {
		const edge = i < j ? i + ":" + j : j + ":" + i;
		if (edges.has(edge)) continue;
		edges.add(edge);
		links.coordinates.push([site, sites[j]!]);
	}
}
const peers = { type: "MultiPoint" as const, coordinates: sites };

export function FederationGlobe({ track, topology }: { track: Track; topology: Topology }) {
	const figure = useRef<HTMLElement>(null);
	const [paused, setPaused] = useState(false);
	const [angle, setAngle] = useState(0);

	useEffect(() => {
		if (paused || !figure.current) return;
		const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
		let visible = false;
		let frame = 0;
		let previous: number | undefined;
		function tick(now: number) {
			previous ??= now;
			const elapsed = now - previous;
			if (elapsed >= 1000 / 24) {
				setAngle((a) => (a + Math.min(elapsed, 150) * 0.005) % 360);
				previous = now;
			}
			frame = requestAnimationFrame(tick);
		}
		function sync() {
			cancelAnimationFrame(frame);
			previous = undefined;
			if (visible && !document.hidden && !motion.matches) frame = requestAnimationFrame(tick);
		}
		const observer = new IntersectionObserver(([entry]) => {
			visible = entry?.isIntersecting ?? false;
			sync();
		});
		observer.observe(figure.current);
		document.addEventListener("visibilitychange", sync);
		motion.addEventListener("change", sync);
		return () => {
			observer.disconnect();
			cancelAnimationFrame(frame);
			document.removeEventListener("visibilitychange", sync);
			motion.removeEventListener("change", sync);
		};
	}, [paused]);

	const project = geoOrthographic().translate([200, 200]).scale(188).rotate([angle + 9, -16, -8]);
	const path = geoPath(project);
	const delegated = topology === "delegated";
	const route = delegated ? [anchor, registry, participant] : [anchor, participant];
	const name = tracks[track].name;
	const description = delegated
		? `Trust Anchor signs for Campus registry, which signs for ${name}`
		: `Trust Anchor signs directly for ${name}`;
	return (
		<figure ref={figure} className="walk-atlas">
			<svg viewBox="0 0 400 400" role="img" aria-label={`Illustrative university federation. ${description}.`}>
				<defs>
					<radialGradient id="atlas-ocean" cx="33%" cy="26%" r="83%">
						<stop stopColor="#625889" />
						<stop offset=".62" stopColor="#352f55" />
						<stop offset="1" stopColor="#201b34" />
					</radialGradient>
					<radialGradient id="atlas-shadow" cx="36%" cy="28%" r="78%">
						<stop offset=".36" stopColor="#171329" stopOpacity="0" />
						<stop offset="1" stopColor="#171329" stopOpacity=".62" />
					</radialGradient>
				</defs>
				<circle cx="200" cy="200" r="189" fill="url(#atlas-ocean)" stroke="#aaa1cf" />
				<path d={path(land) ?? ""} fill="#8399ad" stroke="#a8bdc9" strokeWidth=".5" />
				<path d={path(grid) ?? ""} fill="none" stroke="#ddd9f4" strokeOpacity=".29" strokeWidth=".6" />
				<circle cx="200" cy="200" r="188" fill="url(#atlas-shadow)" />
				<path d={path(links) ?? ""} fill="none" stroke="#b0d3ff" strokeOpacity=".76" strokeWidth="1.05" />
				<path d={path.pointRadius(2.25)(peers) ?? ""} fill="#d2e5ff" />
				<path d={path({ type: "LineString", coordinates: route }) ?? ""} fill="none" stroke="#ffdbac" strokeWidth="2.4" />
				<path d={path.pointRadius(4.4)({ type: "MultiPoint", coordinates: route }) ?? ""} fill="#ffdbac" stroke="#352c45" strokeWidth="1.4" />
			</svg>
			<figcaption>
				<div className="atlas-citation">
					<q>an agreement between parties that trust each other</q>
					<cite><a target="_blank" rel="noopener noreferrer" href="https://openid.net/specs/openid-federation-1_0.html#abstract">OpenID Federation 1.0 · Abstract</a></cite>
				</div>
				<button type="button" onClick={() => setPaused(!paused)} aria-label={paused ? "Resume globe rotation" : "Pause globe rotation"} title={paused ? "Resume rotation" : "Pause rotation"}>
					{paused ? <Play size={15} /> : <Pause size={15} />}
				</button>
			</figcaption>
		</figure>
	);
}
