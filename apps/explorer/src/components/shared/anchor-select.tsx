/** Select a configured anchor with locally pinned public federation keys. */
import { Link } from "react-router";
import { useSettings } from "@/hooks/use-settings";
export function AnchorSelect({
	initial,
	label = "Pinned Trust Anchor",
}: {
	initial: string | null;
	label?: string;
}) {
	const [settings] = useSettings();
	const pins = settings.trustAnchors.filter((anchor) => anchor.jwks);
	const missing = initial && !pins.some((anchor) => anchor.entityId === initial);
	return (
		<label className="grid gap-1 text-sm">
			{label}
			<select
				name="anchor"
				required
				defaultValue={missing ? "" : initial || pins[0]?.entityId || ""}
				className="rounded-md border bg-background p-2"
			>
				{missing && pins.length > 0 && <option value="">Select a configured anchor</option>}
				{!pins.length && <option value="">Add a pin in Settings</option>}
				{pins.map((anchor) => (
					<option key={anchor.entityId}>{anchor.entityId}</option>
				))}
			</select>
			{!pins.length && (
				<Link to="/settings" className="underline">
					Configure Trust Anchors
				</Link>
			)}
		</label>
	);
}
