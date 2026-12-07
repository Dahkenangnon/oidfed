/** Explain direct browser access and relay consent to visitors and endpoint operators. */

import { Button, Popover, PopoverPopup, PopoverTitle, PopoverTrigger } from "@oidfed/ui";
import { ChevronDown } from "lucide-react";

import { modeLabels, setLookupMode, useLookupMode } from "@/lib/lookup-mode";

const triggerColors = "bg-[#ffa500] text-neutral-950 hover:bg-[#ffb52e] focus-visible:ring-ring";

function BrowserAccessGuidance() {
	return (
		<div className="space-y-2 text-sm leading-relaxed text-muted-foreground">
			<p>
				Server-side relay sends eligible public lookup URLs to this Explorer’s server. Choose
				Browser only to contact endpoints directly and test CORS. Entity Statement verification runs
				in your browser in both modes.
			</p>
			<p>
				If you operate the endpoint, allow direct reads from Explorer with this response header:
			</p>
			<code className="block break-words rounded bg-muted px-2 py-1 text-xs text-foreground">
				Access-Control-Allow-Origin: {window.location.origin}
			</code>
			<p>
				Use <code>*</code> if any website may read this public endpoint without credentials.
			</p>
		</div>
	);
}

export function BrowserAccessHelp() {
	const mode = useLookupMode();
	return (
		<Popover>
			<PopoverTrigger
				render={
					<Button
						size="sm"
						variant="ghost"
						aria-label={`Lookup mode: ${modeLabels[mode]}`}
						className={triggerColors}
					/>
				}
			>
				{modeLabels[mode]}
				<ChevronDown aria-hidden="true" className="size-4" />
			</PopoverTrigger>
			<PopoverPopup align="end" className="w-80 max-w-[calc(100vw-2rem)]">
				<PopoverTitle className="mb-2 text-sm">Browser access and CORS</PopoverTitle>
				<fieldset className="mb-3 flex flex-wrap gap-x-3 gap-y-1 text-sm">
					<legend className="mb-1 font-medium">Lookup mode</legend>
					{(["relay", "browser"] as const).map((value) => (
						<label key={value} className="flex cursor-pointer items-center gap-1.5">
							<input
								type="radio"
								name="lookup-mode"
								checked={value === mode}
								onChange={() => setLookupMode(value)}
							/>
							{modeLabels[value]}
						</label>
					))}
				</fieldset>
				<BrowserAccessGuidance />
			</PopoverPopup>
		</Popover>
	);
}
