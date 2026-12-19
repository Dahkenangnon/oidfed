/** Explain direct browser access and relay consent to visitors and endpoint operators. */

import {
	Button,
	Popover,
	type PopoverCreateHandle,
	PopoverPopup,
	PopoverTitle,
	PopoverTrigger,
} from "@oidfed/ui";
import { ChevronDown } from "lucide-react";
import { type RefObject, useState } from "react";
import { useLookupNotices } from "@/hooks/use-public-lookup";

import { modeLabels, setLookupMode, useLookupMode } from "@/lib/lookup-mode";

const triggerColors = "bg-[#ffa500] text-neutral-950 hover:bg-[#ffb52e] focus-visible:ring-ring";

function BrowserAccessGuidance() {
	return (
		<div className="space-y-2 text-sm leading-relaxed text-muted-foreground">
			<p>
				The relay sees lookup URLs and parameters. For authenticated relay requests, it also sees
				the signed assertion and the response. Your private key stays in this tab. Choose Browser
				only to contact endpoints directly and test CORS. Entity Statement verification runs in your
				browser in both modes.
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

export function BrowserAccessHelp({
	handle,
	triggerRef,
}: {
	handle: ReturnType<typeof PopoverCreateHandle>;
	triggerRef: RefObject<HTMLButtonElement | null>;
}) {
	const mode = useLookupMode();
	const notices = useLookupNotices();
	const [open, setOpen] = useState(false);
	const retryAvailable = notices.length > 0;
	return (
		<Popover handle={handle} open={open} onOpenChange={setOpen}>
			<PopoverTrigger
				ref={triggerRef}
				render={
					<Button
						size="sm"
						variant="ghost"
						aria-label={`Lookup mode: ${modeLabels[mode]}${retryAvailable ? ", retry available" : ""}`}
						className={triggerColors}
					/>
				}
			>
				{modeLabels[mode]}
				{retryAvailable && " · Retry"}
				<ChevronDown aria-hidden="true" className="size-4" />
			</PopoverTrigger>
			<PopoverPopup
				anchor={triggerRef}
				align="end"
				className="max-h-[75svh] overflow-y-auto w-80 max-w-[calc(100vw-2rem)]"
			>
				<PopoverTitle className="mb-2 text-sm">Browser access and CORS</PopoverTitle>
				{notices.map(([owner, notice]) => (
					<div key={owner} className="mb-3 grid gap-1 text-sm">
						<p className="break-all">{notice.url}</p>
						<Button
							size="sm"
							variant="outline"
							className="justify-self-start"
							title={`Switch mode and repeat the lookup for ${notice.scope}`}
							onClick={() => {
								setOpen(false);
								notice.retry();
							}}
						>
							{notice.label}
						</Button>
					</div>
				))}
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
