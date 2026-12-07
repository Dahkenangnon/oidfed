/** Keep relay consent, retries and transport diagnostics scoped to a lookup and its route. */

import { Button } from "@oidfed/ui";
import {
	createContext,
	type ReactNode,
	useCallback,
	useContext,
	useEffect,
	useId,
	useRef,
	useState,
} from "react";
import { lookupClient } from "@/lib/lookup-client";

import {
	getLookupMode,
	type LookupMode,
	lookupModeSignal,
	setLookupMode,
	useLookupMode,
} from "@/lib/lookup-mode";

type Notice = {
	url: string;
	scope: string;
	mode: LookupMode;
	label: string;
	retry: () => void;
	signal: AbortSignal;
};
const LookupContext = createContext<(owner: string, notice?: Notice) => void>(() => {});
const NoticeContext = createContext<ReadonlyMap<string, Notice>>(new Map());

export function PublicLookupBoundary({ children }: { children: ReactNode }) {
	const [notices, setNotices] = useState(new Map<string, Notice>());
	const update = useCallback((owner: string, notice?: Notice) => {
		setNotices((previous) => {
			if (!notice && !previous.has(owner)) return previous;
			const next = new Map(previous);
			if (notice) next.set(owner, notice);
			else next.delete(owner);
			return next;
		});
	}, []);
	return (
		<LookupContext.Provider value={update}>
			<NoticeContext.Provider value={notices}>{children}</NoticeContext.Provider>
		</LookupContext.Provider>
	);
}

export function LookupNotices() {
	const mode = useLookupMode();
	const notices = [...useContext(NoticeContext)].filter(
		([, notice]) => notice.mode === mode && !notice.signal.aborted,
	);
	if (!notices.length) return null;
	return (
		<div className="order-last max-h-[30svh] min-w-0 basis-full overflow-auto md:order-none md:flex-1 md:basis-0">
			{Array.from(notices, ([owner, { url, scope, retry, label }]) => (
				<div key={owner} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-1 text-xs">
					<div role="status" className="min-w-0 flex-1 basis-40">
						<span className="font-medium">
							{mode === "browser"
								? "Browser could not read this endpoint"
								: "Server-side relay unavailable"}
						</span>
						<code className="block truncate text-muted-foreground" title={url}>
							{url}
						</code>
						<span className="text-muted-foreground">
							Switching also saves your choice for future lookups.
						</span>
					</div>
					<Button
						size="sm"
						variant="outline"
						title={`Switch mode and repeat the lookup for ${scope}`}
						onClick={retry}
					>
						{label}
					</Button>
				</div>
			))}
		</div>
	);
}

/** Start a lookup and retain its retry only while this caller owns the current operation. */
export function usePublicLookup() {
	return useOwnedPublicLookup(useId());
}

/** Expose the same consent action beside the error for this lookup only. */
export function usePublicLookupWithRetry() {
	const owner = useId();
	const startLookup = useOwnedPublicLookup(owner);
	const mode = useLookupMode();
	const notice = useContext(NoticeContext).get(owner);
	return {
		startLookup,
		retryNotice: notice?.mode === mode && !notice.signal.aborted ? notice : undefined,
	};
}

function useOwnedPublicLookup(owner: string) {
	const update = useContext(LookupContext);
	const generation = useRef(0);
	useEffect(() => {
		return () => {
			generation.current++;
			update(owner);
		};
	}, [owner, update]);
	return useCallback(
		(
			scope: string,
			retry: () => void,
			advertised?: Parameters<typeof lookupClient>[2],
			operationSignal?: AbortSignal,
		) => {
			const current = ++generation.current;
			const mode = getLookupMode();
			const modeSignal = lookupModeSignal();
			const signal = operationSignal ? AbortSignal.any([modeSignal, operationSignal]) : modeSignal;
			update(owner);
			return lookupClient(
				mode === "relay",
				(url) => {
					if (signal.aborted || generation.current !== current) return;
					update(owner, {
						url,
						scope,
						mode,
						signal,
						label: mode === "relay" ? "Try in browser" : "Retry with server-side relay",
						retry: () => {
							if (signal.aborted || generation.current !== current) return;
							setLookupMode(mode === "relay" ? "browser" : "relay");
							retry();
						},
					});
				},
				advertised,
				operationSignal,
				modeSignal,
			);
		},
		[owner, update],
	);
}
