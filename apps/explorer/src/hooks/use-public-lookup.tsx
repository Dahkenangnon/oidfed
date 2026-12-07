/** Keep relay consent, retries and transport diagnostics scoped to a lookup and its route. */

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
import { credentialSession } from "@/lib/endpoint-credentials";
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

export function useLookupNotices() {
	const mode = useLookupMode();
	return [...useContext(NoticeContext)].filter(
		([, notice]) => notice.mode === mode && !notice.signal.aborted,
	);
}

/** Start a lookup and retain its retry only while this caller owns the current operation. */
export function usePublicLookup() {
	return useOwnedPublicLookup(useId());
}

/** Tell this lookup’s error view when a retry is available in the lookup mode menu. */
export function usePublicLookupWithRetry() {
	const owner = useId();
	const startLookup = useOwnedPublicLookup(owner);
	const mode = useLookupMode();
	const notice = useContext(NoticeContext).get(owner);
	return {
		startLookup,
		canRetryInOtherMode: notice?.mode === mode && !notice.signal.aborted,
	};
}

function useOwnedPublicLookup(owner: string) {
	const update = useContext(LookupContext);
	const generation = useRef(0);
	useEffect(() => {
		return () => {
			generation.current++;
			credentialSession.release(owner);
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
				{ owner, retry, active: () => !signal.aborted && generation.current === current },
			);
		},
		[owner, update],
	);
}
