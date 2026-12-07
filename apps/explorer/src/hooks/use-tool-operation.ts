/** Run user-initiated reads with scoped retries and discard superseded results. */
import type { FederationOptions } from "@oidfed/core";
import { useCallback, useEffect, useRef, useState } from "react";
import { federationCrypto } from "@/lib/crypto";
import { lookupModeSignal } from "@/lib/lookup-mode";
import { usePublicLookup } from "./use-public-lookup";
import { useSettings } from "./use-settings";

export function useToolOperation<T>() {
	const [settings] = useSettings();
	const startLookup = usePublicLookup();
	const active = useRef<AbortController | null>(null);
	const [state, setState] = useState<{ loading: boolean; result?: T; error?: string }>({
		loading: false,
	});
	useEffect(() => () => active.current?.abort(), []);
	const run = useCallback(
		function execute(scope: string, read: (options: FederationOptions) => Promise<T>) {
			active.current?.abort();
			const controller = new AbortController();
			active.current = controller;
			const signal = AbortSignal.any([controller.signal, lookupModeSignal()]);
			setState({ loading: true });
			const httpClient = startLookup(
				scope,
				() => execute(scope, read),
				undefined,
				controller.signal,
			);
			void read({
				...federationCrypto(),
				httpClient,
				signal,
				httpTimeoutMs: settings.httpTimeoutMs,
				maxChainDepth: settings.maxChainDepth,
			})
				.then((result) => {
					if (!signal.aborted) setState({ loading: false, result });
				})
				.catch((error: unknown) => {
					if (!signal.aborted)
						setState({
							loading: false,
							error: error instanceof Error ? error.message : "Lookup failed",
						});
				})
				.finally(() => {
					if (!controller.signal.aborted && signal.aborted) setState({ loading: false });
				});
		},
		[settings, startLookup],
	);
	return { ...state, run };
}
