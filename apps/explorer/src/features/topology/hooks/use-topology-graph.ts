/** Traverse federation relationships and assemble graph nodes, edges and metrics. */

import {
	createConcurrencyLimiter,
	fetchEntityConfiguration,
	type HttpClient,
	validateEntityId,
} from "@oidfed/core";
import { useCallback, useEffect, useRef, useState } from "react";
import { usePublicLookup } from "@/hooks/use-public-lookup";
import { useSettings } from "@/hooks/use-settings";
import { verifyConfiguration } from "@/lib/entity-configuration";
import { extractFederationEntity } from "@/lib/jwt";
import { subscribeLookupMode } from "@/lib/lookup-mode";
import { engine } from "../../../lib/crypto.js";
import type {
	GraphEdge,
	GraphNode,
	SubordinateFilters,
	TopologyNodeData,
	WalkProgress,
} from "../types";

export interface TopologyMetrics {
	entityCount: number;
	maxDepth: number;
	branchingFactor: number;
	intermediateRatio: number;
	leafCount: number;
	taCount: number;
	entityTypeDistribution: Record<string, number>;
	totalEdges: number;
}

export interface UseTopologyGraphResult {
	nodes: GraphNode[];
	issues: string[];
	edges: GraphEdge[];
	metrics: TopologyMetrics;
	rootIds: string[];
	initGraph: (rootEntityIds: readonly string[]) => void;
	expandNode: (nodeId: string, filters: SubordinateFilters) => void;
	collapseNode: (nodeId: string) => void;
	searchQuery: string;
	setSearchQuery: (q: string) => void;
	setFilters: (f: SubordinateFilters) => void;
	matchedNodeIds: string[];
	focusedMatchIndex: number;
	focusMatch: (index: number) => void;
	walkProgress: WalkProgress | null;
	cancelWalk: () => void;
	autoExpandActive: boolean;
	loadingRoots: boolean;
}

function extractEntityInfo(payload: Record<string, unknown>) {
	const metadata = payload.metadata as Record<string, Record<string, unknown>> | undefined;
	const federationEntity = extractFederationEntity(payload);
	const listEndpoint = federationEntity.federation_list_endpoint as string | undefined;
	const orgName =
		(federationEntity.organization_name as string | undefined) ??
		(payload.organization_name as string | undefined) ??
		null;

	const entityTypes = metadata ? Object.keys(metadata) : [];
	return { hasSubordinates: !!listEndpoint, listEndpoint, orgName, entityTypes };
}

function collectDescendants(nodeId: string, edges: GraphEdge[]): Set<string> {
	const descendants = new Set<string>();
	const queue = [nodeId];
	while (queue.length > 0) {
		const current = queue.shift() as string;
		for (const edge of edges) {
			if (edge.source === current && !descendants.has(edge.target)) {
				descendants.add(edge.target);
				queue.push(edge.target);
			}
		}
	}
	return descendants;
}

function makeNodeData(
	entityId: string,
	entityTypes: string[],
	orgName: string | null,
	hasSubordinates: boolean,
	depth: number,
	extra?: Partial<TopologyNodeData>,
): TopologyNodeData {
	return {
		entityId,
		entityTypes,
		organizationName: orgName,
		expanded: false,
		loading: false,
		hasSubordinates,
		subordinateCount: null,
		depth,
		...extra,
	};
}

export function useTopologyGraph(): UseTopologyGraphResult {
	const [nodes, setNodes] = useState<GraphNode[]>([]);
	const [edges, setEdges] = useState<GraphEdge[]>([]);
	const [searchQuery, setSearchQuery] = useState("");
	const [loadingRoots, setLoadingRoots] = useState(false);
	const [autoExpandActive, setAutoExpandActive] = useState(false);
	const [walkProgress, setWalkProgress] = useState<WalkProgress | null>(null);
	const [matchedNodeIds, setMatchedNodeIds] = useState<string[]>([]);
	const [focusedMatchIndex, setFocusedMatchIndex] = useState(0);
	const [rootIds, setRootIds] = useState<string[]>([]);
	const autoExpandQueuedRef = useRef(new Set<string>());
	const filtersRef = useRef<SubordinateFilters>({});
	const [settings] = useSettings();
	const [issues, setIssues] = useState<string[]>([]);
	const startLookup = usePublicLookup();
	const walk = useRef(new AbortController());
	const transportLimit = useRef(createConcurrencyLimiter(5));
	const startTransport = useCallback(
		(scope: string, retry: () => void, signal: AbortSignal): HttpClient => {
			const lookup = startLookup(scope, retry, undefined, signal);
			return (input, init) =>
				transportLimit.current(() => {
					signal.throwIfAborted();
					return lookup(input, init);
				});
		},
		[startLookup],
	);
	const reserved = useRef(new Set<string>());
	const limiter = useRef(createConcurrencyLimiter(5));
	useEffect(() => () => walk.current.abort(), []);
	const note = useCallback(
		(text: string) =>
			setIssues((previous) => (previous.includes(text) ? previous : [...previous, text])),
		[],
	);

	const setFilters = useCallback((f: SubordinateFilters) => {
		filtersRef.current = f;
	}, []);

	const focusMatch = useCallback(
		(index: number) => {
			if (matchedNodeIds.length === 0) return;
			const clamped =
				((index % matchedNodeIds.length) + matchedNodeIds.length) % matchedNodeIds.length;
			setFocusedMatchIndex(clamped);
		},
		[matchedNodeIds],
	);

	const stopWalk = useCallback(() => {
		walk.current.abort();
		walk.current = new AbortController();
		setNodes((previous) =>
			previous.map((node) => ({ ...node, data: { ...node.data, loading: false } })),
		);
		setLoadingRoots(false);
		setAutoExpandActive(false);
		setWalkProgress(null);
	}, []);
	const cancelWalk = useCallback(() => {
		stopWalk();
		note("Walk cancelled. Completed results are shown.");
	}, [stopWalk, note]);

	// A switch cancels the active walk synchronously, before a retry starts in the new mode.
	useEffect(() => subscribeLookupMode(stopWalk), [stopWalk]);

	// Search matching
	useEffect(() => {
		if (!searchQuery) {
			setMatchedNodeIds([]);
			setFocusedMatchIndex(0);
			return;
		}
		let regex: RegExp;
		try {
			regex = new RegExp(searchQuery, "i");
		} catch {
			regex = new RegExp(searchQuery.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i");
		}
		const matched = nodes
			.filter((n) => {
				return (
					regex.test(n.data.entityId) ||
					(n.data.organizationName !== null && regex.test(n.data.organizationName))
				);
			})
			.map((n) => n.id);
		setMatchedNodeIds(matched);
		setFocusedMatchIndex(0);
	}, [searchQuery, nodes]);

	const loadRoot = useCallback(
		async (rootEntityId: string, httpClient: HttpClient, signal: AbortSignal) => {
			const validated = validateEntityId(rootEntityId);
			if (!validated.ok) {
				note(validated.error.description);
				return;
			}

			const result = await fetchEntityConfiguration(validated.value, {
				httpClient,
				signal,
				httpTimeoutMs: settings.httpTimeoutMs,
				engine: engine,
			});
			if (signal.aborted) return;
			if (!result.ok) {
				note(`${rootEntityId}: ${result.error.description}`);
				return;
			}
			const decoded = await verifyConfiguration(result.value, rootEntityId);
			if (signal.aborted) return;
			if (!decoded.ok) {
				note(`${rootEntityId}: ${decoded.error.description}`);
				return;
			}
			const payload = decoded.value.payload as Record<string, unknown>;
			const { hasSubordinates, orgName, entityTypes } = extractEntityInfo(payload);

			const rootNode: GraphNode = {
				id: rootEntityId,
				data: makeNodeData(rootEntityId, entityTypes, orgName, hasSubordinates, 0),
			};

			setNodes((prev) => {
				if (prev.some((n) => n.id === rootEntityId)) return prev;
				return [...prev, rootNode];
			});
			setRootIds((prev) => (prev.includes(rootEntityId) ? prev : [...prev, rootEntityId]));
		},
		[settings.httpTimeoutMs, note],
	);

	const initGraph = useCallback(
		(ids: readonly string[]) => {
			walk.current.abort();
			walk.current = new AbortController();
			const { signal } = walk.current;
			reserved.current.clear();
			autoExpandQueuedRef.current.clear();
			setIssues([]);
			setNodes([]);
			setEdges([]);
			setRootIds([]);
			setAutoExpandActive(false);
			setWalkProgress(null);
			const roots = [...new Set(ids)];
			if (roots.length > 100) note("Walk limited to 100 entities.");
			setLoadingRoots(true);
			const httpClient = startTransport(roots.join(", "), () => initGraph(ids), signal);
			const tasks = roots.slice(0, 100).map((id) => {
				reserved.current.add(id);
				return loadRoot(id, httpClient, signal);
			});
			void Promise.all(tasks)
				.then(() => {
					if (!signal.aborted) {
						setLoadingRoots(false);
						setWalkProgress({ done: 0, total: 0, current: roots[0] ?? "" });
						setAutoExpandActive(true);
					}
				})
				.catch((error) => {
					if (!signal.aborted) setLoadingRoots(false);
					if (!signal.aborted) note(error instanceof Error ? error.message : "Root lookup failed");
				});
		},
		[startTransport, loadRoot, note],
	);

	const expandNode = useCallback(
		(nodeId: string, filters: SubordinateFilters) => {
			setNodes((prev) =>
				prev.map((n) => (n.id === nodeId ? { ...n, data: { ...n.data, loading: true } } : n)),
			);

			const { signal } = walk.current;
			async function doExpand() {
				const parentNode = nodes.find((n) => n.id === nodeId);
				if (!parentNode) return;
				const depth = parentNode.data.depth;
				if (depth >= settings.maxChainDepth)
					throw new Error(`Walk depth limit reached (${settings.maxChainDepth})`);
				const httpClient = startTransport(nodeId, () => expandNode(nodeId, filters), signal);

				const validated = validateEntityId(nodeId);
				if (!validated.ok) return;

				const ecResult = await fetchEntityConfiguration(validated.value, {
					httpClient,
					signal,
					httpTimeoutMs: settings.httpTimeoutMs,
					engine: engine,
				});
				if (signal.aborted) return;
				if (!ecResult.ok) throw new Error(ecResult.error.description);
				const decoded = await verifyConfiguration(ecResult.value, nodeId);
				if (signal.aborted) return;
				if (!decoded.ok) throw new Error(decoded.error.description);
				const payload = decoded.value.payload as Record<string, unknown>;
				const { listEndpoint } = extractEntityInfo(payload);

				if (!listEndpoint) {
					setNodes((prev) =>
						prev.map((n) =>
							n.id === nodeId ? { ...n, data: { ...n.data, loading: false, expanded: true } } : n,
						),
					);
					return;
				}

				const params = new URLSearchParams();
				if (filters.entity_type) params.set("entity_type", filters.entity_type);
				if (filters.trust_marked !== undefined)
					params.set("trust_marked", String(filters.trust_marked));
				if (filters.intermediate !== undefined)
					params.set("intermediate", String(filters.intermediate));

				const url = new URL(listEndpoint);
				for (const [key, value] of params) url.searchParams.set(key, value);
				const resp = await httpClient(url, { signal });
				if (!resp.ok) throw new Error(`List endpoint returned HTTP ${resp.status}`);
				const data: unknown = await resp.json();
				if (signal.aborted) return;
				if (!Array.isArray(data)) throw new Error("List endpoint did not return an array");
				const children = new Set<string>();
				for (const child of data) {
					if (typeof child !== "string" || !validateEntityId(child).ok) {
						note(`${nodeId}: listing contains an invalid Entity ID`);
						continue;
					}
					if (!reserved.current.has(child) && reserved.current.size >= 100) {
						note("Walk limited to 100 entities.");
						continue;
					}
					children.add(child);
					reserved.current.add(child);
				}
				const childInfos = await Promise.all(
					[...children].map((child) =>
						limiter.current(async () => {
							if (signal.aborted) return null;
							const id = validateEntityId(child);
							if (!id.ok) return null;
							const fetched = await fetchEntityConfiguration(id.value, {
								httpClient,
								signal,
								engine,
								httpTimeoutMs: settings.httpTimeoutMs,
							});
							const checked = fetched.ok
								? await verifyConfiguration(fetched.value, child)
								: fetched;
							if (signal.aborted) return null;
							if (!checked.ok) {
								note(`${child}: ${checked.error.description}`);
								return { entityId: child, entityTypes: [], orgName: null, hasSubordinates: false };
							}
							return { entityId: child, ...extractEntityInfo(checked.value.payload) };
						}),
					),
				);
				if (signal.aborted) return;
				const validChildren = childInfos.filter((c) => c !== null);

				setNodes((prev) => {
					const existingIds = new Set(prev.map((n) => n.id));
					const newNodes: GraphNode[] = [];
					for (const child of validChildren) {
						if (!existingIds.has(child.entityId)) {
							newNodes.push({
								id: child.entityId,
								data: makeNodeData(
									child.entityId,
									child.entityTypes,
									child.orgName,
									child.hasSubordinates,
									depth + 1,
								),
							});
						}
					}
					// Mark cross-linked and cross-federation nodes
					const updated = prev.map((n) => {
						if (n.id === nodeId) {
							return {
								...n,
								data: {
									...n.data,
									loading: false,
									expanded: true,
									subordinateCount: validChildren.length,
								},
							};
						}
						// If a child already existed, mark it as cross-linked
						const isExistingChild = validChildren.some(
							(c) => c.entityId === n.id && existingIds.has(n.id),
						);
						if (isExistingChild && n.id !== nodeId) {
							return {
								...n,
								data: {
									...n.data,
									crossLinked: true,
									// Cross-federation: child is itself a root
									crossFederation: n.data.crossFederation || rootIdsRef.current.includes(n.id),
								},
							};
						}
						return n;
					});
					return [...updated, ...newNodes];
				});

				setEdges((prev) => {
					const existingEdgeIds = new Set(prev.map((e) => e.id));
					const existingNodeIds = new Set(nodes.map((n) => n.id));
					const newEdges: GraphEdge[] = [];
					for (const child of validChildren) {
						const edgeId = `${nodeId}->${child.entityId}`;
						if (!existingEdgeIds.has(edgeId)) {
							const isCrossLink = existingNodeIds.has(child.entityId);
							newEdges.push({
								id: edgeId,
								source: nodeId,
								target: child.entityId,
								crossLink: isCrossLink || undefined,
							});
						}
					}
					return [...prev, ...newEdges];
				});

				// Update walk progress
				setWalkProgress((prev) =>
					prev ? { ...prev, done: prev.done + 1, current: nodeId } : null,
				);
			}

			doExpand().catch((error: unknown) => {
				if (signal.aborted) return;
				note(`${nodeId}: ${error instanceof Error ? error.message : "Could not expand entity"}`);
				setNodes((prev) =>
					prev.map((n) => (n.id === nodeId ? { ...n, data: { ...n.data, loading: false } } : n)),
				);
			});
		},
		[nodes, settings.httpTimeoutMs, settings.maxChainDepth, note, startTransport],
	);

	// Keep rootIds accessible in expandNode closure
	const rootIdsRef = useRef(rootIds);
	useEffect(() => {
		rootIdsRef.current = rootIds;
	}, [rootIds]);

	// Recursive auto-expand: whenever nodes change, expand any that haven't been queued yet
	useEffect(() => {
		if (!autoExpandActive) return;
		let anyExpanded = false;
		for (const node of nodes) {
			if (
				node.data.hasSubordinates &&
				!node.data.expanded &&
				!node.data.loading &&
				!autoExpandQueuedRef.current.has(node.id)
			) {
				autoExpandQueuedRef.current.add(node.id);
				expandNode(node.id, filtersRef.current);
				anyExpanded = true;
			}
		}
		// If nothing left to expand, walk is done
		if (!anyExpanded) {
			const allExpandable = nodes.filter((n) => n.data.hasSubordinates);
			const allDone = allExpandable.every(
				(n) => !n.data.loading && (n.data.expanded || autoExpandQueuedRef.current.has(n.id)),
			);
			if (allDone) {
				setAutoExpandActive(false);
				setWalkProgress(null);
			}
		}
	}, [autoExpandActive, nodes, expandNode]);

	const collapseNode = useCallback((nodeId: string) => {
		setEdges((prevEdges) => {
			const descendants = collectDescendants(nodeId, prevEdges);
			const newEdges = prevEdges.filter(
				(e) => !descendants.has(e.target) && !(e.source === nodeId),
			);
			setNodes((prevNodes) => {
				const remaining = prevNodes.filter((n) => !descendants.has(n.id));
				return remaining.map((n) =>
					n.id === nodeId
						? { ...n, data: { ...n.data, expanded: false, subordinateCount: null } }
						: n,
				);
			});
			return newEdges;
		});
	}, []);

	// Metrics computation
	const metrics: TopologyMetrics = {
		entityCount: nodes.length,
		maxDepth: nodes.reduce((max, n) => Math.max(max, n.data.depth), 0),
		branchingFactor:
			nodes.length > 1
				? Math.round(
						(edges.length /
							(nodes.filter((n) => n.data.hasSubordinates && n.data.expanded).length || 1)) *
							10,
					) / 10
				: 0,
		intermediateRatio:
			nodes.length > 0
				? Math.round(
						(nodes.filter(
							(n) =>
								n.data.hasSubordinates &&
								n.data.entityTypes.includes("federation_entity") &&
								n.data.depth > 0,
						).length /
							nodes.length) *
							100,
					)
				: 0,
		leafCount: nodes.filter((n) => !n.data.hasSubordinates).length,
		taCount: nodes.filter((n) => n.data.depth === 0).length,
		entityTypeDistribution: nodes.reduce<Record<string, number>>((acc, n) => {
			for (const t of n.data.entityTypes) {
				acc[t] = (acc[t] ?? 0) + 1;
			}
			return acc;
		}, {}),
		totalEdges: edges.length,
	};

	return {
		issues,
		nodes,
		edges,
		metrics,
		rootIds,
		initGraph,
		expandNode,
		collapseNode,
		searchQuery,
		setSearchQuery,
		setFilters,
		matchedNodeIds,
		focusedMatchIndex,
		focusMatch,
		walkProgress,
		cancelWalk,
		autoExpandActive,
		loadingRoots,
	};
}
