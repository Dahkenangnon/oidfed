/** Public entry point for Entity Collection services, snapshot types and storage errors. */

export { EntityCollectionCursorCapacityError } from "../storage/collection-memory.js";
export { EntityCollectionService } from "./service.js";
export type {
	CollectionAuthentication,
	CollectionRefreshOptions,
	CollectionRefreshResult,
	EntityCollectionCandidate,
	EntityCollectionCollector,
	EntityCollectionCollectorContext,
	EntityCollectionConfig,
	EntityCollectionFilter,
	EntityCollectionIntegration,
	EntityCollectionQueryMatcher,
} from "./types.js";
