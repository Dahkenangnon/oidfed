/** List subordinate entities of an authority via the Extended Subordinate Listing endpoint (paginated, with bulk claim retrieval). */

import {
	type ExtendedListClaim,
	ExtendedListQuerySchema,
	type ExtendedListRequestParams,
	type ExtendedListResponse,
	fetchExtendedSubordinatesList,
	type HttpClient,
	ok,
	type Result,
} from "@oidfed/core";
import type { Command } from "commander";
import type { OutputFormatter } from "../output/index.js";
import { discoverEndpoint } from "../util/advertised-endpoint.js";
import { engine } from "../util/crypto.js";
import { parseEntityIdOrError } from "../util/entity-id.js";
import type { Logger } from "../util/logger.js";

export interface ListExtendedDeps {
	readonly httpClient: HttpClient;
	readonly formatter: OutputFormatter;
	readonly logger: Logger;
}

export interface ListExtendedArgs {
	readonly entityId: string;
	readonly from?: string | undefined;
	readonly limit?: number | undefined;
	readonly updatedAfter?: number | undefined;
	readonly updatedBefore?: number | undefined;
	readonly auditTimestamps?: boolean | undefined;
	readonly claims?: ReadonlyArray<string> | undefined;
	readonly entityType?: string | ReadonlyArray<string> | undefined;
	readonly trustMarked?: boolean | undefined;
	readonly trustMarkType?: string | ReadonlyArray<string> | undefined;
	readonly intermediate?: boolean | undefined;
	readonly extendedListEndpoint?: string | undefined;
}

export async function handler(
	args: ListExtendedArgs,
	deps: ListExtendedDeps,
): Promise<Result<string>> {
	const eidResult = parseEntityIdOrError(args.entityId);
	if (!eidResult.ok) return eidResult;

	let endpoint: string;
	if (args.extendedListEndpoint) {
		endpoint = args.extendedListEndpoint;
	} else {
		const epResult = await discoverEndpoint(
			eidResult.value,
			"federation_extended_list_endpoint",
			deps.httpClient,
		);
		if (!epResult.ok) return epResult;
		endpoint = epResult.value;
	}

	const params: ExtendedListRequestParams = {};
	if (args.from !== undefined) params.from = args.from;
	if (args.limit !== undefined) params.limit = args.limit;
	if (args.updatedAfter !== undefined) params.updatedAfter = args.updatedAfter;
	if (args.updatedBefore !== undefined) params.updatedBefore = args.updatedBefore;
	if (args.auditTimestamps !== undefined) params.auditTimestamps = args.auditTimestamps;
	if (args.claims !== undefined) {
		params.claims = args.claims as ReadonlyArray<ExtendedListClaim | string>;
	}
	if (args.entityType !== undefined) params.entityType = args.entityType;
	if (args.trustMarked !== undefined) params.trustMarked = args.trustMarked;
	if (args.trustMarkType !== undefined) params.trustMarkType = args.trustMarkType;
	if (args.intermediate !== undefined) params.intermediate = args.intermediate;

	deps.logger.info(`Fetching extended subordinate listing from ${endpoint}`);
	const result = await fetchExtendedSubordinatesList(endpoint, params, {
		httpClient: deps.httpClient,
		engine: engine,
	});
	if (!result.ok) return result;

	return ok(deps.formatter.format(result.value as ExtendedListResponse));
}

function parsePositiveIntOption(raw: string): number {
	if (!/^[1-9][0-9]*$/.test(raw)) {
		throw new Error(`expected positive integer, got '${raw}'`);
	}
	return Number.parseInt(raw, 10);
}

function parseNumericDateOption(raw: string): number {
	const parsed = ExtendedListQuerySchema.shape.updated_after.safeParse(raw);
	if (!parsed.success || parsed.data === undefined) {
		throw new Error(`expected finite NumericDate, got '${raw}'`);
	}
	return parsed.data;
}

export function register(program: Command, deps: ListExtendedDeps): void {
	const supplied = new Set<string>();
	program.hook("preSubcommand", () => {
		supplied.clear();
	});
	program
		.command("list-extended")
		.description(
			"List subordinate entities of an authority via the Extended Subordinate Listing endpoint (paginated, with bulk claim retrieval)",
		)
		.argument("<entity-id>", "Authority entity ID")
		.option("--from <cursor>", "Resume from the opaque next cursor (inclusive)")
		.option("--limit <n>", "Maximum number of entities to return", parsePositiveIntOption)
		.option(
			"--updated-after <numericdate>",
			"Filter to entities updated at/after this NumericDate",
			parseNumericDateOption,
		)
		.option(
			"--updated-before <numericdate>",
			"Filter to entities updated at/before this NumericDate",
			parseNumericDateOption,
		)
		.option("--audit-timestamps", "Include 'registered' and 'updated' fields per entity")
		.option("--no-audit-timestamps", "Omit audit timestamps, including with time filters")
		.option(
			"--claims <name>",
			"Repeatable: request a top-level Entity Statement claim per entity (e.g. subordinate_statement, trust_marks, metadata)",
			(value: string, previous: string[] | undefined) => [...(previous ?? []), value],
		)
		.option(
			"--entity-type <type>",
			"Repeatable: match any of these entity types",
			(value: string, previous: string[] | undefined) => [...(previous ?? []), value],
		)
		.option("--trust-marked", "Inherited base filter: only entities with a recognised Trust Mark")
		.option("--no-trust-marked", "Send trust_marked=false")
		.option(
			"--trust-mark-type <id>",
			"Repeatable: match any of these trust mark type identifiers",
			(value: string, previous: string[] | undefined) => [...(previous ?? []), value],
		)
		.option("--intermediate", "Inherited base filter: only intermediate authorities")
		.option("--no-intermediate", "Select non-intermediates")
		.option(
			"--extended-list-endpoint <url>",
			"Override federation_extended_list_endpoint discovery (advanced)",
		)
		.on("option:audit-timestamps", () => supplied.add("audit-timestamps"))
		.on("option:no-audit-timestamps", () => supplied.add("no-audit-timestamps"))
		.on("option:trust-marked", () => supplied.add("trust-marked"))
		.on("option:no-trust-marked", () => supplied.add("no-trust-marked"))
		.on("option:intermediate", () => supplied.add("intermediate"))
		.on("option:no-intermediate", () => supplied.add("no-intermediate"))
		.hook("preAction", (_command, action) => {
			for (const name of ["audit-timestamps", "trust-marked", "intermediate"])
				if (supplied.has(name) && supplied.has(`no-${name}`))
					action.error(`Conflicting --${name} and --no-${name} options`);
		})
		.action(
			async (
				entityIdArg: string,
				opts: {
					from?: string;
					limit?: number;
					updatedAfter?: number;
					updatedBefore?: number;
					auditTimestamps?: boolean;
					claims?: string[];
					entityType?: string[];
					trustMarked?: boolean;
					trustMarkType?: string[];
					intermediate?: boolean;
					extendedListEndpoint?: string;
				},
			) => {
				const result = await handler(
					{
						entityId: entityIdArg,
						from: opts.from,
						limit: opts.limit,
						updatedAfter: opts.updatedAfter,
						updatedBefore: opts.updatedBefore,
						auditTimestamps: opts.auditTimestamps,
						claims: opts.claims,
						entityType: opts.entityType,
						trustMarked: opts.trustMarked,
						trustMarkType: opts.trustMarkType,
						intermediate: opts.intermediate,
						extendedListEndpoint: opts.extendedListEndpoint,
					},
					deps,
				);
				if (result.ok) {
					process.stdout.write(`${result.value}\n`);
				} else {
					deps.logger.error(result.error.description);
					process.exitCode = 1;
				}
			},
		);
}
