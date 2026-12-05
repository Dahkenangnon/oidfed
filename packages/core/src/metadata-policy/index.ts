/** Public entry point for validating, resolving and applying metadata policy. */

export { applyMetadataPolicy, type MetadataPolicyOptions } from "./apply.js";
export { validateCustomOperators } from "./custom-operators.js";
export { resolveMetadataPolicy } from "./merge.js";
export { validateMetadataPolicy } from "./validate.js";
