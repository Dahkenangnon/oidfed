import { resolve } from "node:path";
import { defineProject } from "vitest/config";

export default defineProject({
	test: {
		globals: true,
		environment: "jsdom",
		coverage: {
			include: ["src/lib/**", "src/hooks/**", "src/components/shared/**"],
			thresholds: {
				statements: 60,
				branches: 60,
				functions: 60,
				lines: 60,
			},
		},
	},
	resolve: {
		alias: {
			"@": resolve(import.meta.dirname, "src"),
			"@oidfed/core": resolve(import.meta.dirname, "../../packages/core/src/index.ts"),
			"@oidfed/ui": resolve(import.meta.dirname, "../shared/ui/src/index.ts"),
		},
	},
});
