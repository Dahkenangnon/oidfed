import { strict as assert } from "node:assert";
import { describe, it } from "node:test";
import { extractFences } from "../../scripts/check-doc-snippets.mjs";

describe("extractFences", () => {
	it("collects only TypeScript fences, numbered by position", () => {
		const markdown = [
			"# Guide",
			"",
			"```ts",
			"const a: number = 1;",
			"```",
			"",
			"```bash",
			"npm install",
			"```",
			"",
			"```typescript",
			"const b: string = 'x';",
			"```",
		].join("\n");
		const fences = extractFences(markdown, "guide.md");
		assert.deepEqual(
			fences.map(({ code }) => code.trim()),
			["const a: number = 1;", "const b: string = 'x';"],
		);
		assert.deepEqual(
			fences.map(({ id }) => id),
			["guide.md:3", "guide.md:11"],
		);
	});

	it("skips fences marked as not compilable", () => {
		const markdown = ["```ts no-check", "this is not typescript", "```"].join("\n");
		assert.deepEqual(extractFences(markdown, "guide.md"), []);
	});

	it("reports nothing for prose", () => {
		assert.deepEqual(extractFences("Just a paragraph.\n", "guide.md"), []);
	});
});
