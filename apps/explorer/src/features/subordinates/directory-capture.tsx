/** Compare the same directory query and page at two observation times. */
import { Button, Input } from "@oidfed/ui";
import { useState } from "react";
import { z } from "zod";
import { downloadJson } from "@/lib/download";
import { metadataJson } from "@/lib/metadata-json";

const schema = z.strictObject({
	version: z.literal(1),
	kind: z.literal("directory"),
	scope: z.string(),
	observedAt: z.string().datetime(),
	ids: z.array(z.string()),
});
export function DirectoryCapture({
	scope,
	ids,
	observedAt,
}: {
	scope: unknown;
	ids: readonly string[];
	observedAt: string;
}) {
	const source = metadataJson(scope),
		[previous, setPrevious] = useState<z.infer<typeof schema>>(),
		[error, setError] = useState("");
	const currentSet = new Set(ids),
		previousSet = new Set(previous?.ids);
	const visible = previous?.scope === source;
	return (
		<details className="rounded border p-2 text-sm">
			<summary>Compare directory captures</summary>
			<Button
				size="sm"
				variant="outline"
				onClick={() =>
					downloadJson(
						{
							version: 1,
							kind: "directory",
							scope: source,
							observedAt,
							ids,
						},
						"oidfed-directory.json",
					)
				}
			>
				Save this listing
			</Button>
			<label>
				Earlier listing
				<Input
					type="file"
					accept=".json"
					onChange={async (e) => {
						const input = e.currentTarget,
							file = input.files?.[0];
						setPrevious(undefined);
						setError("");
						if (!file) return;
						try {
							if (file.size > 10485760) throw new Error();
							const parsed = schema.parse(JSON.parse(await file.text()));
							if (input.files?.[0] !== file) return;
							if (parsed.scope !== source) {
								setError("Choose a capture from the same endpoint, filters and page.");
								return;
							}
							setPrevious(parsed);
						} catch {
							if (input.files?.[0] === file) setError("Invalid directory capture.");
						}
					}}
				/>
			</label>
			{error && <p role="alert">{error}</p>}
			{previous && visible && (
				<div>
					<p>
						Compared with {previous.observedAt}. A change in this listing does not establish a
						change in trust.
					</p>
					<p>Newly listed: {ids.filter((id) => !previousSet.has(id)).join(", ") || "None"}</p>
					<p>
						No longer listed on this page:{" "}
						{previous.ids.filter((id) => !currentSet.has(id)).join(", ") || "None"}
					</p>
				</div>
			)}
		</details>
	);
}
