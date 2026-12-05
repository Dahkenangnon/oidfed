import { execFile } from "node:child_process";
import { readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { reactRouter } from "@react-router/dev/vite";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig, type Plugin } from "vite";

/** Refresh generated routes when a public declaration or docstring changes on the dev server. */
function watchApiSources(): Plugin {
	return {
		name: "oidfed-api-docs",
		apply: "serve",
		configureServer(server) {
			const packages = resolve(server.config.root, "../../packages");
			const inputs = readdirSync(packages, { withFileTypes: true })
				.filter((entry) => entry.isDirectory())
				.flatMap((entry) => [
					join(packages, entry.name, "src"),
					join(packages, entry.name, "package.json"),
				]);
			server.watcher.add(inputs);
			let pending = false;
			let running = false;
			async function regenerate() {
				if (running) return;
				running = true;
				try {
					do {
						pending = false;
						await promisify(execFile)(process.execPath, ["scripts/generate-api.mjs"], {
							cwd: server.config.root,
						});
					} while (pending);
					await server.restart();
				} catch (error) {
					server.config.logger.error(String(error));
				} finally {
					running = false;
				}
			}
			server.watcher.on("all", (_event, file) => {
				if (inputs.some((input) => file === input || file.startsWith(input + "/"))) {
					pending = true;
					void regenerate();
				}
			});
		},
	};
}

export default defineConfig({
	plugins: [tailwindcss(), reactRouter(), watchApiSources()],
});
