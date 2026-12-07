import { resolve } from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
	plugins: [react(), tailwindcss()],
	server: { proxy: { "/api/federation/": {target: "http://127.0.0.1:8793"} } },
	resolve: {
		alias: { "@": resolve(import.meta.dirname, "src") },
	},
	build: {
		outDir: "dist",
		emptyOutDir: true,
	},
});
