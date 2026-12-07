import { defineConfig } from "@playwright/test";

export default defineConfig({
	testDir: "./test/browser",
	testMatch: "*.pw.ts",
	use: { baseURL: "http://127.0.0.1:4187", ignoreHTTPSErrors: true },
	projects: ["chromium", "firefox", "webkit"].map((browser) => ({
		name: browser,
		use: { browserName: browser as "chromium" | "firefox" | "webkit" },
	})),
	webServer: {
		command: "pnpm preview --host 127.0.0.1 --port 4187 --strictPort",
		url: "http://127.0.0.1:4187",
		reuseExistingServer: false,
	},
});
