/** Run one release's virtual hosts against custody stored outside the release directory. */
module.exports = {
	apps: [
		{
			name: "fed-oidfed-com",
			cwd: __dirname,
			script: "dist/server.js",
			instances: 1,
			exec_mode: "fork",
			wait_ready: true,
			listen_timeout: 30000,
			kill_timeout: 10000,
			env_production: { NODE_ENV: "production", PORT: 3000, DEMO_TRUST_LOOPBACK_PROXY: "1" },
		},
	],
};
