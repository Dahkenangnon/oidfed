import type QUnit from "qunit";

export default async (QUnit: QUnit, done: (stats: QUnit.DoneDetails) => void) => {
	// `reporters` is a runtime extension on QUnit 2.x not yet exposed by @types/qunit.
	(QUnit as unknown as { reporters: { tap: { init(q: QUnit): void } } }).reporters.tap.init(QUnit);
	QUnit.config.autostart = false;
	QUnit.config.testTimeout = 10_000;

	const modules = await Promise.all([
		import("./integration/federation-signing.js"),
		import("./integration/resolve-policy.js"),
		import("./integration/configuration-ownership.js"),
		import("./packages/leaf.js"),
		import("./packages/oidc.js"),
		import("./packages/authority.js"),
		import("./packages/core.js"),
		import("./packages/crypto.js"),
		import("./packages/wallet.js"),
		import("./integration/subordinate-events.js"),
		import("./integration/entity-collection.js"),
		import("./integration/wallet.js"),
		import("./integration/retained-subordinate-statements.js"),
		import("./integration/core-host-boundaries.js"),
		import("./integration/oidc-host-boundaries.js"),
		import("./integration/wallet-host-boundaries.js"),
		import("./integration/protocol-signing.js"),
		import("./integration/host-storage.js"),
	]);
	for (const { default: module } of modules) {
		await module(QUnit);
	}
	QUnit.start();
	QUnit.done(done);
};
