import type QUnit from "qunit";

export default async (QUnit: QUnit, done: (stats: QUnit.DoneDetails) => void) => {
	// `reporters` is a runtime extension on QUnit 2.x not yet exposed by @types/qunit.
	(QUnit as unknown as { reporters: { tap: { init(q: QUnit): void } } }).reporters.tap.init(QUnit);
	QUnit.config.autostart = false;
	QUnit.config.testTimeout = 10_000;

	const modules = await Promise.all([
		import("./security-properties.js"),
		import("./integration/federation-signing.js"),
		import("./integration/configuration-ownership.js"),
		import("./packages/leaf.js"),
		import("./packages/oidc.js"),
		import("./packages/authority.js"),
		import("./packages/core.js"),
		import("./packages/crypto.js"),
		import("./packages/jws-service.js"),
		import("./packages/storage.js"),
		import("./packages/wallet.js"),
		import("./packages/wallet-status.js"),
		import("./packages/wallet-issuance.js"),
		import("./packages/verifier-attestation.js"),
		import("./packages/wallet-credential.js"),
		import("./integration/subordinate-events.js"),
		import("./integration/entity-collection.js"),
		import("./integration/wallet.js"),
	]);
	for (const { default: module } of modules) {
		await module(QUnit);
	}
	QUnit.start();
	QUnit.done(done);
};
