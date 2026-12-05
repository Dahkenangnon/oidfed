import type QUnit from "qunit";
import codecsTests from "./crypto/codecs.js";
import keyringsTests from "./crypto/keyrings.js";
import signingTests from "./crypto/signing.js";
import verificationKeysTests from "./crypto/verification-keys.js";

export default async (QUnit: QUnit) => {
	await signingTests(QUnit);
	codecsTests(QUnit);
	keyringsTests(QUnit);
	await verificationKeysTests(QUnit);
};
