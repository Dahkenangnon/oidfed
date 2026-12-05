import type QUnit from "qunit";
import configurationTests from "./leaf/configuration.js";
import discoveryTests from "./leaf/discovery.js";
import historicalKeysTests from "./leaf/historical-keys.js";
import hostTests from "./leaf/host.js";
import operationsTests from "./leaf/operations.js";
import publicationTests from "./leaf/publication.js";

export default (QUnit: QUnit) => {
	historicalKeysTests(QUnit);
	discoveryTests(QUnit);
	publicationTests(QUnit);
	operationsTests(QUnit);
	configurationTests(QUnit);
	hostTests(QUnit);
};
