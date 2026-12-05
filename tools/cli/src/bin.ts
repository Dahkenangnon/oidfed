/** Run the OidFed CLI with the process arguments and return its exit status. */

import { run } from "./index.js";

const exitCode = await run(process.argv.slice(2));
process.exit(exitCode);
