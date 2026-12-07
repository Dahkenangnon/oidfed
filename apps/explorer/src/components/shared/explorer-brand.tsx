/** Label the shared brand for Explorer navigation and lookup progress. */

import { OidfedLogo } from "@oidfed/ui";

export { OidfedProgress as LookupProgress } from "@oidfed/ui";

export function ExplorerBrand({ compact = false }: { compact?: boolean }) {
	return <OidfedLogo app="Explorer" compact={compact} />;
}
