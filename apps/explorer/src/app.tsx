/** Map Explorer routes to federation tools within the shared layout. */

import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router";
import { RootLayout } from "./components/layout/root-layout";
import { MetadataDiffPage } from "./features/diff/page";
import { EntityInspectorPage } from "./features/entity-inspector/page";
import { ExpirationDashboardPage } from "./features/expiry/page";
import { HealthCheckPage } from "./features/health/page";
import { HomePage } from "./features/home/page";
import { NotFoundPage } from "./features/not-found/page";
import { ParticipantPage } from "./features/participant/page";
import { PolicySimulatorPage } from "./features/policy/page";
import { ResolveProxyPage } from "./features/resolve/page";
import { SettingsPage } from "./features/settings/page";
import { DirectoryPage } from "./features/subordinates/directory";

import { EvidencePage } from "./features/trust-chain/evidence-page";
import { TrustChainPage } from "./features/trust-chain/page";
import { TrustMarkViewerPage } from "./features/trust-marks/page";

export function App() {
	return (
		<BrowserRouter>
			<Routes>
				<Route element={<RootLayout />}>
					<Route index element={<HomePage />} />
					<Route path="/entity" element={<EntityInspectorPage />} />
					<Route path="/entity/:entityId" element={<EntityInspectorPage />} />
					<Route path="/chain" element={<TrustChainPage />} />
					<Route path="/chain/supplied" element={<EvidencePage offline />} />
					<Route path="/evidence" element={<EvidencePage />} />
					<Route path="/chain/:entityId" element={<TrustChainPage />} />
					<Route path="/topology" element={<LegacyDirectory />} />
					<Route path="/directory" element={<DirectoryPage />} />
					<Route path="/oidc" element={<ParticipantPage profile="oidc" />} />
					<Route path="/oidc/compare" element={<ParticipantPage profile="oidc" compare />} />
					<Route path="/wallet" element={<ParticipantPage profile="wallet" />} />
					<Route path="/wallet/directory" element={<DirectoryPage wallet />} />
					<Route path="/subordinates" element={<LegacyDirectory />} />
					<Route path="/expiry" element={<ExpirationDashboardPage />} />
					<Route path="/trust-marks" element={<TrustMarkViewerPage />} />
					<Route path="/policy" element={<PolicySimulatorPage />} />
					<Route path="/health" element={<HealthCheckPage />} />
					<Route path="/resolve" element={<ResolveProxyPage />} />
					<Route path="/diff" element={<MetadataDiffPage />} />
					<Route path="/settings" element={<SettingsPage />} />
					<Route path="*" element={<NotFoundPage />} />
				</Route>
			</Routes>
		</BrowserRouter>
	);
}

function LegacyDirectory() {
	const { search } = useLocation();
	return <Navigate replace to={`/directory${search}`} />;
}
