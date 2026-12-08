import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { Sidebar } from './components/Sidebar';
import { LandingPage } from './pages/LandingPage';
import { Dashboard } from './pages/Dashboard';
import { ScansPage } from './pages/ScansPage';
import { ScanDetailPage } from './pages/ScanDetailPage';
import { FindingsPage } from './pages/FindingsPage';
import { ReportsPage } from './pages/ReportsPage';
import { AgentsPage } from './pages/AgentsPage';
import { ToolStatusPage } from './pages/ToolStatusPage';
import { VaptValidationCenter } from './pages/VaptValidationCenter';
import { V17HubPage } from './pages/V17HubPage';
import { RiskExecutivePage } from './pages/RiskExecutivePage';
import { FinancialRiskPage } from './pages/FinancialRiskPage';
import { AttackPathsPage } from './pages/AttackPathsPage';
import { InvestmentOptimizerPage } from './pages/InvestmentOptimizerPage';
import { ComplianceRiskRegisterPage } from './pages/ComplianceRiskRegisterPage';
import { SocOperationsPage } from './pages/SocOperationsPage';
import { LoginPage } from './pages/LoginPage';
import { OAuthCallback } from './pages/OAuthCallback';

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        {/* Landing Page as Homepage */}
        <Route path="/" element={<LandingPage />} />
        <Route path="/login" element={<LoginPage />} />
        <Route path="/auth/callback" element={<OAuthCallback />} />

        {/* Application Workspace Routes */}
        <Route
          path="/*"
          element={
            <div className="app-layout">
              <Sidebar />
              <main className="main-content">
                <Routes>
                  <Route path="/dashboard" element={<Dashboard />} />
                  <Route path="/scans" element={<ScansPage />} />
                  <Route path="/scans/:id" element={<ScanDetailPage />} />
                  <Route path="/findings" element={<FindingsPage />} />
                  <Route path="/reports" element={<ReportsPage />} />
                  <Route path="/agents" element={<AgentsPage />} />
                  <Route path="/tool-status" element={<ToolStatusPage />} />
                  <Route path="/validation-center" element={<VaptValidationCenter />} />
                  <Route path="/platform" element={<V17HubPage />} />
                  <Route path="/risk-executive" element={<RiskExecutivePage />} />
                  <Route path="/financial-risk" element={<FinancialRiskPage />} />
                  <Route path="/attack-paths" element={<AttackPathsPage />} />
                  <Route path="/investment-optimizer" element={<InvestmentOptimizerPage />} />
                  <Route path="/compliance" element={<ComplianceRiskRegisterPage />} />
                  <Route path="/soc-operations" element={<SocOperationsPage />} />
                  <Route path="/v17" element={<Navigate to="/platform" replace />} />
                  <Route path="*" element={<Navigate to="/dashboard" replace />} />
                </Routes>
              </main>
            </div>
          }
        />
      </Routes>
    </BrowserRouter>
  );
}
