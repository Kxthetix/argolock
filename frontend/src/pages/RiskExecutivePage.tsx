import React, { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  DollarSign,
  GitBranch,
  RefreshCw,
  Shield,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../lib/api';
import { ScanScopeSelector } from '../components/ScanScopeSelector';

const DIST_COLORS: Record<string, string> = {
  CRITICAL: '#ff453a',
  VERY_HIGH: '#ff6b35',
  HIGH: '#ff9f0a',
  MEDIUM: '#ffd60a',
  LOW: '#30d158',
};

function fmtCurrency(val: number, currency = 'USD') {
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: currency || 'USD',
    maximumFractionDigits: 0,
  }).format(val || 0);
}

export function RiskExecutivePage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const scanId = searchParams.get('scanId') || '';
  const [overview, setOverview] = useState<any>(null);
  const [selectedAssessment, setSelectedAssessment] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [syncNotice, setSyncNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const setScanId = (nextId: string) => {
    setSelectedAssessment(null);
    if (nextId) setSearchParams({ scanId: nextId });
    else setSearchParams({});
  };

  const loadData = async (activeScanId = scanId) => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.riskAnalyzer.getExecutiveOverview(activeScanId || undefined);
      setOverview(data);
      setSelectedAssessment(data?.top_assessments?.[0] || null);
    } catch (e: any) {
      setError(e?.message || 'Failed to load Executive Risk overview');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData(scanId);
  }, [scanId]);

  const handleSync = async () => {
    try {
      setSyncing(true);
      const res = await api.riskAnalyzer.syncAll(scanId || undefined);
      setSyncNotice(
        `Synced ${res.scans_processed} scan(s), ${res.findings_processed} finding(s), ${res.risk_assessments_updated} risk score(s).`
      );
      await loadData(scanId);
    } catch (e: any) {
      setError(e?.message || 'Synchronization failed');
    } finally {
      setSyncing(false);
    }
  };

  const currency = overview?.currency || 'USD';
  const distData = overview
    ? Object.entries(overview.risk_distribution || {})
        .filter(([, v]) => Number(v) > 0)
        .map(([k, v]) => ({ name: k.replace('_', ' '), value: Number(v), color: DIST_COLORS[k] || '#5c62ec' }))
    : [];

  return (
    <div className="page-content animate-fadeIn">
      {/* Header */}
      <div className="flex items-center justify-between mb-6" style={{ flexWrap: 'wrap', gap: 16 }}>
        <div>
          <div className="flex items-center gap-2">
            <h1 style={{ fontSize: 28, fontWeight: 800 }}>Executive Risk & Financial Intelligence</h1>
            <span className="badge badge-blue">AI-Risk Analyzer</span>
            {overview?.mode === 'client_live_sync' && (
              <span className="badge badge-info">Live Scan Compute</span>
            )}
          </div>
          <p className="text-secondary mt-1">
            7-factor contextual cyber risk quantification, Monte Carlo ALE exposure, and live VAPT telemetry
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            className="btn btn-outline"
            onClick={handleSync}
            disabled={syncing}
          >
            <RefreshCw size={15} className={syncing ? 'animate-spin' : ''} />
            {syncing ? 'Syncing Scans...' : 'Sync ArgoLock Scans'}
          </button>
          <Link to={scanId ? `/financial-risk?scanId=${encodeURIComponent(scanId)}` : '/financial-risk'} className="btn btn-primary">
            <DollarSign size={15} />
            Monte Carlo Lab
          </Link>
        </div>
      </div>

      <ScanScopeSelector scanId={scanId} onChange={setScanId} />

      {overview?.scan_output_telemetry && (
        (overview.scan_output_telemetry.openPorts?.length > 0 ||
          overview.scan_output_telemetry.subdomains?.length > 0 ||
          overview.scan_output_telemetry.liveEndpoints?.length > 0 ||
          overview.scan_output_telemetry.technologies?.length > 0) && (
          <div className="card mb-4" style={{ padding: '14px 18px' }}>
            <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 8, color: 'var(--accent-cyan)' }}>
              Ingested Scan Tool Telemetry
            </div>
            <div className="flex items-center gap-3" style={{ flexWrap: 'wrap', fontSize: 12 }}>
              <span className="badge badge-blue">{overview.scan_output_telemetry.openPorts.length} Open Port(s)</span>
              <span className="badge badge-blue">{overview.scan_output_telemetry.subdomains.length} Subdomain(s)</span>
              <span className="badge badge-blue">{overview.scan_output_telemetry.liveEndpoints.length} Live Endpoint(s)</span>
              <span className="badge badge-blue">{overview.scan_output_telemetry.technologies.length} Technologies</span>
            </div>
          </div>
        )
      )}

      {syncNotice && (
        <div
          className="card mb-4"
          style={{ padding: '12px 18px', borderColor: 'rgba(52, 211, 153, 0.35)', background: 'rgba(52, 211, 153, 0.08)' }}
        >
          <span style={{ color: 'var(--accent-green)', fontWeight: 600 }}>{syncNotice}</span>
        </div>
      )}

      {error && (
        <div className="card mb-4" style={{ padding: 16, borderColor: 'rgba(255, 69, 58, 0.4)' }}>
          <span className="text-critical">{error}</span>
        </div>
      )}

      {loading && !overview ? (
        <div className="stat-grid">
          {[1, 2, 3, 4].map(i => (
            <div key={i} className="skeleton" style={{ height: 120 }} />
          ))}
        </div>
      ) : overview ? (
        <>
          {/* KPI Grid */}
          <div className="stat-grid">
            <div className="stat-card" style={{ '--card-accent': '#5c62ec' } as any}>
              <ShieldAlert size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.45 }} />
              <div className="stat-label">Cyber Risk Score</div>
              <div className="stat-value">{overview.overall_risk_score}</div>
              <div className="stat-sub">
                Level: <strong style={{ color: DIST_COLORS[overview.risk_level] || 'var(--text-primary)' }}>{overview.risk_level}</strong> ({overview.total_assessments} scored)
              </div>
            </div>

            <div className="stat-card" style={{ '--card-accent': '#ff9f0a' } as any}>
              <DollarSign size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.45 }} />
              <div className="stat-label">Expected Annual Loss (ALE)</div>
              <div className="stat-value" style={{ fontSize: 28 }}>{fmtCurrency(overview.financial?.annual_expected_loss, currency)}</div>
              <div className="stat-sub">
                Prob: {Math.round((overview.financial?.annual_probability || 0) * 100)}% / yr ({overview.financial?.frequency_band})
              </div>
            </div>

            <div className="stat-card" style={{ '--card-accent': '#ff453a' } as any}>
              <AlertTriangle size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.45 }} />
              <div className="stat-label">P90 Tail Loss Exposure</div>
              <div className="stat-value" style={{ fontSize: 28 }}>{fmtCurrency(overview.financial?.p90_loss, currency)}</div>
              <div className="stat-sub">
                Expected Single Loss: {fmtCurrency(overview.financial?.expected_single_loss, currency)}
              </div>
            </div>

            <div className="stat-card" style={{ '--card-accent': '#00d4ff' } as any}>
              <GitBranch size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.45 }} />
              <div className="stat-label">Critical Attack Paths</div>
              <div className="stat-value">{overview.attack_paths?.critical_paths ?? 0}</div>
              <div className="stat-sub">
                {overview.attack_paths?.total_paths ?? 0} total paths · {overview.attack_paths?.chokepoint_count ?? 0} chokepoints
              </div>
            </div>
          </div>

          {/* Charts Row */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 20, marginBottom: 24 }}>
            {/* Risk Drivers */}
            <div className="card">
              <div className="card-header">
                <div className="card-title">Weighted Risk Factor Contributions</div>
                <Activity size={16} className="text-accent" />
              </div>
              <div style={{ width: '100%', height: 250 }}>
                <ResponsiveContainer>
                  <BarChart data={overview.risk_drivers || []} layout="vertical" margin={{ left: 20, right: 20 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                    <XAxis type="number" stroke="rgba(255,255,255,0.45)" fontSize={11} />
                    <YAxis dataKey="driver" type="category" width={125} stroke="rgba(255,255,255,0.65)" fontSize={11} />
                    <Tooltip
                      contentStyle={{ background: '#0c0c1b', border: '1px solid rgba(99,102,241,0.3)', borderRadius: 8 }}
                    />
                    <Bar dataKey="contribution" fill="#5c62ec" radius={[0, 6, 6, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Risk Distribution */}
            <div className="card">
              <div className="card-header">
                <div className="card-title">Finding Risk Severity Distribution</div>
                <Shield size={16} className="text-accent" />
              </div>
              {distData.length > 0 ? (
                <div style={{ width: '100%', height: 250 }}>
                  <ResponsiveContainer>
                    <PieChart>
                      <Pie data={distData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={85} paddingAngle={4}>
                        {distData.map((entry, idx) => (
                          <Cell key={idx} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={{ background: '#0c0c1b', border: '1px solid rgba(99,102,241,0.3)', borderRadius: 8 }} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="text-muted" style={{ padding: 60, textAlign: 'center' }}>
                  Run a scan or click "Sync ArgoLock Scans" to populate risk distribution.
                </div>
              )}
            </div>
          </div>

          {/* Scan Risk Trend */}
          {overview.trend_points?.length > 0 && (
            <div className="card mb-6">
              <div className="card-header">
                <div className="card-title">Scan-Driven Cyber & Financial Risk Trend</div>
                <TrendingUp size={16} className="text-accent" />
              </div>
              <div style={{ width: '100%', height: 220 }}>
                <ResponsiveContainer>
                  <AreaChart data={overview.trend_points}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                    <XAxis dataKey="label" stroke="rgba(255,255,255,0.45)" fontSize={11} />
                    <YAxis stroke="rgba(255,255,255,0.45)" fontSize={11} domain={[0, 100]} />
                    <Tooltip contentStyle={{ background: '#0c0c1b', border: '1px solid rgba(99,102,241,0.3)', borderRadius: 8 }} />
                    <Area type="monotone" dataKey="cyber_risk" name="Cyber Risk" stroke="#00d4ff" fill="rgba(0, 212, 255, 0.15)" />
                    <Area type="monotone" dataKey="financial_risk" name="Financial Risk Index" stroke="#9f7aea" fill="rgba(159, 122, 234, 0.12)" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {/* Quick Navigation Links + Top Contextual Assessments */}
          <div style={{ display: 'grid', gridTemplateColumns: '1.4fr 1fr', gap: 20 }}>
            <div className="card">
              <div className="card-header">
                <div className="card-title">Top Contextual Risk Assessments</div>
                <Link to="/investment-optimizer" className="btn btn-sm btn-outline">
                  Optimize Budget <ArrowUpRight size={13} />
                </Link>
              </div>
              <div className="table-container">
                <table>
                  <thead>
                    <tr>
                      <th>Finding</th>
                      <th>Asset</th>
                      <th>Score</th>
                      <th>Level</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(overview.top_assessments || []).map((a: any) => (
                      <tr
                        key={a.id}
                        onClick={() => setSelectedAssessment(a)}
                        style={{ cursor: 'pointer', background: selectedAssessment?.id === a.id ? 'var(--bg-hover)' : undefined }}
                      >
                        <td style={{ fontWeight: 600 }}>{a.finding_title}</td>
                        <td className="text-secondary">{a.asset_name}</td>
                        <td className="text-mono" style={{ fontWeight: 700 }}>{a.final_risk_score}</td>
                        <td>
                          <span className={`badge badge-${String(a.risk_level || 'medium').toLowerCase() === 'very_high' ? 'high' : String(a.risk_level || 'medium').toLowerCase()}`}>
                            {a.risk_level}
                          </span>
                        </td>
                      </tr>
                    ))}
                    {(!overview.top_assessments || overview.top_assessments.length === 0) && (
                      <tr>
                        <td colSpan={4} className="text-muted" style={{ textAlign: 'center', padding: 24 }}>
                          No findings assessed yet.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Selected Assessment Explainability */}
            <div className="card">
              <div className="card-header">
                <div className="card-title">Risk Explainability & Factor Audit</div>
              </div>
              {selectedAssessment ? (
                <div>
                  <div style={{ fontWeight: 700, fontSize: 15, marginBottom: 8 }}>{selectedAssessment.finding_title}</div>
                  <div className="text-secondary" style={{ fontSize: 12, marginBottom: 14 }}>
                    Model v{selectedAssessment.risk_model_version} · Method: {selectedAssessment.risk_method}
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 16 }}>
                    {(selectedAssessment.factors_snapshot || []).map((f: any) => (
                      <div key={f.name} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, padding: '6px 10px', background: 'var(--bg-surface)', borderRadius: 6 }}>
                        <span>{f.name} <span className="text-muted">({f.raw_value})</span></span>
                        <span className="text-mono">+{f.contribution} ({Math.round(f.weight * 100)}%)</span>
                      </div>
                    ))}
                  </div>
                  <div className="form-label">Analytical Rationales</div>
                  <ul style={{ paddingLeft: 18, color: 'var(--text-secondary)', fontSize: 12, display: 'flex', flexDirection: 'column', gap: 6 }}>
                    {(selectedAssessment.explanation || []).map((ex: string, i: number) => (
                      <li key={i}>{ex}</li>
                    ))}
                  </ul>
                </div>
              ) : (
                <div className="text-muted" style={{ padding: 30, textAlign: 'center' }}>
                  Select a risk assessment row to inspect factor weights and explainability.
                </div>
              )}
            </div>
          </div>
        </>
      ) : null}
    </div>
  );
}
