import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { BarChart3, DollarSign, Play, Save, Sliders } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../lib/api';
import { ScanScopeSelector } from '../components/ScanScopeSelector';

function fmtMoney(v: number, currency = 'USD') {
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: currency || 'USD',
    maximumFractionDigits: 0,
  }).format(v || 0);
}

export function FinancialRiskPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const scanId = searchParams.get('scanId') || '';
  const [profile, setProfile] = useState<any>(null);
  const [assets, setAssets] = useState<any[]>([]);
  const [simResult, setSimResult] = useState<any>(null);
  const [selectedAssetId, setSelectedAssetId] = useState<string>('');
  const [simCount, setSimCount] = useState<number>(10000);
  const [seed, setSeed] = useState<number>(42);
  const [customProb, setCustomProb] = useState<string>('');
  const [running, setRunning] = useState(false);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const setScanId = (nextId: string) => {
    if (nextId) setSearchParams({ scanId: nextId });
    else setSearchParams({});
  };

  const init = async (activeScanId = scanId) => {
    try {
      setError(null);
      const [prof, assetList, sims] = await Promise.all([
        api.riskAnalyzer.getFinancialProfile(),
        api.riskAnalyzer.listAssets(activeScanId || undefined).catch(() => []),
        api.riskAnalyzer.listSimulations(5, activeScanId || undefined).catch(() => []),
      ]);
      setProfile(prof);
      setAssets(assetList);
      setSelectedAssetId(assetList.length > 0 ? assetList[0].id : '');
      if (sims.length > 0) {
        setSimResult(sims[0]);
      } else {
        const firstSim = await api.riskAnalyzer.runMonteCarlo({
          scan_id: activeScanId || undefined,
          simulation_count: 5000,
          random_seed: 42,
        });
        setSimResult(firstSim);
      }
    } catch (e: any) {
      setError(e?.message || 'Failed to initialize financial simulation engine');
    }
  };

  useEffect(() => {
    init(scanId);
  }, [scanId]);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!profile) return;
    setSaving(true);
    setNotice(null);
    try {
      const updated = await api.riskAnalyzer.updateFinancialProfile({
        currency: profile.currency,
        annual_revenue: Number(profile.annual_revenue),
        hourly_revenue: Number(profile.hourly_revenue),
        incident_response_hourly_cost: Number(profile.incident_response_hourly_cost),
        backup_recovery_hourly_cost: Number(profile.backup_recovery_hourly_cost),
        employee_count: Number(profile.employee_count),
        average_hourly_employee_cost: Number(profile.average_hourly_employee_cost),
        customer_count: Number(profile.customer_count),
        cost_per_record: Number(profile.cost_per_record),
      });
      setProfile(updated);
      setNotice('Financial assumptions saved.');
    } finally {
      setSaving(false);
    }
  };

  const handleRunSimulation = async () => {
    setRunning(true);
    setNotice(null);
    try {
      const payload: any = {
        scan_id: scanId || undefined,
        simulation_count: simCount,
        random_seed: seed,
      };
      if (selectedAssetId) payload.asset_id = selectedAssetId;
      if (customProb.trim() !== '') payload.custom_annual_probability = Number(customProb);
      const res = await api.riskAnalyzer.runMonteCarlo(payload);
      setSimResult(res);
    } finally {
      setRunning(false);
    }
  };

  const currency = simResult?.currency || profile?.currency || 'USD';

  return (
    <div className="page-content animate-fadeIn">
      <div className="flex items-center justify-between mb-6" style={{ flexWrap: 'wrap', gap: 16 }}>
        <div>
          <h1 style={{ fontSize: 28, fontWeight: 800 }}>Financial Impact & Monte Carlo Simulator</h1>
          <p className="text-secondary mt-1">
            Probabilistic loss modeling across 11 cyber incident cost factors with ALE and P10–P95 percentiles
          </p>
        </div>
        <button type="button" className="btn btn-primary" onClick={handleRunSimulation} disabled={running}>
          <Play size={15} />
          {running ? 'Running Simulation...' : `Run ${simCount.toLocaleString()} Iterations`}
        </button>
      </div>

      <ScanScopeSelector scanId={scanId} onChange={setScanId} />

      {notice && (
        <div className="card mb-4" style={{ padding: '12px 18px', borderColor: 'rgba(52,211,153,0.4)' }}>
          <span style={{ color: 'var(--accent-green)' }}>{notice}</span>
        </div>
      )}

      {error && (
        <div className="card mb-4" style={{ padding: 16, borderColor: 'rgba(255,69,58,0.4)' }}>
          <span className="text-critical">{error}</span>
        </div>
      )}

      {/* Simulation Controls + Profile Form */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.2fr', gap: 20, marginBottom: 24 }}>
        <div className="card">
          <div className="card-header">
            <div className="card-title">Simulation Parameters</div>
            <Sliders size={16} className="text-accent" />
          </div>
          <div className="form-group">
            <label className="form-label">Target Asset</label>
            <select className="form-select" value={selectedAssetId} onChange={e => setSelectedAssetId(e.target.value)}>
              {assets.length === 0 && <option value="">Default Organization Scope</option>}
              {assets.map(a => (
                <option key={a.id} value={a.id}>{a.name} ({a.criticality})</option>
              ))}
            </select>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
            <div className="form-group">
              <label className="form-label">Iterations (1k - 50k)</label>
              <input
                type="number"
                className="form-input"
                min={1000}
                max={50000}
                step={1000}
                value={simCount}
                onChange={e => setSimCount(Number(e.target.value))}
              />
            </div>
            <div className="form-group">
              <label className="form-label">Random Seed</label>
              <input
                type="number"
                className="form-input"
                value={seed}
                onChange={e => setSeed(Number(e.target.value))}
              />
            </div>
          </div>
          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label">Custom Annual Probability Override (0 - 1, optional)</label>
            <input
              type="text"
              className="form-input"
              placeholder="Auto-derived from contextual risk score"
              value={customProb}
              onChange={e => setCustomProb(e.target.value)}
            />
          </div>
        </div>

        {profile && (
          <form className="card" onSubmit={handleSaveProfile}>
            <div className="card-header">
              <div className="card-title">Organization Financial Assumptions</div>
              <button type="submit" className="btn btn-sm btn-outline" disabled={saving}>
                <Save size={13} />
                {saving ? 'Saving...' : 'Save Profile'}
              </button>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12 }}>
              <div className="form-group">
                <label className="form-label">Currency</label>
                <select
                  className="form-select"
                  value={profile.currency}
                  onChange={e => setProfile({ ...profile, currency: e.target.value })}
                >
                  <option value="USD">USD ($)</option>
                  <option value="INR">INR (₹)</option>
                  <option value="EUR">EUR (€)</option>
                  <option value="GBP">GBP (£)</option>
                </select>
              </div>
              <div className="form-group">
                <label className="form-label">Hourly Revenue</label>
                <input
                  type="number"
                  className="form-input"
                  value={profile.hourly_revenue}
                  onChange={e => setProfile({ ...profile, hourly_revenue: e.target.value })}
                />
              </div>
              <div className="form-group">
                <label className="form-label">IR Hourly Rate</label>
                <input
                  type="number"
                  className="form-input"
                  value={profile.incident_response_hourly_cost}
                  onChange={e => setProfile({ ...profile, incident_response_hourly_cost: e.target.value })}
                />
              </div>
              <div className="form-group">
                <label className="form-label">Recovery Rate / hr</label>
                <input
                  type="number"
                  className="form-input"
                  value={profile.backup_recovery_hourly_cost}
                  onChange={e => setProfile({ ...profile, backup_recovery_hourly_cost: e.target.value })}
                />
              </div>
              <div className="form-group">
                <label className="form-label">Cost / Record</label>
                <input
                  type="number"
                  className="form-input"
                  value={profile.cost_per_record}
                  onChange={e => setProfile({ ...profile, cost_per_record: e.target.value })}
                />
              </div>
              <div className="form-group">
                <label className="form-label">Customers</label>
                <input
                  type="number"
                  className="form-input"
                  value={profile.customer_count}
                  onChange={e => setProfile({ ...profile, customer_count: e.target.value })}
                />
              </div>
            </div>
          </form>
        )}
      </div>

      {simResult && (
        <>
          {/* Percentile & ALE Cards */}
          <div className="stat-grid">
            <div className="stat-card" style={{ '--card-accent': '#5c62ec' } as any}>
              <div className="stat-label">Expected Single Loss</div>
              <div className="stat-value" style={{ fontSize: 28 }}>{fmtMoney(simResult.expected_loss, currency)}</div>
              <div className="stat-sub">Median (P50): {fmtMoney(simResult.p50_loss, currency)}</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#ff9f0a' } as any}>
              <div className="stat-label">Annual Expected Loss (ALE)</div>
              <div className="stat-value" style={{ fontSize: 28 }}>{fmtMoney(simResult.annual_expected_loss, currency)}</div>
              <div className="stat-sub">{simResult.ale_explanation}</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#ff453a' } as any}>
              <div className="stat-label">Worst-Case Tail (P95)</div>
              <div className="stat-value" style={{ fontSize: 28 }}>{fmtMoney(simResult.p95_loss, currency)}</div>
              <div className="stat-sub">P90: {fmtMoney(simResult.p90_loss, currency)}</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#00d4ff' } as any}>
              <div className="stat-label">Estimated Downtime</div>
              <div className="stat-value" style={{ fontSize: 28 }}>{simResult.downtime_hours?.most_likely ?? 0}h</div>
              <div className="stat-sub">
                Range: {simResult.downtime_hours?.minimum}h – {simResult.downtime_hours?.maximum}h
              </div>
            </div>
          </div>

          {/* Loss Histogram */}
          <div className="card mb-6">
            <div className="card-header">
              <div className="card-title">Monte Carlo Loss Distribution Histogram ({simResult.simulation_count?.toLocaleString()} Runs)</div>
              <BarChart3 size={16} className="text-accent" />
            </div>
            <div style={{ width: '100%', height: 260 }}>
              <ResponsiveContainer>
                <BarChart data={simResult.histogram || []}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                  <XAxis dataKey="label" stroke="rgba(255,255,255,0.5)" fontSize={10} />
                  <YAxis stroke="rgba(255,255,255,0.5)" fontSize={11} />
                  <Tooltip contentStyle={{ background: '#0c0c1b', border: '1px solid rgba(99,102,241,0.3)', borderRadius: 8 }} />
                  <Bar dataKey="frequency" name="Simulations" fill="#00d4ff" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* 11-Factor Breakdown Table */}
          <div className="card">
            <div className="card-header">
              <div className="card-title">11-Factor Probabilistic Loss Decomposition</div>
              <DollarSign size={16} className="text-accent" />
            </div>
            <div className="table-container">
              <table>
                <thead>
                  <tr>
                    <th>Cost Factor</th>
                    <th>Distribution</th>
                    <th>Occurrence Prob.</th>
                    <th>Min</th>
                    <th>Most Likely</th>
                    <th>Max</th>
                    <th>Simulated Mean</th>
                    <th>Share %</th>
                  </tr>
                </thead>
                <tbody>
                  {(simResult.factors_summary || []).map((f: any) => (
                    <tr key={f.factor_type}>
                      <td style={{ fontWeight: 600 }}>{f.factor_type.replace(/_/g, ' ')}</td>
                      <td><span className="badge badge-blue">{f.distribution_type}</span></td>
                      <td className="text-mono">{Math.round((f.probability || 1) * 100)}%</td>
                      <td className="text-mono">{f.factor_type === 'DOWNTIME' ? `${f.minimum_value}h` : fmtMoney(f.minimum_value, currency)}</td>
                      <td className="text-mono">{f.factor_type === 'DOWNTIME' ? `${f.most_likely_value}h` : fmtMoney(f.most_likely_value, currency)}</td>
                      <td className="text-mono">{f.factor_type === 'DOWNTIME' ? `${f.maximum_value}h` : fmtMoney(f.maximum_value, currency)}</td>
                      <td className="text-mono" style={{ fontWeight: 700 }}>
                        {f.factor_type === 'DOWNTIME' ? `${f.expected_value}h` : fmtMoney(f.expected_value, currency)}
                      </td>
                      <td className="text-mono">{f.contribution_percentage}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
