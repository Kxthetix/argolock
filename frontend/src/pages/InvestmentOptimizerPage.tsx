import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { DollarSign, Layers, Play, TrendingUp } from 'lucide-react';
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../lib/api';
import { ScanScopeSelector } from '../components/ScanScopeSelector';

function fmtMoney(v: number, currency = 'USD') {
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: currency || 'USD',
    maximumFractionDigits: 0,
  }).format(v || 0);
}

export function InvestmentOptimizerPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const scanId = searchParams.get('scanId') || '';
  const [budget, setBudget] = useState<number>(60000);
  const [algorithm, setAlgorithm] = useState<'KNAPSACK' | 'GREEDY'>('KNAPSACK');
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const setScanId = (nextId: string) => {
    if (nextId) setSearchParams({ scanId: nextId });
    else setSearchParams({});
  };

  const runOptimization = async (b = budget, algo = algorithm, activeScanId = scanId) => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.riskAnalyzer.runOptimization({
        scan_id: activeScanId || undefined,
        budget: b,
        algorithm: algo,
        horizon_years: 1,
      });
      setResult(data);
    } catch (e: any) {
      setError(e?.message || 'Failed to optimize portfolio');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    runOptimization(budget, algorithm, scanId);
  }, [scanId]);

  const currency = result?.currency || 'USD';
  const opt = result?.optimization;

  return (
    <div className="page-content animate-fadeIn">
      <div className="flex items-center justify-between mb-6" style={{ flexWrap: 'wrap', gap: 16 }}>
        <div>
          <h1 style={{ fontSize: 28, fontWeight: 800 }}>Security Investment Portfolio Optimizer</h1>
          <p className="text-secondary mt-1">
            0/1 Knapsack & Greedy ROI optimization with diminishing-returns budget curve and contextual priority scoring
          </p>
        </div>
        <div className="flex items-center gap-3">
          <input
            type="number"
            className="form-input"
            style={{ width: 150 }}
            value={budget}
            min={1000}
            step={5000}
            onChange={e => setBudget(Number(e.target.value))}
          />
          <select
            className="form-select"
            style={{ width: 170 }}
            value={algorithm}
            onChange={e => setAlgorithm(e.target.value as 'KNAPSACK' | 'GREEDY')}
          >
            <option value="KNAPSACK">0/1 Knapsack DP</option>
            <option value="GREEDY">Greedy ROI Density</option>
          </select>
          <button type="button" className="btn btn-primary" onClick={() => runOptimization(budget, algorithm, scanId)} disabled={loading}>
            <Play size={15} /> {loading ? 'Optimizing...' : 'Optimize Portfolio'}
          </button>
        </div>
      </div>

      <ScanScopeSelector scanId={scanId} onChange={setScanId} />

      {error && (
        <div className="card mb-4" style={{ padding: 16, borderColor: 'rgba(255,69,58,0.4)' }}>
          <span className="text-critical">{error}</span>
        </div>
      )}

      {opt && (
        <>
          <div className="stat-grid">
            <div className="stat-card" style={{ '--card-accent': '#5c62ec' } as any}>
              <div className="stat-label">Selected Spend</div>
              <div className="stat-value" style={{ fontSize: 28 }}>{fmtMoney(opt.total_cost, currency)}</div>
              <div className="stat-sub">of {fmtMoney(result.budget, currency)} budget ({opt.selected_actions?.length || 0} actions)</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#30d158' } as any}>
              <div className="stat-label">Expected Loss Reduction</div>
              <div className="stat-value" style={{ fontSize: 28 }}>{fmtMoney(opt.expected_loss_reduction, currency)}</div>
              <div className="stat-sub">Residual Loss: {fmtMoney(opt.expected_loss_after, currency)}</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#00d4ff' } as any}>
              <div className="stat-label">Portfolio ROI</div>
              <div className="stat-value">{opt.roi}%</div>
              <div className="stat-sub">Loss Reduction / Unit Cost: {opt.risk_reduction_per_unit_cost}x</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#ff9f0a' } as any}>
              <div className="stat-label">Attack Paths Disrupted</div>
              <div className="stat-value">{opt.critical_paths_reduced}</div>
              <div className="stat-sub">
                {result.diminishing_returns_inflection_budget
                  ? `Inflection at ${fmtMoney(result.diminishing_returns_inflection_budget, currency)}`
                  : 'Linear marginal efficiency'}
              </div>
            </div>
          </div>

          {/* Strategy Alternatives */}
          <div className="card mb-6">
            <div className="card-header">
              <div className="card-title">Strategic Portfolio Alternatives</div>
              <Layers size={16} className="text-accent" />
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 16 }}>
              {(result.strategies || []).map((st: any) => (
                <div key={st.strategy_key} style={{ padding: 16, background: 'var(--bg-surface)', borderRadius: 10, border: '1px solid var(--border)' }}>
                  <div style={{ fontWeight: 700, marginBottom: 4 }}>{st.strategy_name}</div>
                  <p className="text-secondary" style={{ fontSize: 12, marginBottom: 12 }}>{st.description}</p>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
                    <span className="text-muted">Cost:</span>
                    <span className="text-mono">{fmtMoney(st.total_cost, currency)}</span>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
                    <span className="text-muted">Loss Reduction:</span>
                    <span className="text-mono" style={{ color: 'var(--accent-green)' }}>{fmtMoney(st.expected_loss_reduction, currency)}</span>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12 }}>
                    <span className="text-muted">ROI / Actions:</span>
                    <span className="text-mono">{st.roi}% ({st.actions_count})</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Budget Curve */}
          <div className="card mb-6">
            <div className="card-header">
              <div className="card-title">Budget vs Risk Reduction (Diminishing Returns Curve)</div>
              <TrendingUp size={16} className="text-accent" />
            </div>
            <div style={{ width: '100%', height: 240 }}>
              <ResponsiveContainer>
                <LineChart data={result.budget_curve || []}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                  <XAxis dataKey="budget" stroke="rgba(255,255,255,0.5)" fontSize={11} />
                  <YAxis stroke="rgba(255,255,255,0.5)" fontSize={11} />
                  <Tooltip contentStyle={{ background: '#0c0c1b', border: '1px solid rgba(99,102,241,0.3)', borderRadius: 8 }} />
                  <Line type="monotone" dataKey="expected_loss_reduction" name="Loss Reduction" stroke="#30d158" strokeWidth={2.5} dot={{ r: 4 }} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Selected Portfolio + Prioritized Remediation Table */}
          <div className="card">
            <div className="card-header">
              <div className="card-title">Prioritized Remediation Actions</div>
              <DollarSign size={16} className="text-accent" />
            </div>
            <div className="table-container">
              <table>
                <thead>
                  <tr>
                    <th>Action / Finding</th>
                    <th>Type</th>
                    <th>Priority</th>
                    <th>Est. Cost</th>
                    <th>Loss Reduction</th>
                    <th>ROI</th>
                    <th>Selected</th>
                  </tr>
                </thead>
                <tbody>
                  {(opt.selected_actions || []).map((a: any) => (
                    <tr key={a.action_id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{a.title}</div>
                        <div className="text-muted" style={{ fontSize: 11 }}>{(a.justifications || [])[0] || ''}</div>
                      </td>
                      <td><span className="badge badge-blue">{a.remediation_type}</span></td>
                      <td className="text-mono">{a.priority_score}</td>
                      <td className="text-mono">{fmtMoney(a.cost, currency)}</td>
                      <td className="text-mono" style={{ color: 'var(--accent-green)' }}>{fmtMoney(a.expected_loss_reduction, currency)}</td>
                      <td className="text-mono">{a.roi}%</td>
                      <td><span className="badge badge-low">OPTIMAL</span></td>
                    </tr>
                  ))}
                  {(!opt.selected_actions || opt.selected_actions.length === 0) && (
                    <tr>
                      <td colSpan={7} className="text-muted" style={{ textAlign: 'center', padding: 24 }}>
                        Increase budget to select remediation actions.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
