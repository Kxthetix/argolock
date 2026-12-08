import React, { useEffect, useState } from 'react';
import { Activity, Check, Play, ShieldAlert, X, Zap } from 'lucide-react';
import { api } from '../lib/api';

export function SocOperationsPage() {
  const [soc, setSoc] = useState<any>(null);
  const [targetInput, setTargetInput] = useState('app.argolock.local');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      setError(null);
      const data = await api.riskAnalyzer.getSocOverview();
      setSoc(data);
    } catch (e: any) {
      setError(e?.message || 'Failed to load SOC operations telemetry');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleTriage = async (incidentId: string, decision: string) => {
    setBusy(true);
    try {
      await api.riskAnalyzer.triageIncident(incidentId, decision, `Triaged as ${decision} from SOC Console`);
      await load();
    } finally {
      setBusy(false);
    }
  };

  const handleExecutePlaybook = async (playbookId: string) => {
    setBusy(true);
    try {
      const topInc = soc?.incidents?.[0];
      await api.riskAnalyzer.executePlaybook(playbookId, topInc?.asset_name || targetInput, topInc?.id);
      await load();
    } finally {
      setBusy(false);
    }
  };

  const handleApproval = async (approvalId: string, approved: boolean) => {
    setBusy(true);
    try {
      await api.riskAnalyzer.decideApproval(approvalId, approved);
      await load();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page-content animate-fadeIn">
      <div className="flex items-center justify-between mb-6" style={{ flexWrap: 'wrap', gap: 16 }}>
        <div>
          <h1 style={{ fontSize: 28, fontWeight: 800 }}>SOC Operations & SOAR Playbooks</h1>
          <p className="text-secondary mt-1">
            Automated incident correlation from critical VAPT findings, triage workflows, and approval-gated response playbooks
          </p>
        </div>
        <div className="flex items-center gap-2">
          <input
            className="form-input"
            style={{ width: 220 }}
            value={targetInput}
            onChange={e => setTargetInput(e.target.value)}
            placeholder="Target host/asset"
          />
        </div>
      </div>

      {error && (
        <div className="card mb-4" style={{ padding: 16, borderColor: 'rgba(255,69,58,0.4)' }}>
          <span className="text-critical">{error}</span>
        </div>
      )}

      {soc && (
        <>
          <div className="stat-grid">
            <div className="stat-card" style={{ '--card-accent': '#ff453a' } as any}>
              <ShieldAlert size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.4 }} />
              <div className="stat-label">Open Incidents</div>
              <div className="stat-value">{soc.dashboard.open_incidents}</div>
              <div className="stat-sub">{soc.dashboard.contained_incidents} contained / resolved</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#00d4ff' } as any}>
              <Activity size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.4 }} />
              <div className="stat-label">MTTD / MTTR</div>
              <div className="stat-value" style={{ fontSize: 28 }}>{soc.metrics.mttd_minutes}m / {soc.metrics.mttr_minutes}m</div>
              <div className="stat-sub">MTTC: {soc.metrics.mttc_minutes} min</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#5c62ec' } as any}>
              <Zap size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.4 }} />
              <div className="stat-label">SOAR Executions</div>
              <div className="stat-value">{soc.dashboard.recent_executions_count}</div>
              <div className="stat-sub">{soc.metrics.playbook_success_rate_pct}% success rate</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#ff9f0a' } as any}>
              <div className="stat-label">Pending Approvals</div>
              <div className="stat-value">{soc.dashboard.pending_approvals}</div>
              <div className="stat-sub">Exposure: ${Number(soc.dashboard.financial_exposure || 0).toLocaleString()}</div>
            </div>
          </div>

          {/* Pending Approvals Banner */}
          {(soc.approvals || []).filter((a: any) => a.status === 'PENDING').length > 0 && (
            <div className="card mb-6" style={{ borderColor: 'rgba(255, 159, 10, 0.4)' }}>
              <div className="card-header">
                <div className="card-title">High-Risk SOAR Step Approvals Required</div>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {soc.approvals
                  .filter((a: any) => a.status === 'PENDING')
                  .map((a: any) => (
                    <div
                      key={a.id}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        padding: 12,
                        background: 'var(--bg-surface)',
                        borderRadius: 8,
                      }}
                    >
                      <div>
                        <div style={{ fontWeight: 700 }}>{a.playbook_name} — {a.step_name}</div>
                        <div className="text-secondary" style={{ fontSize: 12 }}>Target: {a.target} · Action: {a.action_type}</div>
                      </div>
                      <div className="flex items-center gap-2">
                        <button type="button" className="btn btn-sm btn-primary" disabled={busy} onClick={() => handleApproval(a.id, true)}>
                          <Check size={13} /> Approve
                        </button>
                        <button type="button" className="btn btn-sm btn-danger" disabled={busy} onClick={() => handleApproval(a.id, false)}>
                          <X size={13} /> Reject
                        </button>
                      </div>
                    </div>
                  ))}
              </div>
            </div>
          )}

          {/* Correlated Incidents Table */}
          <div className="card mb-6">
            <div className="card-header">
              <div className="card-title">Correlated Security Incidents</div>
            </div>
            <div className="table-container">
              <table>
                <thead>
                  <tr>
                    <th>Incident</th>
                    <th>Asset</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Exposure</th>
                    <th>Triage Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {(soc.incidents || []).map((inc: any) => (
                    <tr key={inc.id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{inc.incident_number}: {inc.title}</div>
                        <div className="text-muted" style={{ fontSize: 11 }}>{inc.source}</div>
                      </td>
                      <td className="text-secondary">{inc.asset_name}</td>
                      <td>
                        <span className={`badge badge-${String(inc.severity || 'high').toLowerCase()}`}>{inc.severity}</span>
                      </td>
                      <td><span className="badge badge-blue">{inc.status}</span></td>
                      <td className="text-mono">${Number(inc.financial_exposure || 0).toLocaleString()}</td>
                      <td>
                        <div className="flex items-center gap-2">
                          <button type="button" className="btn btn-sm btn-outline" disabled={busy} onClick={() => handleTriage(inc.id, 'CONFIRMED')}>
                            Confirm
                          </button>
                          <button type="button" className="btn btn-sm btn-primary" disabled={busy} onClick={() => handleTriage(inc.id, 'CONTAINED')}>
                            Contain
                          </button>
                          <button type="button" className="btn btn-sm btn-outline" disabled={busy} onClick={() => handleTriage(inc.id, 'RESOLVED')}>
                            Resolve
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {(!soc.incidents || soc.incidents.length === 0) && (
                    <tr>
                      <td colSpan={6} className="text-muted" style={{ textAlign: 'center', padding: 24 }}>
                        No correlated high/critical incidents yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Playbooks & Recent Executions */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 20 }}>
            <div className="card">
              <div className="card-header">
                <div className="card-title">SOAR Playbook Library</div>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                {(soc.playbooks || []).map((pb: any) => (
                  <div key={pb.id} style={{ padding: 14, background: 'var(--bg-surface)', borderRadius: 10, border: '1px solid var(--border)' }}>
                    <div className="flex items-center justify-between mb-2">
                      <span className="badge badge-blue">{pb.category}</span>
                      <span className="text-mono text-low" style={{ fontSize: 11 }}>-{pb.estimated_risk_reduction_pct}% Risk</span>
                    </div>
                    <div style={{ fontWeight: 700, marginBottom: 4 }}>{pb.name}</div>
                    <p className="text-secondary" style={{ fontSize: 12, marginBottom: 10 }}>{pb.description}</p>
                    <button type="button" className="btn btn-sm btn-primary" disabled={busy} onClick={() => handleExecutePlaybook(pb.id)}>
                      <Play size={13} /> Run Playbook ({pb.steps.length} steps)
                    </button>
                  </div>
                ))}
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <div className="card-title">Recent Execution Traces</div>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                {(soc.executions || []).map((ex: any) => (
                  <div key={ex.id} style={{ padding: 14, background: 'var(--bg-surface)', borderRadius: 10, border: '1px solid var(--border)' }}>
                    <div className="flex items-center justify-between mb-2">
                      <span style={{ fontWeight: 700, fontSize: 13 }}>{ex.playbook_name}</span>
                      <span className={`badge ${ex.status === 'COMPLETED' ? 'badge-low' : ex.status === 'AWAITING_APPROVAL' ? 'badge-high' : 'badge-critical'}`}>
                        {ex.status}
                      </span>
                    </div>
                    <div className="text-muted" style={{ fontSize: 11, marginBottom: 8 }}>Target: {ex.target}</div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                      {(ex.steps || []).map((s: any) => (
                        <div key={s.step_number} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11 }}>
                          <span>#{s.step_number} {s.name}</span>
                          <span className="text-mono">{s.status}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
                {(!soc.executions || soc.executions.length === 0) && (
                  <div className="text-muted" style={{ textAlign: 'center', padding: 24 }}>
                    Execute a playbook to inspect step-by-step SOAR trace output.
                  </div>
                )}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
