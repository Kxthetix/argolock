import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { CheckCircle2, ClipboardList, Plus, ShieldCheck, XCircle } from 'lucide-react';
import { api } from '../lib/api';
import { ScanScopeSelector } from '../components/ScanScopeSelector';

export function ComplianceRiskRegisterPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const scanId = searchParams.get('scanId') || '';
  const [compliance, setCompliance] = useState<any>(null);
  const [register, setRegister] = useState<any[]>([]);
  const [selectedFwId, setSelectedFwId] = useState<string>('');
  const [showNewRisk, setShowNewRisk] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newAsset, setNewAsset] = useState('');
  const [newPlan, setNewPlan] = useState('');
  const [error, setError] = useState<string | null>(null);

  const setScanId = (nextId: string) => {
    if (nextId) setSearchParams({ scanId: nextId });
    else setSearchParams({});
  };

  const load = async (activeScanId = scanId) => {
    try {
      setError(null);
      const [comp, reg] = await Promise.all([
        api.riskAnalyzer.getComplianceOverview(activeScanId || undefined),
        api.riskAnalyzer.listRiskRegister(undefined, activeScanId || undefined),
      ]);
      setCompliance(comp);
      setRegister(reg);
      if (comp?.frameworks?.length && !selectedFwId) {
        setSelectedFwId(comp.frameworks[0].id);
      }
    } catch (e: any) {
      setError(e?.message || 'Failed to load compliance frameworks and risk register');
    }
  };

  useEffect(() => {
    load(scanId);
  }, [scanId]);

  const handleToggleControl = async (ctrl: any) => {
    await api.riskAnalyzer.toggleControl(ctrl.control_id, !ctrl.implemented);
    await load();
  };

  const handleStatusChange = async (itemId: string, status: string) => {
    await api.riskAnalyzer.updateRiskRegisterItem(itemId, { status });
    await load();
  };

  const handleCreateRisk = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    await api.riskAnalyzer.createRiskRegisterItem({
      title: newTitle.trim(),
      asset_name: newAsset.trim() || 'Enterprise Asset',
      mitigation_plan: newPlan.trim(),
    });
    setNewTitle('');
    setNewAsset('');
    setNewPlan('');
    setShowNewRisk(false);
    await load();
  };

  const selectedFw = (compliance?.frameworks || []).find((f: any) => f.id === selectedFwId) || compliance?.frameworks?.[0];

  return (
    <div className="page-content animate-fadeIn">
      <div className="flex items-center justify-between mb-6" style={{ flexWrap: 'wrap', gap: 16 }}>
        <div>
          <h1 style={{ fontSize: 28, fontWeight: 800 }}>Compliance Frameworks & Risk Register</h1>
          <p className="text-secondary mt-1">
            Automated control gap mapping from ArgoLock scan findings across ISO 27001, NIST CSF, SOC 2, PCI-DSS, CIS & GDPR
          </p>
        </div>
        <button type="button" className="btn btn-primary" onClick={() => setShowNewRisk(!showNewRisk)}>
          <Plus size={15} /> Log Risk Entry
        </button>
      </div>

      <ScanScopeSelector scanId={scanId} onChange={setScanId} />

      {error && (
        <div className="card mb-4" style={{ padding: 16, borderColor: 'rgba(255,69,58,0.4)' }}>
          <span className="text-critical">{error}</span>
        </div>
      )}

      {showNewRisk && (
        <form className="card mb-6" onSubmit={handleCreateRisk}>
          <div className="card-title mb-4">Add Risk Register Entry</div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1.2fr auto', gap: 12, alignItems: 'end' }}>
            <div>
              <label className="form-label">Risk Title</label>
              <input className="form-input" placeholder="e.g. Legacy TLS 1.1 Enabled" value={newTitle} onChange={e => setNewTitle(e.target.value)} />
            </div>
            <div>
              <label className="form-label">Asset</label>
              <input className="form-input" placeholder="api.example.com" value={newAsset} onChange={e => setNewAsset(e.target.value)} />
            </div>
            <div>
              <label className="form-label">Mitigation Plan</label>
              <input className="form-input" placeholder="Enforce TLS 1.3 baseline" value={newPlan} onChange={e => setNewPlan(e.target.value)} />
            </div>
            <button type="submit" className="btn btn-primary">Add</button>
          </div>
        </form>
      )}

      {compliance && (
        <>
          <div className="stat-grid">
            <div className="stat-card" style={{ '--card-accent': '#30d158' } as any}>
              <ShieldCheck size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.4 }} />
              <div className="stat-label">Overall Compliance</div>
              <div className="stat-value">{compliance.summary.overall_compliance_pct}%</div>
              <div className="stat-sub">
                {compliance.summary.implemented_controls_count} / {compliance.summary.total_controls} controls implemented
              </div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#ff453a' } as any}>
              <div className="stat-label">Open Control Gaps</div>
              <div className="stat-value">{compliance.summary.open_gaps_count}</div>
              <div className="stat-sub">{compliance.summary.critical_gaps_count} critical gaps detected</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#5c62ec' } as any}>
              <div className="stat-label">Active Frameworks</div>
              <div className="stat-value">{compliance.summary.frameworks_count}</div>
              <div className="stat-sub">{compliance.summary.findings_evaluated} VAPT findings evaluated</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#ff9f0a' } as any}>
              <ClipboardList size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.4 }} />
              <div className="stat-label">Risk Register Items</div>
              <div className="stat-value">{register.length}</div>
              <div className="stat-sub">{register.filter(r => r.status === 'OPEN').length} open items</div>
            </div>
          </div>

          {/* Framework Cards */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 14, marginBottom: 24 }}>
            {(compliance.frameworks || []).map((fw: any) => (
              <div
                key={fw.id}
                onClick={() => setSelectedFwId(fw.id)}
                className="card"
                style={{
                  padding: 18,
                  cursor: 'pointer',
                  borderColor: selectedFw?.id === fw.id ? 'var(--primary)' : undefined,
                }}
              >
                <div className="flex items-center justify-between mb-2">
                  <span className="badge badge-blue">{fw.code}</span>
                  <span className="text-mono" style={{ fontWeight: 800, fontSize: 16 }}>{fw.compliance_pct}%</span>
                </div>
                <div style={{ fontWeight: 700, fontSize: 14 }}>{fw.name}</div>
                <div className="text-muted" style={{ fontSize: 11, marginTop: 4 }}>
                  {fw.implemented_controls}/{fw.total_controls} compliant · {fw.gaps_count} gaps
                </div>
                <div className="progress-track mt-2">
                  <div className="progress-fill" style={{ width: `${fw.compliance_pct}%` }} />
                </div>
              </div>
            ))}
          </div>

          {/* Controls Table for Selected Framework */}
          {selectedFw && (
            <div className="card mb-6">
              <div className="card-header">
                <div className="card-title">{selectedFw.name} ({selectedFw.version}) Controls</div>
                <span className="text-secondary" style={{ fontSize: 12 }}>Click status button to toggle control state</span>
              </div>
              <div className="table-container">
                <table>
                  <thead>
                    <tr>
                      <th>Control ID</th>
                      <th>Requirement</th>
                      <th>Domain</th>
                      <th>Linked VAPT Findings</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(selectedFw.controls || []).map((c: any) => (
                      <tr key={c.control_id}>
                        <td className="text-mono" style={{ fontWeight: 600 }}>{c.control_id}</td>
                        <td>{c.title}</td>
                        <td className="text-secondary">{c.category}</td>
                        <td>
                          {c.linked_findings_count > 0 ? (
                            <span className="badge badge-high">{c.linked_findings_count} finding(s)</span>
                          ) : (
                            <span className="text-muted">None</span>
                          )}
                        </td>
                        <td>
                          <button
                            type="button"
                            className={`btn btn-sm ${c.implemented ? 'btn-outline' : 'btn-danger'}`}
                            onClick={() => handleToggleControl(c)}
                          >
                            {c.implemented ? <CheckCircle2 size={13} /> : <XCircle size={13} />}
                            {c.status}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Enterprise Risk Register */}
          <div className="card">
            <div className="card-header">
              <div className="card-title">Enterprise Risk Register</div>
            </div>
            <div className="table-container">
              <table>
                <thead>
                  <tr>
                    <th>Risk Title</th>
                    <th>Asset</th>
                    <th>Score</th>
                    <th>Owner</th>
                    <th>Mitigation Plan</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {register.map((r: any) => (
                    <tr key={r.id}>
                      <td style={{ fontWeight: 600 }}>{r.title}</td>
                      <td className="text-secondary">{r.asset_name}</td>
                      <td className="text-mono" style={{ fontWeight: 700 }}>{r.risk_score}</td>
                      <td>{r.owner}</td>
                      <td className="text-secondary" style={{ maxWidth: 320 }}>{r.mitigation_plan}</td>
                      <td>
                        <select
                          className="form-select"
                          style={{ padding: '6px 10px', fontSize: 12, width: 140 }}
                          value={r.status}
                          onChange={e => handleStatusChange(r.id, e.target.value)}
                        >
                          <option value="OPEN">OPEN</option>
                          <option value="MITIGATING">MITIGATING</option>
                          <option value="ACCEPTED">ACCEPTED</option>
                          <option value="CLOSED">CLOSED</option>
                        </select>
                      </td>
                    </tr>
                  ))}
                  {register.length === 0 && (
                    <tr>
                      <td colSpan={6} className="text-muted" style={{ textAlign: 'center', padding: 24 }}>
                        No risks logged yet. Sync ArgoLock scans or add a risk entry above.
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
