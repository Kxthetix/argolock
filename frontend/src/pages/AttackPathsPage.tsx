import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ArrowRight, Crosshair, GitBranch, Network, Plus, RefreshCw, ShieldAlert } from 'lucide-react';
import { api } from '../lib/api';
import { ScanScopeSelector } from '../components/ScanScopeSelector';

export function AttackPathsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const scanId = searchParams.get('scanId') || '';
  const [data, setData] = useState<any>(null);
  const [assets, setAssets] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showAssetForm, setShowAssetForm] = useState(false);
  const [newAssetName, setNewAssetName] = useState('');
  const [newAssetHost, setNewAssetHost] = useState('');
  const [newAssetCrit, setNewAssetCrit] = useState('HIGH');

  const setScanId = (nextId: string) => {
    if (nextId) setSearchParams({ scanId: nextId });
    else setSearchParams({});
  };

  const load = async (activeScanId = scanId) => {
    try {
      setLoading(true);
      setError(null);
      const [ap, assetList] = await Promise.all([
        api.riskAnalyzer.getAttackPaths(activeScanId || undefined),
        api.riskAnalyzer.listAssets(activeScanId || undefined).catch(() => []),
      ]);
      setData(ap);
      setAssets(assetList);
    } catch (e: any) {
      setError(e?.message || 'Failed to compute attack paths');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load(scanId);
  }, [scanId]);

  const handleCreateAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newAssetName.trim() || !newAssetHost.trim()) return;
    await api.riskAnalyzer.createAsset({
      name: newAssetName.trim(),
      hostname_or_url: newAssetHost.trim(),
      criticality: newAssetCrit,
      internet_exposed: true,
    });
    setNewAssetName('');
    setNewAssetHost('');
    setShowAssetForm(false);
    await load();
  };

  return (
    <div className="page-content animate-fadeIn">
      <div className="flex items-center justify-between mb-6" style={{ flexWrap: 'wrap', gap: 16 }}>
        <div>
          <h1 style={{ fontSize: 28, fontWeight: 800 }}>Attack Graphs, Chokepoints & Threat Scenarios</h1>
          <p className="text-secondary mt-1">
            Multi-hop adversary path discovery from external entry points to crown-jewel business services
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button type="button" className="btn btn-outline" onClick={() => setShowAssetForm(!showAssetForm)}>
            <Plus size={15} /> Add Asset
          </button>
          <button type="button" className="btn btn-primary" onClick={() => load(scanId)}>
            <RefreshCw size={15} className={loading ? 'animate-spin' : ''} /> Recompute Graph
          </button>
        </div>
      </div>

      <ScanScopeSelector scanId={scanId} onChange={setScanId} />

      {error && (
        <div className="card mb-4" style={{ padding: 16, borderColor: 'rgba(255,69,58,0.4)' }}>
          <span className="text-critical">{error}</span>
        </div>
      )}

      {showAssetForm && (
        <form className="card mb-6" onSubmit={handleCreateAsset}>
          <div className="card-title mb-4">Register Crown-Jewel or Perimeter Asset</div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 180px auto', gap: 12, alignItems: 'end' }}>
            <div>
              <label className="form-label">Asset Name</label>
              <input className="form-input" placeholder="e.g. Core Billing DB" value={newAssetName} onChange={e => setNewAssetName(e.target.value)} />
            </div>
            <div>
              <label className="form-label">Host / URL</label>
              <input className="form-input" placeholder="e.g. billing-db.internal" value={newAssetHost} onChange={e => setNewAssetHost(e.target.value)} />
            </div>
            <div>
              <label className="form-label">Criticality</label>
              <select className="form-select" value={newAssetCrit} onChange={e => setNewAssetCrit(e.target.value)}>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
            </div>
            <button type="submit" className="btn btn-primary">Save Asset</button>
          </div>
        </form>
      )}

      {data && (
        <>
          <div className="stat-grid">
            <div className="stat-card" style={{ '--card-accent': '#5c62ec' } as any}>
              <Network size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.4 }} />
              <div className="stat-label">Graph Topology</div>
              <div className="stat-value">{data.summary.total_nodes}</div>
              <div className="stat-sub">{data.summary.total_edges} directional edges</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#ff453a' } as any}>
              <GitBranch size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.4 }} />
              <div className="stat-label">Critical Paths</div>
              <div className="stat-value">{data.summary.critical_paths}</div>
              <div className="stat-sub">of {data.summary.total_paths} viable attack paths</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#ff9f0a' } as any}>
              <Crosshair size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.4 }} />
              <div className="stat-label">Chokepoint Nodes</div>
              <div className="stat-value">{data.summary.chokepoint_count}</div>
              <div className="stat-sub">High-leverage disruption targets</div>
            </div>
            <div className="stat-card" style={{ '--card-accent': '#30d158' } as any}>
              <ShieldAlert size={20} className="text-muted" style={{ position: 'absolute', top: 22, right: 22, opacity: 0.4 }} />
              <div className="stat-label">Managed Assets</div>
              <div className="stat-value">{assets.length}</div>
              <div className="stat-sub">{data.summary.blocked_paths} blocked paths</div>
            </div>
          </div>

          {/* Discovered Attack Paths + Chokepoints */}
          <div style={{ display: 'grid', gridTemplateColumns: '1.35fr 1fr', gap: 20, marginBottom: 24 }}>
            <div className="card">
              <div className="card-header">
                <div className="card-title">Discovered Multi-Hop Attack Paths</div>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                {(data.paths || []).slice(0, 12).map((p: any) => (
                  <div
                    key={p.id}
                    style={{
                      padding: 14,
                      background: 'var(--bg-surface)',
                      border: '1px solid var(--border)',
                      borderRadius: 10,
                    }}
                  >
                    <div className="flex items-center justify-between mb-2">
                      <div className="flex items-center gap-2">
                        <span className={`badge ${p.path_score >= 70 ? 'badge-critical' : p.path_score >= 45 ? 'badge-high' : 'badge-medium'}`}>
                          Score {p.path_score}
                        </span>
                        <span className="badge badge-blue">{p.status}</span>
                      </div>
                      <span className="text-mono text-secondary" style={{ fontSize: 11 }}>
                        Likelihood {Math.round(p.likelihood * 100)}% · Confidence {Math.round(p.confidence * 100)}%
                      </span>
                    </div>
                    <div className="flex items-center gap-2" style={{ flexWrap: 'wrap', fontSize: 12 }}>
                      {(p.node_labels || []).map((lbl: string, idx: number) => (
                        <React.Fragment key={idx}>
                          <span style={{ padding: '4px 8px', background: 'var(--bg-elevated)', borderRadius: 6, border: '1px solid var(--border)' }}>
                            {lbl}
                          </span>
                          {idx < p.node_labels.length - 1 && <ArrowRight size={13} className="text-accent" />}
                        </React.Fragment>
                      ))}
                    </div>
                  </div>
                ))}
                {(!data.paths || data.paths.length === 0) && (
                  <div className="text-muted" style={{ textAlign: 'center', padding: 24 }}>
                    No attack paths discovered yet. Run a scan or add assets/vulnerabilities.
                  </div>
                )}
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <div className="card-title">Chokepoint Bottlenecks</div>
              </div>
              <div className="table-container">
                <table>
                  <thead>
                    <tr>
                      <th>Node</th>
                      <th>Paths</th>
                      <th>Leverage</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(data.chokepoints || []).map((cp: any) => (
                      <tr key={cp.node_id}>
                        <td>
                          <div style={{ fontWeight: 600 }}>{cp.node_label}</div>
                          <div className="text-muted" style={{ fontSize: 11 }}>{cp.node_type}</div>
                        </td>
                        <td className="text-mono">{cp.affected_paths_count} ({cp.critical_paths_count} crit)</td>
                        <td className="text-mono" style={{ color: 'var(--accent-cyan)', fontWeight: 700 }}>
                          {Math.round((cp.risk_reduction_potential || 0) * 100)}%
                        </td>
                      </tr>
                    ))}
                    {(!data.chokepoints || data.chokepoints.length === 0) && (
                      <tr>
                        <td colSpan={3} className="text-muted" style={{ textAlign: 'center', padding: 20 }}>
                          No chokepoints identified.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Threat Scenarios */}
          <div className="card">
            <div className="card-header">
              <div className="card-title">Contextual Threat Scenarios & MITRE ATT&CK Mapping</div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 16 }}>
              {(data.threat_scenarios || []).map((sc: any) => (
                <div key={sc.id} style={{ padding: 16, background: 'var(--bg-surface)', borderRadius: 10, border: '1px solid var(--border)' }}>
                  <div className="flex items-center justify-between mb-2">
                    <span className="badge badge-high">{sc.attacker_profile}</span>
                    <span className="text-mono" style={{ fontWeight: 700 }}>Risk {sc.risk_score}</span>
                  </div>
                  <div style={{ fontWeight: 700, marginBottom: 6 }}>{sc.name}</div>
                  <p className="text-secondary" style={{ fontSize: 12, marginBottom: 10 }}>{sc.description}</p>
                  <div className="flex items-center gap-2 mb-2" style={{ flexWrap: 'wrap' }}>
                    {(sc.techniques || []).map((t: string) => (
                      <span key={t} className="badge badge-blue">{t}</span>
                    ))}
                  </div>
                  <div className="text-muted text-mono" style={{ fontSize: 11 }}>
                    Expected Loss Attribution: ${Number(sc.expected_loss || 0).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
