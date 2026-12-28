import React, { useState, useEffect, useCallback } from 'react';
import { useParams, Link } from 'react-router-dom';
import { api, Scan, Finding, parseUtcDate, SequentialPipelineRun, NativeIntelligenceResponse } from '../lib/api';
import { ScanProgress } from '../components/ScanProgress';
import { FindingsTable } from '../components/FindingsTable';
import { LogStream, LogEntry } from '../components/LogStream';
import { ScanWebSocket } from '../lib/websocket';
import { SeverityBadge } from '../components/SeverityBadge';
import { SequentialPipelineCanvas } from '../components/SequentialPipelineCanvas';
import { ArrowLeft, Download, Terminal, Shield, Clock, Layers, Play, BarChart3, DollarSign, GitBranch, TrendingUp, ClipboardCheck, Brain } from 'lucide-react';
import { format, formatDistanceToNow } from 'date-fns';

const renderParsedData = (tool: string, parsedData: any) => {
  if (!parsedData) return null;

  if (tool === 'subfinder' || tool === 'amass') {
    const subdomains = parsedData.subdomains || [];
    if (subdomains.length === 0) {
      return (
        <div style={{ color: 'var(--text-muted)', marginBottom: 12, fontStyle: 'italic', fontSize: '11px' }}>
          No subdomains discovered.
        </div>
      );
    }
    return (
      <div style={{ marginBottom: 12 }}>
        <div style={{ fontWeight: 600, color: 'var(--text-primary)', marginBottom: 6, fontSize: '11px' }}>
          Discovered Subdomains ({subdomains.length}):
        </div>
        <div style={{
          maxHeight: 150, overflowY: 'auto', background: 'rgba(0,0,0,0.2)',
          padding: '8px 10px', borderRadius: 6, border: '1px solid var(--border)',
          fontFamily: 'JetBrains Mono, monospace', fontSize: '11px'
        }}>
          {subdomains.map((sd: any, idx: number) => (
            <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', padding: '3px 0', borderBottom: idx < subdomains.length - 1 ? '1px solid rgba(255,255,255,0.03)' : 'none' }}>
              <span style={{ color: 'var(--primary-light)' }}>{sd.subdomain}</span>
              <span style={{ color: 'var(--text-muted)' }}>{sd.ip || 'no IP'} ({sd.source})</span>
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (tool === 'naabu' || tool === 'nmap') {
    const ports = parsedData.open_ports || [];
    if (ports.length === 0) {
      return (
        <div style={{ color: 'var(--text-muted)', marginBottom: 12, fontStyle: 'italic', fontSize: '11px' }}>
          No open ports detected.
        </div>
      );
    }
    return (
      <div style={{ marginBottom: 12 }}>
        <div style={{ fontWeight: 600, color: 'var(--text-primary)', marginBottom: 6, fontSize: '11px' }}>
          Open Ports ({ports.length}):
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginBottom: 8 }}>
          {ports.map((p: any, idx: number) => (
            <div key={idx} style={{
              background: 'rgba(99, 102, 241, 0.1)', border: '1px solid rgba(99, 102, 241, 0.3)',
              padding: '4px 8px', borderRadius: 4, fontSize: '11px', display: 'flex', gap: 6
            }}>
              <span style={{ fontWeight: 'bold', color: 'var(--accent-cyan)' }}>{p.port}/{p.protocol || 'tcp'}</span>
              {p.service && <span style={{ color: 'var(--text-secondary)' }}>{p.service}</span>}
              {p.version && <span style={{ color: 'var(--text-muted)', fontSize: '10px' }}>({p.version})</span>}
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (tool === 'httpx_probe') {
    const urls = parsedData.live_endpoints || [];
    if (urls.length === 0) {
      return (
        <div style={{ color: 'var(--text-muted)', marginBottom: 12, fontStyle: 'italic', fontSize: '11px' }}>
          No live HTTP endpoints probed.
        </div>
      );
    }
    return (
      <div style={{ marginBottom: 12 }}>
        <div style={{ fontWeight: 600, color: 'var(--text-primary)', marginBottom: 6, fontSize: '11px' }}>
          Live Endpoints Probed ({urls.length}):
        </div>
        <div style={{
          maxHeight: 150, overflowY: 'auto', background: 'rgba(0,0,0,0.2)',
          padding: '8px 10px', borderRadius: 6, border: '1px solid var(--border)',
          fontFamily: 'JetBrains Mono, monospace', fontSize: '11px'
        }}>
          {urls.map((u: any, idx: number) => (
            <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', padding: '3px 0', borderBottom: idx < urls.length - 1 ? '1px solid rgba(255,255,255,0.03)' : 'none' }}>
              <span style={{ color: 'var(--accent-cyan)' }}>{u.url || u}</span>
              {u.status_code && <span style={{ color: 'var(--accent-green)' }}>Status: {u.status_code}</span>}
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (tool === 'whatweb') {
    const techs = parsedData.technologies || [];
    if (techs.length === 0) {
      return (
        <div style={{ color: 'var(--text-muted)', marginBottom: 12, fontStyle: 'italic', fontSize: '11px' }}>
          No technology fingerprints identified.
        </div>
      );
    }
    return (
      <div style={{ marginBottom: 12 }}>
        <div style={{ fontWeight: 600, color: 'var(--text-primary)', marginBottom: 6, fontSize: '11px' }}>
          Identified Technologies ({techs.length}):
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {techs.map((t: any, idx: number) => (
            <div key={idx} style={{
              background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--border)',
              padding: '3px 8px', borderRadius: 4, fontSize: '11px'
            }}>
              <span style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{t.name}</span>
              {t.version && <span style={{ color: 'var(--text-muted)', marginLeft: 4 }}>v{t.version}</span>}
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (parsedData.findings && Array.isArray(parsedData.findings) && parsedData.findings.length > 0) {
    return (
      <div style={{ marginBottom: 12 }}>
        <div style={{ fontWeight: 600, color: 'var(--text-primary)', marginBottom: 6, fontSize: '11px' }}>
          Identified Alerts / Findings ({parsedData.findings.length}):
        </div>
        <div style={{
          maxHeight: 150, overflowY: 'auto', background: 'rgba(0,0,0,0.2)',
          padding: '8px 10px', borderRadius: 6, border: '1px solid var(--border)',
          fontFamily: 'JetBrains Mono, monospace', fontSize: '11px'
        }}>
          {parsedData.findings.map((f: any, idx: number) => {
            const sev = (f.severity || 'info').toLowerCase();
            const sevColor = sev === 'critical' ? 'var(--sev-critical)' : sev === 'high' ? 'var(--sev-high)' : sev === 'medium' ? 'var(--sev-medium)' : sev === 'low' ? 'var(--sev-low)' : 'var(--accent-cyan)';
            return (
              <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderBottom: idx < parsedData.findings.length - 1 ? '1px solid rgba(255,255,255,0.03)' : 'none' }}>
                <span style={{ color: 'var(--text-primary)', fontSize: '11px' }}>
                  {f.name || f.title || f.msg || f.vulnerability || 'Vulnerability'}
                </span>
                <span style={{ color: sevColor, textTransform: 'uppercase', fontSize: '10px', fontWeight: 600, marginLeft: 8, whiteSpace: 'nowrap' }}>
                  {sev}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    );
  }

  return null;
};

export function ScanDetailPage() {
  const { id } = useParams<{ id: string }>();
  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [report, setReport] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<'pipeline' | 'progress' | 'findings' | 'native_ai' | 'risk_analyzer' | 'logs'>('pipeline');
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [expandedTool, setExpandedTool] = useState<string | null>(null);
  const [pipelineRun, setPipelineRun] = useState<SequentialPipelineRun | null>(null);
  const [startingPipeline, setStartingPipeline] = useState(false);
  const [pipelineNotice, setPipelineNotice] = useState<{ type: 'error' | 'info'; message: string } | null>(null);
  const [riskOverview, setRiskOverview] = useState<any>(null);
  const [riskOpt, setRiskOpt] = useState<any>(null);
  const [riskLoading, setRiskLoading] = useState(false);
  const [riskError, setRiskError] = useState<string | null>(null);
  const [nativeIntelligence, setNativeIntelligence] = useState<NativeIntelligenceResponse | null>(null);
  const [nativeIntelligenceError, setNativeIntelligenceError] = useState(false);

  const loadScan = useCallback(async () => {
    if (!id) return;
    try {
      const s = await api.scans.get(id);
      setScan(s);

      // Check for sequential pipeline run
      try {
        const pRun = await api.sequentialPipeline.getRun(id);
        if (pRun) setPipelineRun(pRun);
      } catch (_) {}

      if (s.status === 'completed' || s.finding_count > 0) {
        const f = await api.scans.findings(id, severityFilter || undefined);
        setFindings(f.findings);
      }

      if (s.status === 'completed') {
        try {
          setNativeIntelligence(await api.scans.nativeIntelligence(id));
          setNativeIntelligenceError(false);
        } catch (_) {
          setNativeIntelligence(null);
          setNativeIntelligenceError(true);
        }
        try {
          const r = await api.reports.get(id);
          setReport(r);
        } catch (_) {}
      }
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  }, [id, severityFilter]);

  const handleStartSequentialPipeline = async () => {
    if (!id || !scan) return;
    setStartingPipeline(true);
    setPipelineNotice(null);
    try {
      const newRun = await api.sequentialPipeline.createRun({
        scan_id: id,
        target_seed: scan.scope?.target || 'target.com',
        exclusions: scan.scope?.excluded_paths || [],
        auto_approve_gated_stages: false,
      });
      setPipelineRun(newRun);
      setActiveTab('pipeline');
    } catch (err: any) {
      setPipelineNotice({
        type: 'error',
        message: `Sequential pipeline startup note: ${err.message || String(err)}`,
      });
    } finally {
      setStartingPipeline(false);
    }
  };

  const loadRiskAnalysis = useCallback(async (scanIdVal: string) => {
    try {
      setRiskLoading(true);
      setRiskError(null);
      const [ov, opt] = await Promise.all([
        api.riskAnalyzer.getExecutiveOverview(scanIdVal),
        api.riskAnalyzer.runOptimization({ scan_id: scanIdVal, budget: 60000, algorithm: 'KNAPSACK' }).catch(() => null),
      ]);
      setRiskOverview(ov);
      setRiskOpt(opt);
    } catch (e: any) {
      setRiskError(e?.message || 'Failed to compute AI-Risk analysis for this scan');
    } finally {
      setRiskLoading(false);
    }
  }, []);

  useEffect(() => {
    loadScan();
  }, [loadScan]);

  useEffect(() => {
    if (id && (activeTab === 'risk_analyzer' || scan?.status === 'completed')) {
      loadRiskAnalysis(id);
    }
  }, [id, activeTab, scan?.status, loadRiskAnalysis]);

  // WebSocket for live updates
  useEffect(() => {
    if (!id) return;
    if (scan?.status === 'completed' || scan?.status === 'failed' || scan?.status === 'cancelled') return;

    const ws = new ScanWebSocket(id);
    ws.connect();

    ws.on('log', (msg: { level?: string; tool?: string; message: string }) => {
      setLogs(prev => [...prev.slice(-500), {
        time: new Date(),
        level: msg.level || 'info',
        tool: msg.tool || '',
        message: msg.message,
      }]);
    });

    ws.on('progress', () => loadScan());
    ws.on('finding', () => loadScan());

    return () => ws.disconnect();
  }, [id, scan?.status, loadScan]);

  // Polling fallback
  useEffect(() => {
    if (!scan || scan.status === 'completed' || scan.status === 'failed') return;
    const t = setInterval(loadScan, 3000);
    return () => clearInterval(t);
  }, [scan?.status, loadScan]);

  if (loading || !scan) {
    return (
      <div className="page-content">
        <div className="skeleton" style={{ height: 200, borderRadius: 16 }} />
      </div>
    );
  }

  const isRunning = !['completed', 'failed', 'cancelled', 'pending'].includes(scan.status);

  return (
    <div className="page-content animate-fadeIn">
      {/* Back + Header */}
      <div className="flex items-center gap-3 mb-6" style={{ flexWrap: 'wrap' }}>
        <Link to="/scans" className="btn btn-outline btn-sm" style={{ flexShrink: 0 }}>
          <ArrowLeft size={14} /> Back
        </Link>
        <div style={{ flex: 1, minWidth: 0 }}>
          <h1 style={{ fontSize: 22, fontWeight: 800, wordBreak: 'break-all', overflowWrap: 'anywhere' }}>{scan.scope?.target}</h1>
          <p className="text-secondary" style={{ fontSize: 12, marginTop: 2, wordBreak: 'break-all' }}>
            {scan.name && scan.name !== `Scan of ${scan.scope?.target}` ? `${scan.name} · ` : ''}
            Created {scan.created_at ? formatDistanceToNow(parseUtcDate(scan.created_at), { addSuffix: true }) : '—'}
          </p>
        </div>
        <Link to={`/risk-executive?scanId=${encodeURIComponent(scan.id)}`} className="btn btn-primary btn-sm">
          <BarChart3 size={14} />
          AI-Risk Analyzer
        </Link>
        {report?.pdf_path && (
          <a
            href={api.reports.downloadPdfUrl(scan.id)}
            className="btn btn-outline"
            download
          >
            <Download size={14} />
            {report.pdf_path.endsWith('.html') ? 'Download HTML' : 'Download PDF'}
          </a>
        )}
        {report?.json_path && (
          <a
            href={api.reports.downloadJsonUrl(scan.id)}
            className="btn btn-outline btn-sm"
            download
          >
            <Download size={12} />
            JSON
          </a>
        )}
      </div>

      {/* Progress Card */}
      <div className="card mb-6">
        <ScanProgress 
          scan={scan} 
          onFilterSelect={(sev) => {
            setActiveTab('findings');
            setSeverityFilter(sev);
          }} 
        />
        {scan.error && (
          <div style={{
            marginTop: 16, padding: 12, background: 'var(--sev-critical-bg)',
            border: '1px solid rgba(255,59,48,0.3)', borderRadius: 8,
            color: 'var(--sev-critical)', fontSize: 13,
          }}>
            Error: {scan.error}
          </div>
        )}
      </div>

      {/* Tool Results Timeline */}
      {scan.tool_results && Object.keys(scan.tool_results).length > 0 && (
        <div className="card mb-6">
          <div className="card-header">
            <div className="card-title">Tool Execution</div>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {Object.entries(scan.tool_results).map(([tool, result]: [string, any]) => {
              const isExpanded = expandedTool === tool;
              return (
                <div key={tool} style={{
                  display: 'flex', flexDirection: 'column',
                  background: 'var(--bg-elevated)',
                  borderRadius: 8, border: '1px solid var(--border)',
                  overflow: 'hidden',
                }}>
                  <div 
                    onClick={() => setExpandedTool(isExpanded ? null : tool)}
                    style={{
                      display: 'flex', alignItems: 'center', gap: 12,
                      padding: '10px 14px', cursor: 'pointer',
                      userSelect: 'none',
                    }}
                  >
                    <div style={{
                      width: 8, height: 8, borderRadius: '50%', flexShrink: 0,
                      background: result.status === 'completed' ? 'var(--accent-green)'
                        : result.status === 'failed' ? 'var(--sev-critical)'
                        : result.status === 'running' ? 'var(--accent-cyan)'
                        : 'var(--text-muted)',
                      boxShadow: result.status === 'running' ? '0 0 8px var(--accent-cyan)' : 'none',
                    }} />
                    <div style={{ flex: 1, fontFamily: 'JetBrains Mono, monospace', fontSize: 13, fontWeight: 600 }}>
                      {tool}
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11, color: 'var(--text-muted)' }}>
                      <span>
                        {result.status}
                        {result.duration_seconds ? ` · ${result.duration_seconds.toFixed(1)}s` : ''}
                      </span>
                      <span style={{ fontSize: 9, opacity: 0.6 }}>
                        {isExpanded ? '▲' : '▼'}
                      </span>
                    </div>
                  </div>

                  {isExpanded && (
                    <div style={{
                      padding: '12px 14px',
                      background: 'rgba(0, 0, 0, 0.25)',
                      borderTop: '1px solid var(--border)',
                      fontSize: 12,
                      fontFamily: 'JetBrains Mono, monospace',
                    }}>
                      {result.error && (
                        <div style={{ color: 'var(--sev-critical)', marginBottom: 8, fontWeight: 600 }}>
                          Error: {result.error}
                        </div>
                      )}
                      {result.exit_code !== undefined && result.exit_code !== null && (
                        <div style={{ color: 'var(--text-muted)', marginBottom: 8 }}>
                          Exit Code: {result.exit_code}
                        </div>
                      )}
                      {renderParsedData(tool, result.parsed_data)}
                      {result.raw_output ? (
                        <pre style={{
                          margin: 0,
                          padding: 10,
                          background: 'rgba(0,0,0,0.3)',
                          borderRadius: 6,
                          maxHeight: 250,
                          overflowY: 'auto',
                          whiteSpace: 'pre-wrap',
                          wordBreak: 'break-all',
                          color: 'var(--text-primary)',
                          fontSize: '11px',
                          lineHeight: '1.4',
                        }}>
                          {result.raw_output}
                        </pre>
                      ) : (
                        <div style={{ color: 'var(--text-muted)', fontStyle: 'italic' }}>
                          No raw output captured.
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Report Summary */}
      {report && (
        <div className="card mb-6" style={{ borderColor: 'var(--border-bright)', background: 'var(--primary-glow)' }}>
          <div className="flex items-center justify-between mb-4">
            <div className="card-title" style={{ color: 'var(--primary-light)' }}>
              AI Report Generated
            </div>
            <span style={{
              fontSize: 24, fontWeight: 900,
              color: report.risk_score >= 60 ? 'var(--sev-critical)' : report.risk_score >= 40 ? 'var(--sev-high)' : 'var(--accent-green)',
            }}>
              Risk: {report.risk_rating} ({report.risk_score}/100)
            </span>
          </div>
          {report.executive_summary && (
            <p style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.8 }}>
              {report.executive_summary}
            </p>
          )}
        </div>
      )}

      {/* Tabs */}
      <div style={{ display: 'flex', gap: 4, marginBottom: 20, flexWrap: 'wrap' }}>
        {(['pipeline', 'progress', 'findings', 'native_ai', 'risk_analyzer', 'logs'] as const).map(tab => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            className="btn"
            style={{
              background: activeTab === tab ? 'var(--primary-glow)' : 'transparent',
              border: `1px solid ${activeTab === tab ? 'var(--border-bright)' : 'var(--border)'}`,
              color: activeTab === tab ? 'var(--primary-light)' : 'var(--text-secondary)',
              textTransform: 'capitalize',
            }}
          >
            {tab === 'pipeline' && <Layers size={14} />}
            {tab === 'findings' && <Shield size={14} />}
            {tab === 'risk_analyzer' && <BarChart3 size={14} />}
            {tab === 'native_ai' && <Brain size={14} />}
            {tab === 'logs' && <Terminal size={14} />}
            {tab === 'pipeline' ? 'Sequential Pipeline (14 Stages)' : tab === 'risk_analyzer' ? 'AI-Risk Analysis' : tab === 'native_ai' ? 'Native AI' : tab}
            {tab === 'findings' && scan.finding_count > 0 && (
              <span className="badge badge-critical" style={{ marginLeft: 4 }}>{scan.finding_count}</span>
            )}
          </button>
        ))}
      </div>

      {/* Tab Content */}
      {activeTab === 'pipeline' && (
        <div>
          {pipelineNotice && (
            <div style={{
              padding: '12px 16px',
              borderRadius: 8,
              marginBottom: 16,
              fontSize: 13,
              background: pipelineNotice.type === 'error' ? 'rgba(239, 68, 68, 0.12)' : 'rgba(99, 102, 241, 0.12)',
              border: `1px solid ${pipelineNotice.type === 'error' ? 'rgba(239, 68, 68, 0.25)' : 'rgba(99, 102, 241, 0.25)'}`,
              color: pipelineNotice.type === 'error' ? '#f87171' : '#818cf8',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
            }}>
              <span>{pipelineNotice.message}</span>
              <button
                onClick={() => setPipelineNotice(null)}
                style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer', fontSize: 16, marginLeft: 12 }}
              >
                ✕
              </button>
            </div>
          )}
          {!pipelineRun ? (
            <div className="card" style={{ padding: 32, textAlign: 'center' }}>
              <Layers style={{ width: 48, height: 48, margin: '0 auto 16px', color: 'var(--primary-light)' }} />
              <h3 style={{ fontSize: 18, fontWeight: 700, marginBottom: 8 }}>Sequential Tool Cell Pipeline</h3>
              <p style={{ color: 'var(--text-secondary)', maxWidth: 540, margin: '0 auto 20px', fontSize: 13, lineHeight: 1.6 }}>
                Execute the full 14-stage assessment workflow: passive discovery (Subfinder, Amass), scope resolution gate, bounded port scans (Naabu), service probes (Nmap), HTTP probing (httpx-probe), fingerprinting (WhatWeb), curated templates (Nuclei), passive crawl (ZAP), conditional server checks (Nikto), gated parameter tests (Dalfox), and approved active scans (ZAP).
              </p>
              <button
                className="btn btn-primary"
                onClick={handleStartSequentialPipeline}
                disabled={startingPipeline}
              >
                <Play size={14} style={{ marginRight: 6 }} />
                {startingPipeline ? 'Initializing Pipeline...' : 'Run 14-Stage Sequential Pipeline'}
              </button>
            </div>
          ) : (
            <SequentialPipelineCanvas run={pipelineRun} onRefresh={loadScan} />
          )}
        </div>
      )}

      {activeTab === 'findings' && (
        <div>
          {/* Severity filter */}
          <div style={{ display: 'flex', gap: 8, marginBottom: 16, flexWrap: 'wrap', alignItems: 'center' }}>
            {['', 'critical', 'high', 'medium', 'low', 'info'].map(sev => {
              const count = !sev 
                ? scan.finding_count 
                : sev === 'critical' ? scan.critical_count
                : sev === 'high' ? scan.high_count
                : sev === 'medium' ? scan.medium_count
                : sev === 'low' ? scan.low_count
                : (scan.info_count ?? Math.max(0, scan.finding_count - (scan.critical_count + scan.high_count + scan.medium_count + scan.low_count)));
              const isActive = severityFilter === sev;
              return (
                <button
                  key={sev}
                  onClick={() => setSeverityFilter(sev)}
                  className={`badge ${sev ? `badge-${sev}` : 'badge-blue'}`}
                  style={{
                    cursor: 'pointer',
                    border: isActive ? '1px solid currentColor' : '1px solid transparent',
                    padding: '6px 12px', fontSize: 12,
                    opacity: isActive ? 1 : 0.6,
                    fontWeight: isActive ? 700 : 500,
                    boxShadow: isActive ? '0 0 10px rgba(255,255,255,0.1)' : 'none',
                    display: 'flex',
                    alignItems: 'center',
                    gap: 6,
                  }}
                >
                  <span style={{ textTransform: 'capitalize' }}>{sev || 'All'}</span>
                  <span style={{
                    fontSize: 10,
                    background: 'rgba(0, 0, 0, 0.3)',
                    padding: '1px 6px',
                    borderRadius: 10,
                    fontWeight: 700,
                  }}>
                    {count}
                  </span>
                </button>
              );
            })}
          </div>

          {severityFilter && (
            <div style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '8px 14px',
              marginBottom: 16,
              background: 'rgba(255, 255, 255, 0.03)',
              border: '1px solid var(--border)',
              borderRadius: 6,
              fontSize: 12,
              color: 'var(--text-secondary)',
              flexWrap: 'wrap',
              gap: 8,
            }}>
              <span>
                Showing <strong style={{ color: 'var(--text-primary)' }}>{findings.length}</strong> of {scan.finding_count} findings filtered by <strong style={{ textTransform: 'capitalize', color: 'var(--primary-light)' }}>{severityFilter}</strong>
              </span>
              <button
                onClick={() => setSeverityFilter('')}
                className="btn btn-outline btn-sm"
                style={{ fontSize: 11, padding: '2px 8px', height: 'auto' }}
              >
                Clear Filter (Show All {scan.finding_count})
              </button>
            </div>
          )}

          <FindingsTable findings={findings} />
        </div>
      )}

      {activeTab === 'native_ai' && (
        <div className="card animate-fadeIn" style={{ padding: 20 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
            <Brain size={20} color="var(--primary-light)" />
            <h3 style={{ margin: 0, fontSize: 16 }}>Native CWE classifier</h3>
          </div>
          <p style={{ color: 'var(--text-secondary)', fontSize: 12, lineHeight: 1.6, margin: '0 0 16px' }}>
            Shadow predictions are model output for review. They do not confirm vulnerabilities or change severity, remediation, or risk scores. Confidence is uncalibrated.
          </p>
          {scan.status !== 'completed' ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>Predictions are available after scan analysis completes.</div>
          ) : nativeIntelligenceError ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>Native model predictions are unavailable for this scan.</div>
          ) : !nativeIntelligence || nativeIntelligence.total === 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>No model predictions were recorded for this scan.</div>
          ) : (
            <>
              <div style={{ color: 'var(--text-secondary)', fontSize: 12, marginBottom: 12 }}>
                {nativeIntelligence.total} predictions · {nativeIntelligence.predictions[0]?.model_version || 'model version unavailable'}
              </div>
              <div style={{ overflowX: 'auto' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
                  <thead>
                    <tr style={{ color: 'var(--text-muted)', textAlign: 'left' }}>
                      <th style={{ padding: '8px 10px' }}>Source tool</th>
                      <th style={{ padding: '8px 10px' }}>Predicted CWE</th>
                      <th style={{ padding: '8px 10px' }}>Score</th>
                      <th style={{ padding: '8px 10px' }}>Tool CWE comparison</th>
                    </tr>
                  </thead>
                  <tbody>
                    {nativeIntelligence.predictions.map((prediction, index) => (
                      <tr key={`${prediction.source_record_id || 'source'}-${index}`} style={{ borderTop: '1px solid var(--border)' }}>
                        <td style={{ padding: '9px 10px', color: 'var(--text-secondary)' }}>{prediction.source_tool || 'unknown'}</td>
                        <td style={{ padding: '9px 10px', color: 'var(--text-primary)', fontWeight: 600 }}>{prediction.predicted_label || 'Abstained'}</td>
                        <td style={{ padding: '9px 10px', color: 'var(--text-secondary)' }}>{prediction.confidence == null ? '—' : `${(prediction.confidence * 100).toFixed(1)}% (uncalibrated)`}</td>
                        <td style={{ padding: '9px 10px', color: 'var(--text-secondary)' }}>
                          {prediction.tool_cwe_label
                            ? `${prediction.tool_cwe_label} · ${prediction.agrees_with_tool_cwe === null ? 'not comparable' : prediction.agrees_with_tool_cwe ? 'agrees' : 'differs'}`
                            : 'No tool CWE label'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {activeTab === 'risk_analyzer' && (
        <div className="animate-fadeIn">
          {riskError && (
            <div className="card mb-4" style={{ padding: 14, borderColor: 'rgba(255,69,58,0.4)' }}>
              <span className="text-critical">{riskError}</span>
            </div>
          )}
          {riskLoading && !riskOverview ? (
            <div className="skeleton" style={{ height: 220, borderRadius: 16 }} />
          ) : riskOverview ? (
            <>
              <div className="stat-grid">
                <div className="stat-card" style={{ '--card-accent': '#5c62ec' } as any}>
                  <div className="stat-label">Scan Cyber Risk Score</div>
                  <div className="stat-value">{riskOverview.overall_risk_score}</div>
                  <div className="stat-sub">Level: {riskOverview.risk_level} ({riskOverview.total_assessments} findings scored)</div>
                </div>
                <div className="stat-card" style={{ '--card-accent': '#ff9f0a' } as any}>
                  <div className="stat-label">Annual Expected Loss (ALE)</div>
                  <div className="stat-value" style={{ fontSize: 28 }}>
                    ${Math.round(riskOverview.financial?.annual_expected_loss || 0).toLocaleString()}
                  </div>
                  <div className="stat-sub">Single Loss: ${Math.round(riskOverview.financial?.expected_single_loss || 0).toLocaleString()}</div>
                </div>
                <div className="stat-card" style={{ '--card-accent': '#ff453a' } as any}>
                  <div className="stat-label">P95 Tail Exposure</div>
                  <div className="stat-value" style={{ fontSize: 28 }}>
                    ${Math.round(riskOverview.financial?.p95_loss || 0).toLocaleString()}
                  </div>
                  <div className="stat-sub">P90: ${Math.round(riskOverview.financial?.p90_loss || 0).toLocaleString()}</div>
                </div>
                <div className="stat-card" style={{ '--card-accent': '#00d4ff' } as any}>
                  <div className="stat-label">Attack Paths</div>
                  <div className="stat-value">{riskOverview.attack_paths?.total_paths ?? 0}</div>
                  <div className="stat-sub">{riskOverview.attack_paths?.chokepoint_count ?? 0} chokepoints identified</div>
                </div>
              </div>

              <div className="card mb-6">
                <div className="card-header">
                  <div className="card-title">Open Scan Output in Dedicated AI-Risk Modules</div>
                </div>
                <div className="flex items-center gap-3" style={{ flexWrap: 'wrap' }}>
                  <Link to={`/risk-executive?scanId=${encodeURIComponent(scan.id)}`} className="btn btn-sm btn-primary">
                    <BarChart3 size={14} /> Executive Risk
                  </Link>
                  <Link to={`/financial-risk?scanId=${encodeURIComponent(scan.id)}`} className="btn btn-sm btn-outline">
                    <DollarSign size={14} /> Monte Carlo Simulator
                  </Link>
                  <Link to={`/attack-paths?scanId=${encodeURIComponent(scan.id)}`} className="btn btn-sm btn-outline">
                    <GitBranch size={14} /> Attack Graph ({riskOverview.attack_paths?.total_paths ?? 0})
                  </Link>
                  <Link to={`/investment-optimizer?scanId=${encodeURIComponent(scan.id)}`} className="btn btn-sm btn-outline">
                    <TrendingUp size={14} /> ROI Optimizer
                  </Link>
                  <Link to={`/compliance?scanId=${encodeURIComponent(scan.id)}`} className="btn btn-sm btn-outline">
                    <ClipboardCheck size={14} /> Compliance Gaps
                  </Link>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 20 }}>
                <div className="card">
                  <div className="card-header">
                    <div className="card-title">Top Risk-Scored Findings (This Scan)</div>
                  </div>
                  <div className="table-container">
                    <table>
                      <thead>
                        <tr>
                          <th>Finding</th>
                          <th>Score</th>
                          <th>Level</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(riskOverview.top_assessments || []).map((a: any) => (
                          <tr key={a.id}>
                            <td style={{ fontWeight: 600 }}>{a.finding_title}</td>
                            <td className="text-mono">{a.final_risk_score}</td>
                            <td><span className="badge badge-high">{a.risk_level}</span></td>
                          </tr>
                        ))}
                        {(!riskOverview.top_assessments || riskOverview.top_assessments.length === 0) && (
                          <tr>
                            <td colSpan={3} className="text-muted" style={{ textAlign: 'center', padding: 20 }}>
                              No active findings in this scan output.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="card">
                  <div className="card-header">
                    <div className="card-title">Top ROI Remediations ($60k Knapsack Plan)</div>
                  </div>
                  <div className="table-container">
                    <table>
                      <thead>
                        <tr>
                          <th>Recommended Action</th>
                          <th>Est. Cost</th>
                          <th>ROI</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(riskOpt?.optimization?.selected_actions || []).slice(0, 6).map((act: any) => (
                          <tr key={act.action_id}>
                            <td style={{ fontWeight: 600 }}>{act.title}</td>
                            <td className="text-mono">${Math.round(act.cost || 0).toLocaleString()}</td>
                            <td className="text-mono" style={{ color: 'var(--accent-green)' }}>{act.roi}%</td>
                          </tr>
                        ))}
                        {(!riskOpt?.optimization?.selected_actions || riskOpt.optimization.selected_actions.length === 0) && (
                          <tr>
                            <td colSpan={3} className="text-muted" style={{ textAlign: 'center', padding: 20 }}>
                              No remediation candidates generated yet.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            </>
          ) : null}
        </div>
      )}

      {activeTab === 'logs' && (
        <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
          <div style={{ padding: '14px 20px', borderBottom: '1px solid var(--border)', display: 'flex', alignItems: 'center', gap: 8 }}>
            <Terminal size={14} color="var(--primary-light)" />
            <span style={{ fontWeight: 600, fontSize: 13 }}>Live Scan Logs</span>
            {isRunning && <span className="status-dot" />}
          </div>
          <LogStream logs={logs} />
        </div>
      )}

      {activeTab === 'progress' && (
        <>
          {scan.config?.enable_exploitation && scan.exploitation_stages && (
            <div className="card mb-6 animate-fadeIn">
              <div className="card-header">
                <div className="card-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Shield size={16} color="var(--primary-light)" />
                  Exploitation Stages
                </div>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                {Object.entries(scan.exploitation_stages).map(([key, stage]: [string, any]) => {
                  const isActive = stage.status === 'running';
                  const isDone = stage.status === 'completed';
                  const isSkipped = stage.status === 'skipped';
                  const isFailed = stage.status === 'failed';

                  let statusText = 'Pending';
                  let badgeClass = 'badge-blue';
                  if (isActive) { statusText = 'In Progress'; badgeClass = 'badge-info animate-pulse'; }
                  if (isDone) { statusText = 'Completed'; badgeClass = 'badge-success'; }
                  if (isSkipped) { statusText = 'Skipped'; badgeClass = 'badge-gray'; }
                  if (isFailed) { statusText = 'Failed'; badgeClass = 'badge-critical'; }

                  return (
                    <div key={key} style={{
                      display: 'flex', flexDirection: 'column', gap: 6,
                      padding: '12px 16px', background: 'var(--bg-elevated)',
                      borderRadius: 10, border: `1px solid ${isActive ? 'var(--accent-cyan)' : 'var(--border)'}`,
                      boxShadow: isActive ? '0 0 12px rgba(0, 180, 216, 0.15)' : 'none',
                    }}>
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                        <div style={{ fontWeight: 700, fontSize: 13, color: isActive ? 'var(--text-primary)' : 'var(--text-secondary)' }}>
                          {stage.name}
                        </div>
                        <span className={`badge ${badgeClass}`} style={{ fontSize: 10, padding: '2px 8px' }}>
                          {statusText}
                        </span>
                      </div>
                      {stage.summary && (
                        <div style={{ fontSize: 12, color: 'var(--text-muted)', lineHeight: 1.4 }}>
                          {stage.summary}
                        </div>
                      )}
                      {stage.findings_count > 0 && (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 4 }}>
                          <span className="badge badge-critical" style={{ fontSize: 9, padding: '1px 6px' }}>
                            {stage.findings_count} {stage.findings_count === 1 ? 'Vulnerability' : 'Vulnerabilities'} Identified
                          </span>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          <div className="card">
            <div className="card-header">
              <div className="card-title">Scan Details</div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 20 }}>
              <Detail label="Scan ID" value={scan.id} mono />
              <Detail label="Target" value={scan.scope?.target} />
              <Detail label="Status" value={scan.status} />
              <Detail label="Progress" value={`${scan.progress_percent}%`} />
              <Detail label="Safe Mode" value={scan.config?.safe_mode ? 'Enabled' : 'Disabled'} />
              <Detail label="Exploitation" value={scan.config?.enable_exploitation ? 'Enabled' : 'Disabled'} />
              <Detail label="Created" value={scan.created_at ? format(parseUtcDate(scan.created_at), 'MMM dd, yyyy HH:mm') : '—'} />
              <Detail label="Completed" value={scan.completed_at ? format(parseUtcDate(scan.completed_at), 'MMM dd, yyyy HH:mm') : '—'} />
            </div>
          </div>
        </>
      )}
    </div>
  );
}

function Detail({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <div style={{ fontSize: 10, fontWeight: 600, textTransform: 'uppercase', letterSpacing: 1, color: 'var(--text-muted)', marginBottom: 4 }}>
        {label}
      </div>
      <div style={{
        fontSize: 13, color: 'var(--text-secondary)',
        fontFamily: mono ? 'JetBrains Mono, monospace' : 'inherit',
      }}>
        {value || '—'}
      </div>
    </div>
  );
}
