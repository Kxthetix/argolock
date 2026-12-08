import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ExternalLink, Scan as ScanIcon } from 'lucide-react';
import { api, Scan } from '../lib/api';

interface ScanScopeSelectorProps {
  scanId: string;
  onChange: (scanId: string) => void;
}

export function ScanScopeSelector({ scanId, onChange }: ScanScopeSelectorProps) {
  const [scans, setScans] = useState<Scan[]>([]);

  useEffect(() => {
    api.scans
      .list(0, 50)
      .then(res => setScans(res.scans || []))
      .catch(() => setScans([]));
  }, []);

  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: 10,
        flexWrap: 'wrap',
        padding: '10px 14px',
        background: 'var(--bg-elevated)',
        border: '1px solid var(--border-bright)',
        borderRadius: 10,
        marginBottom: 20,
      }}
    >
      <div className="flex items-center gap-2" style={{ color: 'var(--accent-cyan)', fontSize: 12, fontWeight: 700 }}>
        <ScanIcon size={14} />
        <span>SCAN OUTPUT SCOPE</span>
      </div>
      <select
        aria-label="Select Scan Output Scope"
        className="form-select"
        style={{ flex: 1, minWidth: 260, padding: '6px 12px', fontSize: 13 }}
        value={scanId}
        onChange={e => onChange(e.target.value)}
      >
        <option value="">All ArgoLock Scans (Portfolio Aggregation)</option>
        {scans.map(sc => (
          <option key={sc.id} value={sc.id}>
            {sc.scope?.target || sc.name} — {sc.status} ({sc.finding_count || 0} findings)
          </option>
        ))}
      </select>
      {scanId && (
        <Link to={`/scans/${scanId}`} className="btn btn-sm btn-outline" style={{ whiteSpace: 'nowrap' }}>
          View Scan Output <ExternalLink size={12} />
        </Link>
      )}
    </div>
  );
}
