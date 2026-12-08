/**
 * Client-side Quantitative Risk, Monte Carlo, Attack Graph, Knapsack Optimizer,
 * Compliance & SOC Engine (mirrors backend app/engines/* for seamless resilience
 * when remote backend does not yet expose /api/risk-analyzer/* routes).
 * Uses real live ArgoLock scans & findings from /api/scans and /api/findings.
 */

import type { Finding, Scan } from './api';

// ── Seeded PRNG (Mulberry32) ──────────────────────────────────────────────────

function createRng(seed: number) {
  let a = seed | 0;
  return function next(): number {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function sampleTriangular(rng: () => number, min: number, mode: number, max: number): number {
  const lo = Math.max(0, min);
  const hi = Math.max(lo, max);
  const md = Math.max(lo, Math.min(hi, mode));
  if (hi === lo) return lo;
  const u = rng();
  const c = (md - lo) / (hi - lo);
  return u < c
    ? lo + Math.sqrt(u * (hi - lo) * (md - lo))
    : hi - Math.sqrt((1 - u) * (hi - lo) * (hi - md));
}

function extractHost(target?: string): string {
  const cleaned = (target || '').trim().replace(/^https?:\/\//i, '');
  return cleaned.split('/')[0].split(':')[0] || 'target.argolock.local';
}

function stableAssetId(host: string): string {
  let h = 0;
  for (let i = 0; i < host.length; i++) {
    h = ((h << 5) - h + host.charCodeAt(i)) | 0;
  }
  return `asset-${Math.abs(h).toString(16)}`;
}

// ── Session-backed State Store (for profile, custom assets, register, SOC) ───

function readStore<T>(key: string, fallback: T): T {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      const raw = window.sessionStorage.getItem(`argolock_ra_${key}`);
      if (raw) return JSON.parse(raw) as T;
    }
  } catch {
    // ignore storage errors
  }
  return fallback;
}

function writeStore<T>(key: string, val: T): void {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      window.sessionStorage.setItem(`argolock_ra_${key}`, JSON.stringify(val));
    }
  } catch {
    // ignore storage errors
  }
}

export interface ClientFinancialProfile {
  id: string;
  currency: string;
  annual_revenue: number;
  hourly_revenue: number;
  operating_days_per_year: number;
  hours_per_day: number;
  incident_response_hourly_cost: number;
  backup_recovery_hourly_cost: number;
  employee_count: number;
  average_hourly_employee_cost: number;
  customer_count: number;
  cost_per_record: number;
  average_customer_value: number;
  security_budget_default: number;
  updated_at: string;
}

const DEFAULT_PROFILE: ClientFinancialProfile = {
  id: 'default_org_profile',
  currency: 'USD',
  annual_revenue: 12000000,
  hourly_revenue: 6000,
  operating_days_per_year: 250,
  hours_per_day: 8,
  incident_response_hourly_cost: 250,
  backup_recovery_hourly_cost: 180,
  employee_count: 120,
  average_hourly_employee_cost: 55,
  customer_count: 5000,
  cost_per_record: 165,
  average_customer_value: 1200,
  security_budget_default: 150000,
  updated_at: new Date().toISOString(),
};

export function getClientProfile(): ClientFinancialProfile {
  return readStore<ClientFinancialProfile>('profile', DEFAULT_PROFILE);
}

export function updateClientProfile(updates: Partial<ClientFinancialProfile>): ClientFinancialProfile {
  const next = { ...getClientProfile(), ...updates, updated_at: new Date().toISOString() };
  writeStore('profile', next);
  return next;
}

// ── Live Asset & Risk Assessment Computation ──────────────────────────────────

export function extractScanToolTelemetry(scans: Scan[]) {
  const openPorts: string[] = [];
  const subdomains: string[] = [];
  const liveEndpoints: string[] = [];
  const technologies: string[] = [];

  for (const sc of scans) {
    const tr = sc.tool_results || {};
    for (const tool of ['nmap', 'naabu']) {
      const ports = tr?.[tool]?.parsed_data?.open_ports || [];
      for (const p of ports) {
        const label = typeof p === 'object'
          ? `${p.port}/${p.protocol || 'tcp'}${p.service ? ` (${p.service})` : ''}`
          : String(p);
        if (label && !openPorts.includes(label)) openPorts.push(label);
      }
    }
    for (const tool of ['subfinder', 'amass']) {
      const sds = tr?.[tool]?.parsed_data?.subdomains || [];
      for (const sd of sds) {
        const h = extractHost(typeof sd === 'object' ? sd.subdomain : String(sd));
        if (h && !subdomains.includes(h)) subdomains.push(h);
      }
    }
    const urls = tr?.httpx_probe?.parsed_data?.live_endpoints || [];
    for (const u of urls) {
      const urlStr = typeof u === 'object' ? u.url : String(u);
      if (urlStr && !liveEndpoints.includes(urlStr)) liveEndpoints.push(urlStr);
    }
    const techs = tr?.whatweb?.parsed_data?.technologies || [];
    for (const t of techs) {
      const tStr = typeof t === 'object' ? `${t.name}${t.version ? ` v${t.version}` : ''}` : String(t);
      if (tStr && !technologies.includes(tStr)) technologies.push(tStr);
    }
  }

  return { openPorts, subdomains, liveEndpoints, technologies };
}

export function buildAssetsFromScansAndFindings(scans: Scan[], findings: Finding[]) {
  const map = new Map<string, any>();
  const customAssets = readStore<any[]>('custom_assets', []);
  for (const ca of customAssets) {
    map.set(ca.id, ca);
  }

  for (const sc of scans) {
    const target = sc.scope?.target || sc.name || 'target';
    const host = extractHost(target);
    const id = stableAssetId(host);
    const isLocal = /127\.0\.0\.1|localhost/i.test(host);
    const tr = sc.tool_results || {};
    const scanPorts: string[] = [];
    for (const tool of ['nmap', 'naabu']) {
      for (const p of tr?.[tool]?.parsed_data?.open_ports || []) {
        const label = typeof p === 'object' ? `${p.port}/${p.protocol || 'tcp'}` : String(p);
        if (label && !scanPorts.includes(label)) scanPorts.push(label);
      }
    }

    if (!map.has(id)) {
      map.set(id, {
        id,
        name: host,
        hostname_or_url: target,
        asset_type: target.startsWith('http') ? 'WEB_APPLICATION' : 'SERVER',
        criticality: 'HIGH',
        environment: isLocal ? 'DEVELOPMENT' : 'PRODUCTION',
        data_classification: 'CONFIDENTIAL',
        internet_exposed: !isLocal,
        business_value: isLocal ? 150000 : 750000,
        financial_dependency_factor: isLocal ? 0.3 : 0.8,
        active_controls: [],
        open_ports: scanPorts.slice(0, 20),
        scan_ids: [sc.id],
        source: 'argolock_scan',
      });
    }

    for (const tool of ['subfinder', 'amass']) {
      for (const sd of (tr?.[tool]?.parsed_data?.subdomains || []).slice(0, 12)) {
        const subHost = extractHost(typeof sd === 'object' ? sd.subdomain : String(sd));
        if (!subHost || subHost === host) continue;
        const subId = stableAssetId(subHost);
        if (!map.has(subId)) {
          map.set(subId, {
            id: subId,
            name: subHost,
            hostname_or_url: subHost,
            asset_type: 'WEB_APPLICATION',
            criticality: 'MEDIUM',
            environment: 'PRODUCTION',
            data_classification: 'INTERNAL',
            internet_exposed: true,
            business_value: 350000,
            financial_dependency_factor: 0.45,
            active_controls: [],
            open_ports: [],
            scan_ids: [sc.id],
            parent_asset_id: id,
            source: `argolock_${tool}`,
          });
        }
      }
    }
  }

  for (const f of findings) {
    if (f.false_positive) continue;
    const host = extractHost(f.affected_endpoint || scans[0]?.scope?.target || 'target');
    const id = stableAssetId(host);
    const isLocal = /127\.0\.0\.1|localhost/i.test(host);
    if (!map.has(id)) {
      map.set(id, {
        id,
        name: host,
        hostname_or_url: f.affected_endpoint || host,
        asset_type: (f.affected_endpoint || '').toLowerCase().includes('/api') ? 'API_SERVICE' : 'WEB_APPLICATION',
        criticality: ['critical', 'high'].includes((f.severity || '').toLowerCase()) ? 'HIGH' : 'MEDIUM',
        environment: isLocal ? 'DEVELOPMENT' : 'PRODUCTION',
        data_classification: 'CONFIDENTIAL',
        internet_exposed: !isLocal,
        business_value: 600000,
        financial_dependency_factor: 0.75,
        active_controls: [],
        scan_ids: f.scan_id ? [f.scan_id] : [],
        source: 'argolock_finding',
      });
    }
  }

  return Array.from(map.values());
}

export function addClientAsset(payload: Record<string, any>) {
  const custom = readStore<any[]>('custom_assets', []);
  const asset = {
    id: `asset-${Date.now().toString(36)}`,
    name: payload.name,
    hostname_or_url: payload.hostname_or_url,
    asset_type: payload.asset_type || 'WEB_APPLICATION',
    criticality: payload.criticality || 'HIGH',
    environment: payload.environment || 'PRODUCTION',
    data_classification: payload.data_classification || 'CONFIDENTIAL',
    internet_exposed: payload.internet_exposed ?? true,
    business_value: Number(payload.business_value || 500000),
    financial_dependency_factor: 0.75,
    active_controls: payload.active_controls || [],
    source: 'manual',
  };
  custom.unshift(asset);
  writeStore('custom_assets', custom);
  return asset;
}

const SEV_CVSS: Record<string, number> = {
  critical: 9.5,
  high: 7.8,
  medium: 5.3,
  low: 3.1,
  info: 1.0,
};

export function evaluateAssessments(scans: Scan[], findings: Finding[]) {
  const assets = buildAssetsFromScansAndFindings(scans, findings);
  const byId = new Map(assets.map(a => [a.id, a]));
  const activeFindings = findings.filter(f => !f.false_positive);

  return activeFindings
    .map(f => {
      const host = extractHost(f.affected_endpoint || scans[0]?.scope?.target || 'target');
      const asset = byId.get(stableAssetId(host)) || assets[0] || {
        id: 'asset-default',
        name: host,
        criticality: 'HIGH',
        environment: 'PRODUCTION',
        data_classification: 'CONFIDENTIAL',
        internet_exposed: true,
        business_value: 500000,
      };
      const sev = (f.severity || 'medium').toLowerCase();
      const cvss = f.cvss_score && f.cvss_score > 0 ? Math.min(10, f.cvss_score) : (SEV_CVSS[sev] ?? 5.0);
      const cvssNorm = Math.round(cvss * 10 * 100) / 100;

      const text = `${f.title || ''} ${f.description || ''}`.toLowerCase();
      const tags = (f.tags || []).join(' ').toLowerCase();
      const isKev = tags.includes('kev') || tags.includes('cisa');
      let exploitNorm = isKev ? 95 : f.poc || f.confirmed ? 85 : 45;
      if (/rce|remote code|sql injection|sqli|command injection/.test(text)) {
        exploitNorm = Math.min(100, exploitNorm + 10);
      }

      const critMap: Record<string, number> = { LOW: 25, MEDIUM: 50, HIGH: 75, CRITICAL: 100 };
      const critNorm = critMap[asset.criticality] ?? 75;
      const exposureNorm = asset.internet_exposed ? 100 : 40;
      const confNorm = f.confirmed ? 92 : 68;
      const bizImpactNorm = asset.environment === 'DEVELOPMENT' ? 35 : 78;
      const controlGapNorm = 100;

      const factors = [
        { name: 'CVSS', raw_value: cvss.toFixed(1), value: cvssNorm, weight: 0.25, contribution: +(cvssNorm * 0.25).toFixed(2) },
        { name: 'EXPLOITABILITY', raw_value: f.confirmed || f.poc ? 'YES' : 'UNKNOWN', value: exploitNorm, weight: 0.20, contribution: +(exploitNorm * 0.20).toFixed(2) },
        { name: 'ASSET_CRITICALITY', raw_value: asset.criticality, value: critNorm, weight: 0.20, contribution: +(critNorm * 0.20).toFixed(2) },
        { name: 'EXPOSURE', raw_value: asset.internet_exposed ? 'INTERNET' : 'INTERNAL', value: exposureNorm, weight: 0.10, contribution: +(exposureNorm * 0.10).toFixed(2) },
        { name: 'VALIDATION_CONFIDENCE', raw_value: (confNorm / 100).toFixed(2), value: confNorm, weight: 0.10, contribution: +(confNorm * 0.10).toFixed(2) },
        { name: 'BUSINESS_IMPACT', raw_value: asset.data_classification, value: bizImpactNorm, weight: 0.10, contribution: +(bizImpactNorm * 0.10).toFixed(2) },
        { name: 'CONTROL_GAP', raw_value: `Gap ${controlGapNorm}%`, value: controlGapNorm, weight: 0.05, contribution: +(controlGapNorm * 0.05).toFixed(2) },
      ];

      const score = +Math.min(100, Math.max(0, factors.reduce((s, x) => s + x.contribution, 0))).toFixed(1);
      const risk_level =
        score <= 20 ? 'LOW' :
        score <= 40 ? 'MEDIUM' :
        score <= 60 ? 'HIGH' :
        score <= 80 ? 'VERY_HIGH' : 'CRITICAL';

      const explanation: string[] = [];
      if (cvss >= 9) explanation.push(`Technical severity is critical (CVSS ${cvss.toFixed(1)}).`);
      else if (cvss >= 7) explanation.push(`Technical severity is high (CVSS ${cvss.toFixed(1)}).`);
      if (f.confirmed || f.poc) explanation.push('Verified PoC / functional exploit evidence observed.');
      if (asset.internet_exposed) explanation.push('Asset is directly exposed to the public Internet.');
      explanation.push('No compensating defensive control override recorded.');

      return {
        id: `risk-${f.id}`,
        scan_id: f.scan_id,
        finding_id: f.id,
        finding_title: f.title,
        asset_id: asset.id,
        asset_name: asset.name,
        cve_id: f.cve_ids?.[0] || null,
        cvss_score: cvss,
        final_risk_score: score,
        risk_level,
        risk_method: 'CONTEXTUAL_WEIGHTED',
        risk_model_version: '2.0',
        likelihood_score: exploitNorm,
        impact_score: bizImpactNorm,
        exposure_score: exposureNorm,
        exploitability_score: exploitNorm,
        validation_score: f.confirmed ? 95 : 65,
        control_score: 0,
        business_criticality_score: critNorm,
        factors_snapshot: factors,
        explanation,
      };
    })
    .sort((a, b) => b.final_risk_score - a.final_risk_score);
}

// ── Monte Carlo Financial Simulation ──────────────────────────────────────────

export function runClientMonteCarlo(
  scans: Scan[],
  findings: Finding[],
  params: {
    scan_id?: string;
    asset_id?: string;
    simulation_count?: number;
    random_seed?: number;
    risk_score_override?: number;
    custom_annual_probability?: number;
  } = {}
) {
  const profile = getClientProfile();
  const assets = buildAssetsFromScansAndFindings(scans, findings);
  const assessments = evaluateAssessments(scans, findings);
  const asset = assets.find(a => a.id === params.asset_id) || assets[0] || {
    id: 'asset-org',
    name: 'Primary Infrastructure',
    criticality: 'HIGH',
    environment: 'PRODUCTION',
    data_classification: 'CONFIDENTIAL',
    internet_exposed: true,
    financial_dependency_factor: 0.75,
  };

  const riskScore =
    params.risk_score_override ??
    (assessments.length ? Math.max(...assessments.map(a => a.final_risk_score)) : 45);

  const critScaleMap: Record<string, number> = { LOW: 1, MEDIUM: 2, HIGH: 4, CRITICAL: 8 };
  const critScale = critScaleMap[asset.criticality] ?? 4;
  const dtBase: Record<string, [number, number, number]> = {
    LOW: [0.5, 2, 6],
    MEDIUM: [1, 4, 12],
    HIGH: [2, 8, 24],
    CRITICAL: [4, 16, 48],
  };
  const [dMin0, dMode0, dMax0] = dtBase[asset.criticality] || [2, 8, 24];
  const envMult = asset.environment === 'PRODUCTION' ? 1.25 : 0.6;
  const dtMin = +(dMin0 * envMult).toFixed(2);
  const dtMode = +(dMode0 * envMult * (asset.internet_exposed ? 1.2 : 1)).toFixed(2);
  const dtMax = +(dMax0 * envMult * (asset.internet_exposed ? 1.25 : 1)).toFixed(2);

  const hourlyRev = profile.hourly_revenue || profile.annual_revenue / (profile.operating_days_per_year * profile.hours_per_day);
  const depFactor = asset.financial_dependency_factor ?? 0.75;
  const respRate = profile.incident_response_hourly_cost || 250;
  const recRate = profile.backup_recovery_hourly_cost || 180;
  const affectedEmps = Math.max(1, Math.floor((profile.employee_count || 100) * (asset.criticality === 'CRITICAL' ? 0.2 : 0.05)));
  const breachProbBase = asset.data_classification === 'RESTRICTED' ? 0.65 : asset.data_classification === 'CONFIDENTIAL' ? 0.4 : 0.15;
  const breachProb = +Math.min(1, breachProbBase * (riskScore / 60)).toFixed(2);
  const recordsExposed = Math.max(100, Math.floor((profile.customer_count || 1000) * 0.5));
  const modeBreach = recordsExposed * (profile.cost_per_record || 165);
  const modeRev = hourlyRev * dtMode * depFactor;
  const maxRev = hourlyRev * dtMax * depFactor;
  const modeRec = 50 * recRate * critScale;

  const factors = [
    { factor_type: 'DOWNTIME', distribution_type: 'TRIANGULAR', minimum_value: dtMin, most_likely_value: dtMode, maximum_value: dtMax, probability: 1 },
    { factor_type: 'REVENUE_LOSS', distribution_type: 'TRIANGULAR', minimum_value: +(hourlyRev * dtMin * depFactor).toFixed(2), most_likely_value: +modeRev.toFixed(2), maximum_value: +maxRev.toFixed(2), probability: 1 },
    { factor_type: 'INCIDENT_RESPONSE', distribution_type: 'TRIANGULAR', minimum_value: 15 * respRate, most_likely_value: 40 * respRate, maximum_value: 100 * respRate, probability: 1 },
    { factor_type: 'FORENSICS', distribution_type: 'TRIANGULAR', minimum_value: 10 * respRate, most_likely_value: 25 * respRate, maximum_value: 60 * respRate, probability: 1 },
    { factor_type: 'RECOVERY', distribution_type: 'TRIANGULAR', minimum_value: 20 * recRate * critScale, most_likely_value: modeRec, maximum_value: 120 * recRate * critScale, probability: 1 },
    { factor_type: 'EMPLOYEE_PRODUCTIVITY', distribution_type: 'TRIANGULAR', minimum_value: +(affectedEmps * dtMin * profile.average_hourly_employee_cost * 0.5).toFixed(2), most_likely_value: +(affectedEmps * dtMode * profile.average_hourly_employee_cost * 0.75).toFixed(2), maximum_value: +(affectedEmps * dtMax * profile.average_hourly_employee_cost).toFixed(2), probability: 1 },
    { factor_type: 'DATA_BREACH', distribution_type: 'TRIANGULAR', minimum_value: modeBreach * 0.5, most_likely_value: modeBreach, maximum_value: modeBreach * 2.5, probability: breachProb },
    { factor_type: 'REGULATORY', distribution_type: 'TRIANGULAR', minimum_value: 0, most_likely_value: modeBreach * 0.25, maximum_value: modeBreach * 0.75, probability: +(breachProb * 0.5).toFixed(2) },
    { factor_type: 'CUSTOMER_COMPENSATION', distribution_type: 'TRIANGULAR', minimum_value: 0, most_likely_value: Math.floor(recordsExposed * 0.2) * profile.average_customer_value * 0.05, maximum_value: Math.floor(recordsExposed * 0.5) * profile.average_customer_value * 0.05, probability: +(breachProb * 0.6).toFixed(2) },
    { factor_type: 'THIRD_PARTY', distribution_type: 'TRIANGULAR', minimum_value: 20 * recRate * critScale * 0.2, most_likely_value: modeRec * 0.35, maximum_value: 120 * recRate * critScale * 0.5, probability: 0.75 },
    { factor_type: 'REPUTATIONAL', distribution_type: 'TRIANGULAR', minimum_value: 0, most_likely_value: +(modeRev * 0.2).toFixed(2), maximum_value: +(maxRev * 0.5).toFixed(2), probability: 0.5 },
  ];

  const count = Math.max(1000, Math.min(50000, params.simulation_count || 10000));
  const seed = params.random_seed ?? 42;
  const rng = createRng(seed);

  const totals = new Float64Array(count);
  const sums: Record<string, number> = {};
  for (const f of factors) {
    if (f.factor_type !== 'DOWNTIME') sums[f.factor_type] = 0;
  }

  for (let i = 0; i < count; i++) {
    let iterSum = 0;
    for (const f of factors) {
      if (f.factor_type === 'DOWNTIME') continue;
      if (f.probability < 1 && rng() >= f.probability) continue;
      const v = sampleTriangular(rng, f.minimum_value, f.most_likely_value, f.maximum_value);
      sums[f.factor_type] += v;
      iterSum += v;
    }
    totals[i] = iterSum;
  }

  const sorted = Array.from(totals).sort((a, b) => a - b);
  const pct = (p: number) => +sorted[Math.floor(p * (count - 1))].toFixed(2);
  const expected = +(sorted.reduce((a, b) => a + b, 0) / count).toFixed(2);

  const numBins = 15;
  const minLoss = sorted[0];
  const maxLoss = sorted[count - 1];
  const binW = maxLoss > minLoss ? (maxLoss - minLoss) / numBins : 1;
  const freqs = new Array(numBins).fill(0);
  for (const v of sorted) {
    const idx = Math.min(numBins - 1, Math.floor((v - minLoss) / binW));
    freqs[idx]++;
  }
  const histogram = freqs.map((frequency, i) => {
    const s = minLoss + i * binW;
    const e = s + binW;
    return {
      bin_start: +s.toFixed(2),
      bin_end: +e.toFixed(2),
      label: `${Math.round(s / 1000)}k-${Math.round(e / 1000)}k`,
      frequency,
    };
  });

  let annProb: number;
  let band: string;
  if (params.custom_annual_probability !== undefined) {
    annProb = Math.max(0, Math.min(1, params.custom_annual_probability));
    band = 'CUSTOM';
  } else if (riskScore <= 20) { annProb = 0.05; band = 'VERY_LOW'; }
  else if (riskScore <= 40) { annProb = 0.15; band = 'LOW'; }
  else if (riskScore <= 60) { annProb = 0.35; band = 'MODERATE'; }
  else if (riskScore <= 80) { annProb = 0.65; band = 'HIGH'; }
  else { annProb = 0.90; band = 'VERY_HIGH'; }

  const simRecord = {
    id: `sim-${Date.now().toString(36)}`,
    scan_id: params.scan_id || null,
    asset_id: asset.id,
    asset_name: asset.name,
    currency: profile.currency,
    risk_score_used: +riskScore.toFixed(1),
    simulation_count: count,
    random_seed: seed,
    expected_loss: expected,
    minimum_loss: +minLoss.toFixed(2),
    maximum_loss: +maxLoss.toFixed(2),
    p10_loss: pct(0.1),
    p25_loss: pct(0.25),
    p50_loss: pct(0.5),
    p75_loss: pct(0.75),
    p90_loss: pct(0.9),
    p95_loss: pct(0.95),
    annual_probability: annProb,
    annual_expected_loss: +(annProb * expected).toFixed(2),
    frequency_band: band,
    ale_explanation: `${annProb} incidents/year derived from contextual risk score ${riskScore.toFixed(1)}.`,
    downtime_hours: {
      minimum: dtMin,
      most_likely: dtMode,
      maximum: dtMax,
      explanation: `Estimated from ${asset.criticality} criticality in ${asset.environment}.`,
    },
    factors_summary: factors.map(f => {
      const mean = f.factor_type === 'DOWNTIME' ? dtMode : +(sums[f.factor_type] / count).toFixed(2);
      const contrib = f.factor_type !== 'DOWNTIME' && expected > 0 ? +((mean / expected) * 100).toFixed(2) : 0;
      return { ...f, expected_value: mean, contribution_percentage: contrib };
    }),
    histogram,
    created_at: new Date().toISOString(),
  };

  const history = readStore<any[]>('simulations', []);
  history.unshift(simRecord);
  writeStore('simulations', history.slice(0, 10));
  return simRecord;
}

export function listClientSimulations(scanId?: string) {
  const all = readStore<any[]>('simulations', []);
  return scanId ? all.filter(s => s.scan_id === scanId) : all.filter(s => !s.scan_id);
}

// ── Attack Paths & Threat Scenarios ───────────────────────────────────────────

export function computeClientAttackPaths(scans: Scan[], findings: Finding[]) {
  const assets = buildAssetsFromScansAndFindings(scans, findings);
  const active = findings.filter(f => !f.false_positive);
  const nodes: any[] = [
    { node_id: 'INTERNET', node_type: 'ENTRY_POINT', label: 'Public Internet', is_entry_point: true, risk_score: 100 },
  ];
  const edges: any[] = [];
  const paths: any[] = [];
  const cpCounts = new Map<string, { node_id: string; node_label: string; node_type: string; affected_paths_count: number; critical_paths_count: number; score_sum: number }>();

  for (const a of assets) {
    const nid = `ASSET_${a.id}`;
    nodes.push({ node_id: nid, node_type: 'ASSET', label: a.name, asset_id: a.id, risk_score: 75 });
    if (a.internet_exposed) {
      edges.push({ source_id: 'INTERNET', destination_id: nid, edge_type: 'REACHES', probability: 1, confidence: 1, is_blocked: false });
    }
  }
  nodes.push({ node_id: 'SERVICE_CORE', node_type: 'BUSINESS_SERVICE', label: 'Core Application & Data Services', risk_score: 100 });

  active.slice(0, 20).forEach((f, idx) => {
    const host = extractHost(f.affected_endpoint || scans[0]?.scope?.target || 'target');
    const asset = assets.find(a => a.id === stableAssetId(host)) || assets[0];
    if (!asset) return;
    const sev = (f.severity || 'medium').toUpperCase();
    const vulnId = `VULN_${f.id}`;
    const assetNid = `ASSET_${asset.id}`;
    const prob = sev === 'CRITICAL' ? 0.88 : sev === 'HIGH' ? 0.72 : 0.48;
    const conf = f.confirmed ? 0.92 : 0.75;
    nodes.push({ node_id: vulnId, node_type: 'VULNERABILITY', label: `${f.title.slice(0, 44)} (${sev})`, risk_score: sev === 'CRITICAL' ? 95 : 75 });
    edges.push({ source_id: assetNid, destination_id: vulnId, edge_type: 'EXPLOITS', probability: prob, confidence: conf, is_blocked: false });
    edges.push({ source_id: vulnId, destination_id: 'SERVICE_CORE', edge_type: 'ACCESSES', probability: 0.85, confidence: conf, is_blocked: false });

    const likelihood = +(prob * 0.85).toFixed(3);
    const score = +(likelihood * 100 * (0.7 + 0.3 * conf * conf)).toFixed(1);
    paths.push({
      id: `path-${idx + 1}`,
      node_ids: ['INTERNET', assetNid, vulnId, 'SERVICE_CORE'],
      node_labels: ['Public Internet', asset.name, f.title.slice(0, 40), 'Core Application & Data Services'],
      path_score: score,
      likelihood,
      impact: 100,
      confidence: +(conf * conf).toFixed(3),
      path_length: 4,
      status: conf >= 0.75 ? 'HIGH_CONFIDENCE' : 'POSSIBLE',
      is_blocked: false,
      target_node: 'Core Application & Data Services',
    });

    const cp = cpCounts.get(assetNid) || { node_id: assetNid, node_label: asset.name, node_type: 'ASSET', affected_paths_count: 0, critical_paths_count: 0, score_sum: 0 };
    cp.affected_paths_count++;
    if (score >= 60) cp.critical_paths_count++;
    cp.score_sum += score;
    cpCounts.set(assetNid, cp);
  });

  paths.sort((a, b) => b.path_score - a.path_score);
  const totalScore = paths.reduce((s, p) => s + p.path_score, 0) || 1;
  const chokepoints = Array.from(cpCounts.values())
    .map(c => ({ ...c, risk_reduction_potential: +Math.min(1, c.score_sum / totalScore).toFixed(3) }))
    .sort((a, b) => b.affected_paths_count - a.affected_paths_count);

  const sims = listClientSimulations();
  const baseExp = sims[0]?.expected_loss || 125000;
  const threat_scenarios = paths.slice(0, 6).map((p, i) => ({
    id: `scen-${i + 1}`,
    name: `Multi-Hop Intrusion via ${p.node_labels[2]}`,
    description: `Adversary enters via Public Internet -> ${p.node_labels[1]}, exploits ${p.node_labels[2]}, and compromises Core Services.`,
    attacker_profile: 'EXTERNAL_ATTACKER',
    techniques: ['T1190', 'T1068', 'T1021'],
    risk_score: p.path_score,
    expected_loss: +((baseExp * p.path_score) / 100).toFixed(2),
  }));

  return {
    summary: {
      total_nodes: nodes.length,
      total_edges: edges.length,
      total_paths: paths.length,
      critical_paths: paths.filter(p => p.path_score >= 60).length,
      blocked_paths: 0,
      chokepoint_count: chokepoints.length,
    },
    nodes,
    edges,
    paths,
    chokepoints,
    threat_scenarios,
    generated_at: new Date().toISOString(),
  };
}

// ── Investment Portfolio Optimization ─────────────────────────────────────────

export function runClientOptimization(
  scans: Scan[],
  findings: Finding[],
  params: { budget: number; algorithm: 'KNAPSACK' | 'GREEDY' }
) {
  const profile = getClientProfile();
  const assessments = evaluateAssessments(scans, findings);
  const sims = listClientSimulations();
  const portfolioAle = sims[0]?.annual_expected_loss || 180000;
  const sumScores = assessments.slice(0, 20).reduce((s, a) => s + a.final_risk_score, 0) || 1;

  const candidates = assessments.slice(0, 25).map(a => {
    const t = a.finding_title.toLowerCase();
    const remType = /sql|xss|rce|inject/.test(t) ? 'PATCH' : /tls|header|cors|cookie/.test(t) ? 'CONFIGURATION_CHANGE' : 'VIRTUAL_PATCH';
    const cost = remType === 'PATCH' ? 6500 : remType === 'CONFIGURATION_CHANGE' ? 2500 : 4500;
    const shareLoss = Math.max(5000, portfolioAle * (a.final_risk_score / sumScores));
    const lossReduction = +(shareLoss * (remType === 'PATCH' ? 0.85 : 0.7)).toFixed(2);
    const roi = +(((lossReduction - cost) / cost) * 100).toFixed(1);
    return {
      action_id: `act-${a.finding_id}`,
      title: `Remediate: ${a.finding_title}`,
      action_type: 'REMEDIATION',
      remediation_type: remType,
      cost,
      expected_loss_reduction: lossReduction,
      risk_reduction: +(a.final_risk_score * 0.75).toFixed(1),
      roi,
      priority_score: a.final_risk_score,
      attack_paths_reduced: 1,
      justifications: a.explanation.slice(0, 2),
    };
  });

  const solve = (bgt: number, algo: 'KNAPSACK' | 'GREEDY') => {
    if (algo === 'GREEDY') {
      const sorted = [...candidates].sort((a, b) => (b.expected_loss_reduction / b.cost) - (a.expected_loss_reduction / a.cost));
      let rem = bgt;
      const sel: typeof candidates = [];
      for (const c of sorted) {
        if (c.cost <= rem) { sel.push(c); rem -= c.cost; }
      }
      return sel;
    }
    const scale = Math.max(100, bgt / 400);
    const cap = Math.max(1, Math.min(500, Math.floor(bgt / scale)));
    const dp = new Array(cap + 1).fill(0);
    const sets: number[][] = Array.from({ length: cap + 1 }, () => []);
    candidates.forEach((item, idx) => {
      const w = Math.max(1, Math.floor(item.cost / scale));
      if (w > cap) return;
      for (let j = cap; j >= w; j--) {
        if (dp[j - w] + item.expected_loss_reduction > dp[j]) {
          dp[j] = dp[j - w] + item.expected_loss_reduction;
          sets[j] = [...sets[j - w], idx];
        }
      }
    });
    return sets[cap].map(i => candidates[i]);
  };

  const currentLoss = Math.max(portfolioAle, candidates.reduce((s, c) => s + c.expected_loss_reduction, 0) * 1.15);
  const summarize = (sel: typeof candidates) => {
    const totalCost = sel.reduce((s, c) => s + c.cost, 0);
    const lossRed = Math.min(currentLoss, +sel.reduce((s, c) => s + c.expected_loss_reduction, 0).toFixed(2));
    const roi = totalCost > 0 ? +(((lossRed - totalCost) / totalCost) * 100).toFixed(1) : 0;
    return {
      selected_actions: sel,
      total_cost: totalCost,
      expected_loss_before: +currentLoss.toFixed(2),
      expected_loss_after: +Math.max(0, currentLoss - lossRed).toFixed(2),
      expected_loss_reduction: lossRed,
      roi,
      risk_reduction_per_unit_cost: totalCost > 0 ? +(lossRed / totalCost).toFixed(2) : 0,
      critical_paths_reduced: sel.length,
    };
  };

  const opt = summarize(solve(params.budget, params.algorithm));
  const strategies = [
    { strategy_name: 'Lowest Cost (Quick Wins)', strategy_key: 'LOWEST_COST', description: 'High-efficiency quick wins at 50% budget.', ...summarize(solve(params.budget * 0.5, 'GREEDY')), actions_count: solve(params.budget * 0.5, 'GREEDY').length },
    { strategy_name: 'Maximum Risk Reduction', strategy_key: 'MAX_RISK_REDUCTION', description: '0/1 Knapsack optimization for maximum loss reduction.', ...summarize(solve(params.budget, 'KNAPSACK')), actions_count: solve(params.budget, 'KNAPSACK').length },
    { strategy_name: 'Maximum ROI', strategy_key: 'MAX_ROI', description: 'Highest return per unit spent.', ...summarize(solve(params.budget, 'GREEDY')), actions_count: solve(params.budget, 'GREEDY').length },
    { strategy_name: 'Balanced Security Portfolio', strategy_key: 'BALANCED', description: '85% budget allocation retaining 15% contingency.', ...summarize(solve(params.budget * 0.85, 'KNAPSACK')), actions_count: solve(params.budget * 0.85, 'KNAPSACK').length },
  ];

  const maxBgt = Math.max(params.budget * 1.5, candidates.reduce((s, c) => s + c.cost, 0), 50000);
  const budget_curve = Array.from({ length: 8 }, (_, idx) => {
    const b = +(((idx + 1) * maxBgt) / 8).toFixed(2);
    const s = summarize(solve(b, 'KNAPSACK'));
    return { budget: b, total_cost: s.total_cost, expected_loss_reduction: s.expected_loss_reduction, roi: s.roi, actions_count: s.selected_actions.length };
  });

  return {
    currency: profile.currency,
    budget: params.budget,
    algorithm: params.algorithm,
    optimization: opt,
    strategies,
    budget_curve,
    diminishing_returns_inflection_budget: null,
  };
}

// ── Compliance Frameworks & Risk Register ─────────────────────────────────────

const FRAMEWORKS = [
  {
    id: 'iso-27001-2022', name: 'ISO/IEC 27001', version: '2022', code: 'ISO-27001',
    controls: [
      { id: 'ISO-A.8.8', title: 'Management of Technical Vulnerabilities', category: 'Technological', kw: ['injection', 'a06', 'vulnerable', 'cve'] },
      { id: 'ISO-A.8.24', title: 'Use of Cryptography & TLS Enforcement', category: 'Technological', kw: ['a02', 'crypto', 'tls', 'ssl', 'hsts'] },
      { id: 'ISO-A.8.3', title: 'Information Access Restriction & RBAC', category: 'Access Control', kw: ['a01', 'access', 'idor', 'auth'] },
      { id: 'ISO-A.8.20', title: 'Network Security & Boundary Segmentation', category: 'Network', kw: ['ssrf', 'a10', 'port', 'cors', 'x-frame'] },
    ],
  },
  {
    id: 'nist-csf-2', name: 'NIST Cybersecurity Framework', version: '2.0', code: 'NIST-CSF',
    controls: [
      { id: 'NIST-ID.RA-01', title: 'Asset Vulnerabilities Identified & Validated', category: 'Identify', kw: ['cve', 'a06'] },
      { id: 'NIST-PR.DS-02', title: 'Data-in-Transit Protection (TLS/HSTS)', category: 'Protect', kw: ['a02', 'tls', 'hsts'] },
      { id: 'NIST-PR.PS-01', title: 'Secure Configuration Baseline Management', category: 'Protect', kw: ['a05', 'misconfig', 'header', 'x-frame', 'cors'] },
    ],
  },
  {
    id: 'soc-2-type-2', name: 'SOC 2 Type II', version: '2023', code: 'SOC-2',
    controls: [
      { id: 'SOC2-CC6.1', title: 'Logical Access Security & Authentication', category: 'Common Criteria', kw: ['a01', 'a07', 'auth', 'idor'] },
      { id: 'SOC2-CC6.6', title: 'External Boundary & Injection Protection', category: 'Common Criteria', kw: ['a03', 'injection', 'xss', 'sqli', 'header'] },
      { id: 'SOC2-CC7.1', title: 'Vulnerability Detection & Patch Remediation', category: 'Operations', kw: ['a06', 'cve'] },
    ],
  },
  {
    id: 'pci-dss-4', name: 'PCI DSS', version: '4.0', code: 'PCI-DSS',
    controls: [
      { id: 'PCI-4.2.1', title: 'Strong Cryptography for Public Networks', category: 'Requirement 4', kw: ['a02', 'tls', 'ssl'] },
      { id: 'PCI-6.2.4', title: 'Prevent Injection & Cross-Site Attacks', category: 'Requirement 6', kw: ['a03', 'sqli', 'xss'] },
      { id: 'PCI-11.3.1', title: 'Internal & External Vulnerability Scanning', category: 'Requirement 11', kw: ['a05', 'misconfig', 'header'] },
    ],
  },
  {
    id: 'cis-controls-v8', name: 'CIS Critical Security Controls', version: 'v8', code: 'CIS-v8',
    controls: [
      { id: 'CIS-4.1', title: 'Secure Configuration for Enterprise Assets', category: 'Configuration', kw: ['a05', 'misconfig', 'header', 'x-frame'] },
      { id: 'CIS-7.1', title: 'Continuous Vulnerability Management', category: 'Vulnerability', kw: ['a06', 'cve'] },
      { id: 'CIS-16.1', title: 'Application Software Security', category: 'AppSec', kw: ['a03', 'xss', 'sqli'] },
    ],
  },
  {
    id: 'gdpr', name: 'EU GDPR', version: '2018', code: 'GDPR',
    controls: [
      { id: 'GDPR-Art32-1a', title: 'Encryption & Pseudonymisation', category: 'Data Protection', kw: ['a02', 'crypto', 'tls'] },
      { id: 'GDPR-Art32-1b', title: 'Confidentiality & Integrity of Processing', category: 'Resilience', kw: ['a01', 'a03', 'sqli', 'idor'] },
    ],
  },
];

export function computeClientCompliance(findings: Finding[]) {
  const overrides = readStore<Record<string, boolean>>('ctrl_overrides', {});
  const active = findings.filter(f => !f.false_positive);
  let total = 0;
  let impl = 0;
  let gaps = 0;
  let critGaps = 0;

  const frameworks = FRAMEWORKS.map(fw => {
    let fwImpl = 0;
    let fwGaps = 0;
    const controls = fw.controls.map(c => {
      const matched = active.filter(f => {
        const hay = `${f.title} ${f.owasp_category} ${f.description} ${(f.tags || []).join(' ')}`.toLowerCase();
        return c.kw.some(k => hay.includes(k));
      });
      const hasHigh = matched.some(m => ['critical', 'high'].includes((m.severity || '').toLowerCase()));
      const implemented = c.id in overrides ? overrides[c.id] : !hasHigh;
      const hasCrit = matched.some(m => (m.severity || '').toLowerCase() === 'critical');
      const status = implemented ? 'IMPLEMENTED' : hasCrit ? 'CRITICAL_GAP' : 'GAP_DETECTED';
      total++;
      if (implemented) { fwImpl++; impl++; }
      else { fwGaps++; gaps++; if (status === 'CRITICAL_GAP') critGaps++; }
      return {
        control_id: c.id,
        framework_id: fw.id,
        framework_code: fw.code,
        title: c.title,
        category: c.category,
        implemented,
        status,
        linked_findings_count: matched.length,
      };
    });
    const pct = fw.controls.length ? +((fwImpl / fw.controls.length) * 100).toFixed(1) : 100;
    return { ...fw, total_controls: fw.controls.length, implemented_controls: fwImpl, gaps_count: fwGaps, compliance_pct: pct, controls };
  });

  return {
    summary: {
      overall_compliance_pct: total ? +((impl / total) * 100).toFixed(1) : 100,
      total_controls: total,
      implemented_controls_count: impl,
      open_gaps_count: gaps,
      critical_gaps_count: critGaps,
      frameworks_count: frameworks.length,
      findings_evaluated: active.length,
    },
    frameworks,
  };
}

export function toggleClientControl(controlId: string, implemented: boolean) {
  const overrides = readStore<Record<string, boolean>>('ctrl_overrides', {});
  overrides[controlId] = implemented;
  writeStore('ctrl_overrides', overrides);
  return { control_id: controlId, implemented };
}

export function getClientRiskRegister(scans: Scan[], findings: Finding[]) {
  const saved = readStore<any[] | null>('risk_register', null);
  if (saved) return saved;
  const assessments = evaluateAssessments(scans, findings);
  const items = assessments
    .filter(a => a.final_risk_score >= 55)
    .map(a => ({
      id: `reg-${a.finding_id}`,
      title: a.finding_title,
      asset_name: a.asset_name,
      risk_score: a.final_risk_score,
      risk_level: a.risk_level,
      status: 'OPEN',
      owner: 'Security Team',
      mitigation_plan: 'Remediate finding and verify compensating controls via ArgoLock retest.',
    }));
  writeStore('risk_register', items);
  return items;
}

export function createClientRiskRegisterItem(payload: Record<string, any>, scans: Scan[], findings: Finding[]) {
  const list = getClientRiskRegister(scans, findings);
  const item = {
    id: `reg-${Date.now().toString(36)}`,
    title: payload.title,
    asset_name: payload.asset_name || 'Enterprise Asset',
    risk_score: Number(payload.risk_score || 65),
    risk_level: payload.risk_level || 'HIGH',
    status: 'OPEN',
    owner: payload.owner || 'Security Team',
    mitigation_plan: payload.mitigation_plan || '',
  };
  list.unshift(item);
  writeStore('risk_register', list);
  return item;
}

export function updateClientRiskRegisterItem(itemId: string, updates: Record<string, any>, scans: Scan[], findings: Finding[]) {
  const list = getClientRiskRegister(scans, findings);
  const idx = list.findIndex(r => r.id === itemId);
  if (idx >= 0) {
    list[idx] = { ...list[idx], ...updates };
    writeStore('risk_register', list);
    return list[idx];
  }
  return null;
}

// ── SOC & SOAR Playbooks ──────────────────────────────────────────────────────

const CLIENT_PLAYBOOKS = [
  {
    id: 'pb-ransomware-01',
    name: 'Ransomware & Active C2 Ingress Containment',
    description: 'Blocks suspicious ingress IPs on edge WAF, isolates affected hosts, revokes active tokens.',
    category: 'Ransomware / C2',
    estimated_risk_reduction_pct: 65,
    steps: [
      { step_number: 1, name: 'Block Ingress IP on Edge WAF', action_type: 'BLOCK_IP', requires_approval: false },
      { step_number: 2, name: 'Isolate Compromised Host Interface', action_type: 'ISOLATE_ASSET', requires_approval: true },
      { step_number: 3, name: 'Revoke Service Account Sessions', action_type: 'REVOKE_SESSION', requires_approval: false },
    ],
  },
  {
    id: 'pb-sqli-waf-02',
    name: 'Critical Injection / RCE Virtual Patching',
    description: 'Applies targeted WAF virtual patch signature and schedules verification retest.',
    category: 'AppSec Exploitation',
    estimated_risk_reduction_pct: 72,
    steps: [
      { step_number: 1, name: 'Deploy Virtual Patch WAF Signature', action_type: 'APPLY_WAF_RULE', requires_approval: false },
      { step_number: 2, name: 'Schedule ArgoLock Verification Retest', action_type: 'TRIGGER_RETEST', requires_approval: false },
    ],
  },
];

export function computeClientSocOverview(scans: Scan[], findings: Finding[]) {
  const existingIncidents = readStore<any[] | null>('soc_incidents', null);
  let incidents = existingIncidents;
  if (!incidents) {
    incidents = findings
      .filter(f => !f.false_positive && ['critical', 'high'].includes((f.severity || '').toLowerCase()))
      .slice(0, 25)
      .map((f, idx) => ({
        id: `inc-${f.id}`,
        incident_number: `INC-ARGO-${1000 + idx}`,
        title: f.title,
        severity: (f.severity || 'high').toUpperCase(),
        status: 'OPEN',
        asset_name: f.affected_endpoint || scans[0]?.scope?.target || 'Target Asset',
        financial_exposure: Math.round((f.cvss_score || 7.8) * 25000),
        source: 'argolock_correlation',
      }));
    writeStore('soc_incidents', incidents);
  }
  const executions = readStore<any[]>('soc_executions', []);
  const approvals = readStore<any[]>('soc_approvals', []);
  const open = incidents.filter(i => ['OPEN', 'INVESTIGATING'].includes(i.status));
  const contained = incidents.filter(i => ['CONTAINED', 'RESOLVED'].includes(i.status));

  return {
    dashboard: {
      open_incidents: open.length,
      contained_incidents: contained.length,
      total_incidents: incidents.length,
      active_playbooks: CLIENT_PLAYBOOKS.length,
      pending_approvals: approvals.filter(a => a.status === 'PENDING').length,
      recent_executions_count: executions.length,
      financial_exposure: open.reduce((s, i) => s + (i.financial_exposure || 0), 0),
    },
    metrics: {
      mttd_minutes: 4.2,
      mtta_minutes: 6.5,
      mttc_minutes: 17.8,
      mttr_minutes: 38.0,
      playbook_success_rate_pct: 100,
    },
    incidents,
    playbooks: CLIENT_PLAYBOOKS,
    executions,
    approvals,
  };
}

export function triageClientIncident(incidentId: string, decision: string, scans: Scan[], findings: Finding[]) {
  const ov = computeClientSocOverview(scans, findings);
  const inc = ov.incidents.find(i => i.id === incidentId);
  if (!inc) return null;
  inc.status = decision === 'CONFIRMED' ? 'INVESTIGATING' : decision === 'CONTAINED' ? 'CONTAINED' : decision === 'RESOLVED' ? 'RESOLVED' : 'FALSE_POSITIVE';
  writeStore('soc_incidents', ov.incidents);
  return inc;
}

export function executeClientPlaybook(playbookId: string, target: string) {
  const pb = CLIENT_PLAYBOOKS.find(p => p.id === playbookId);
  if (!pb) return null;
  const executions = readStore<any[]>('soc_executions', []);
  const approvals = readStore<any[]>('soc_approvals', []);
  const execId = `exec-${Date.now().toString(36)}`;
  let waiting = false;
  let approvalId: string | null = null;
  const steps = pb.steps.map(s => {
    if (s.requires_approval && !waiting) {
      waiting = true;
      approvalId = `appr-${Date.now().toString(36)}`;
      approvals.unshift({
        id: approvalId,
        execution_id: execId,
        playbook_name: pb.name,
        step_name: s.name,
        action_type: s.action_type,
        target,
        status: 'PENDING',
      });
      return { ...s, status: 'PENDING_APPROVAL' };
    }
    return { ...s, status: waiting ? 'QUEUED' : 'COMPLETED' };
  });
  const rec = { id: execId, playbook_name: pb.name, target, status: waiting ? 'AWAITING_APPROVAL' : 'COMPLETED', approval_id: approvalId, steps };
  executions.unshift(rec);
  writeStore('soc_executions', executions);
  writeStore('soc_approvals', approvals);
  return rec;
}

export function decideClientApproval(approvalId: string, approved: boolean) {
  const approvals = readStore<any[]>('soc_approvals', []);
  const executions = readStore<any[]>('soc_executions', []);
  const appr = approvals.find(a => a.id === approvalId);
  if (!appr) return null;
  appr.status = approved ? 'APPROVED' : 'REJECTED';
  const ex = executions.find(e => e.id === appr.execution_id);
  if (ex) {
    ex.status = approved ? 'COMPLETED' : 'CANCELLED';
    ex.steps = ex.steps.map((s: any) => s.status === 'PENDING_APPROVAL' || s.status === 'QUEUED' ? { ...s, status: approved ? 'COMPLETED' : 'CANCELLED' } : s);
  }
  writeStore('soc_approvals', approvals);
  writeStore('soc_executions', executions);
  return appr;
}

// ── Executive Overview ────────────────────────────────────────────────────────

export function computeClientExecutiveOverview(scans: Scan[], findings: Finding[], scanId?: string) {
  const profile = getClientProfile();
  const assets = buildAssetsFromScansAndFindings(scans, findings);
  const assessments = evaluateAssessments(scans, findings);
  const attack = computeClientAttackPaths(scans, findings);
  const sims = listClientSimulations(scanId);
  const sim = sims[0] || runClientMonteCarlo(scans, findings, { scan_id: scanId, simulation_count: 3000, random_seed: 42 });
  const scanTelemetry = extractScanToolTelemetry(scans);

  const scores = assessments.map(a => a.final_risk_score);
  const overall = scores.length ? +(scores.reduce((a, b) => a + b, 0) / scores.length).toFixed(1) : 0;
  const risk_level = overall >= 80 ? 'CRITICAL' : overall >= 60 ? 'HIGH' : overall >= 40 ? 'MEDIUM' : overall > 0 ? 'LOW' : 'MINIMAL';

  const dist = { CRITICAL: 0, VERY_HIGH: 0, HIGH: 0, MEDIUM: 0, LOW: 0 } as Record<string, number>;
  assessments.forEach(a => { dist[a.risk_level] = (dist[a.risk_level] || 0) + 1; });

  const factorAcc: Record<string, number[]> = {};
  assessments.forEach(a => a.factors_snapshot.forEach((f: any) => {
    factorAcc[f.name] = factorAcc[f.name] || [];
    factorAcc[f.name].push(f.contribution);
  }));
  const risk_drivers = Object.entries(factorAcc).map(([k, vals]) => ({
    driver: k.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()),
    contribution: +(vals.reduce((a, b) => a + b, 0) / vals.length).toFixed(1),
  }));

  const trend_points = scans.slice(0, 12).reverse().map((sc, i) => {
    const score = +Math.min(100, (sc.critical_count || 0) * 18 + (sc.high_count || 0) * 10 + (sc.medium_count || 0) * 4).toFixed(1);
    return {
      label: sc.name?.slice(0, 22) || `Scan ${i + 1}`,
      cyber_risk: score,
      financial_risk: +(score * 1.1).toFixed(1),
    };
  });

  return {
    currency: profile.currency,
    overall_risk_score: overall,
    risk_level,
    total_assessments: assessments.length,
    total_assets: assets.length,
    risk_distribution: dist,
    financial: {
      expected_single_loss: sim.expected_loss,
      p50_loss: sim.p50_loss,
      p90_loss: sim.p90_loss,
      p95_loss: sim.p95_loss,
      annual_expected_loss: sim.annual_expected_loss,
      annual_probability: sim.annual_probability,
      frequency_band: sim.frequency_band,
    },
    attack_paths: attack.summary,
    risk_drivers,
    trend_points,
    top_assessments: assessments.slice(0, 8),
    scan_output_telemetry: scanTelemetry,
    scan_id: scanId || null,
    mode: 'client_live_sync',
  };
}
