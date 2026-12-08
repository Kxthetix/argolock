import { describe, it, expect, beforeEach, vi } from 'vitest';
import { api } from '../lib/api';

describe('AI-Risk Analyzer API & Live-Scan Fallback', () => {
  beforeEach(() => {
    sessionStorage.clear();
    api.riskAnalyzer._routeMissing = false;
    api.riskAnalyzer._cachedContext.clear();
    vi.restoreAllMocks();
  });

  it('computes real executive overview from /scans and /findings when /risk-analyzer returns 404', async () => {
    globalThis.fetch = vi.fn().mockImplementation((url: string) => {
      if (url.includes('/risk-analyzer/')) {
        return Promise.resolve({
          ok: false,
          status: 404,
          statusText: 'Not Found',
          json: async () => ({ detail: 'Not Found' }),
        } as Response);
      }
      if (url.includes('/scans')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            scans: [
              {
                id: 'sc-1',
                name: 'Prod Scan',
                scope: { target: 'https://example.org', authorized: true },
                config: {},
                status: 'completed',
                progress_percent: 100,
                created_at: '2026-12-01T10:00:00Z',
                finding_count: 2,
                critical_count: 1,
                high_count: 1,
                medium_count: 0,
                low_count: 0,
              },
            ],
          }),
        } as Response);
      }
      if (url.includes('/findings')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            findings: [
              {
                id: 'f-1',
                scan_id: 'sc-1',
                title: 'SQL Injection in Login',
                description: 'Critical SQLi',
                severity: 'critical',
                owasp_category: 'A03:2021 Injection',
                cvss_score: 9.8,
                affected_endpoint: 'https://example.org/login',
                tool_source: 'sqlmap',
                confirmed: true,
                false_positive: false,
                discovered_at: '2026-12-01T10:01:00Z',
              },
              {
                id: 'f-2',
                scan_id: 'sc-1',
                title: 'Missing X-Frame-Options header',
                description: 'Clickjacking risk',
                severity: 'high',
                owasp_category: 'A05:2021 Security Misconfiguration',
                cvss_score: 7.2,
                affected_endpoint: 'https://example.org',
                tool_source: 'nuclei',
                confirmed: true,
                false_positive: false,
                discovered_at: '2026-12-01T10:02:00Z',
              },
            ],
            total: 2,
          }),
        } as Response);
      }
      return Promise.reject(new Error(`Unexpected URL ${url}`));
    });

    const exec = await api.riskAnalyzer.getExecutiveOverview();
    expect(exec.overall_risk_score).toBeGreaterThan(50);
    expect(exec.total_assessments).toBe(2);
    expect(exec.financial.annual_expected_loss).toBeGreaterThan(0);
    expect(exec.mode).toBe('client_live_sync');

    const mc = await api.riskAnalyzer.runMonteCarlo({ simulation_count: 2000, random_seed: 42 });
    expect(mc.factors_summary).toHaveLength(11);
    expect(mc.p95_loss).toBeGreaterThanOrEqual(mc.p50_loss);

    const ap = await api.riskAnalyzer.getAttackPaths();
    expect(ap.summary.total_paths).toBe(2);
    expect(ap.chokepoints.length).toBeGreaterThanOrEqual(1);

    const opt = await api.riskAnalyzer.runOptimization({ budget: 30000, algorithm: 'KNAPSACK' });
    expect(opt.strategies).toHaveLength(4);
    expect(opt.budget_curve).toHaveLength(8);
    expect(opt.optimization.selected_actions.length).toBeGreaterThanOrEqual(1);

    const comp = await api.riskAnalyzer.getComplianceOverview();
    expect(comp.summary.frameworks_count).toBe(6);
    expect(comp.summary.open_gaps_count).toBeGreaterThanOrEqual(1);

    const soc = await api.riskAnalyzer.getSocOverview();
    expect(soc.incidents).toHaveLength(2);
    const pb = await api.riskAnalyzer.executePlaybook('pb-ransomware-01', 'example.org');
    expect(pb.status).toBe('AWAITING_APPROVAL');
    const appr = await api.riskAnalyzer.decideApproval(pb.approval_id, true);
    expect(appr.status).toBe('APPROVED');
  });

  it('scopes executive overview and tool_results telemetry to a specific scanId', async () => {
    globalThis.fetch = vi.fn().mockImplementation((url: string) => {
      if (url.includes('/risk-analyzer/')) {
        return Promise.resolve({
          ok: false,
          status: 404,
          statusText: 'Not Found',
          json: async () => ({ detail: 'Not Found' }),
        } as Response);
      }
      if (url.endsWith('/scans/sc-target')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            id: 'sc-target',
            name: 'Scan of https://target.example.com',
            scope: { target: 'https://target.example.com', authorized: true },
            config: {},
            status: 'completed',
            progress_percent: 100,
            created_at: '2026-12-01T10:00:00Z',
            finding_count: 1,
            critical_count: 1,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            tool_results: {
              nmap: { parsed_data: { open_ports: [{ port: 443, protocol: 'tcp', service: 'https' }] } },
              subfinder: { parsed_data: { subdomains: [{ subdomain: 'api.target.example.com' }] } },
            },
          }),
        } as Response);
      }
      if (url.includes('/scans/sc-target/findings')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            findings: [
              {
                id: 'f-sc-1',
                scan_id: 'sc-target',
                title: 'Exposed Admin API',
                description: 'Unauthenticated endpoint',
                severity: 'critical',
                owasp_category: 'A01:2021 Broken Access Control',
                cvss_score: 9.1,
                affected_endpoint: 'https://target.example.com/admin',
                tool_source: 'nuclei',
                confirmed: true,
                false_positive: false,
                discovered_at: '2026-12-01T10:05:00Z',
              },
            ],
            total: 1,
          }),
        } as Response);
      }
      return Promise.reject(new Error(`Unexpected URL ${url}`));
    });

    const ov = await api.riskAnalyzer.getExecutiveOverview('sc-target');
    expect(ov.scan_id).toBe('sc-target');
    expect(ov.total_assessments).toBe(1);
    expect(ov.scan_output_telemetry.openPorts).toContain('443/tcp (https)');
    expect(ov.scan_output_telemetry.subdomains).toContain('api.target.example.com');
  });
});
