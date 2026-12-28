// ─────────────────────────────────────────────────────────────────────────────
// ArgoLock API Client — Production HTTP client for all backend communication.
// ─────────────────────────────────────────────────────────────────────────────

import * as riskEngine from './riskAnalyzerEngine';

const API_BASE = import.meta.env.VITE_API_URL || '/api';

// ── Types ─────────────────────────────────────────────────────────────────────

export interface ScanScope {
  target: string;
  authorized: boolean;
  authorization_note?: string;
  excluded_paths?: string[];
  max_depth?: number;
}

export interface ScanConfig {
  phases?: string[];
  safe_mode?: boolean;
  enable_exploitation?: boolean;
  nuclei_severity?: string[];
  nmap_ports?: string;
  timeout_minutes?: number;
}

export interface CreateScanRequest {
  scope: ScanScope;
  config?: ScanConfig;
  name?: string;
}

export interface StageRecord {
  status: 'pending' | 'queued' | 'running' | 'completed' | 'partially_completed' | 'failed' | 'cancelled' | 'skipped';
  outcome: 'unreachable' | 'blocked' | 'scanned_with_no_findings' | 'findings_found' | 'partial' | 'error' | 'clean';
  started_at?: string;
  completed_at?: string;
  heartbeat_at?: string;
  summary?: string;
  findings_count: number;
  tools_executed?: string[];
  error?: string;
}

export interface Scan {
  id: string;
  name: string;
  scope: ScanScope;
  config: ScanConfig;
  status: 'queued' | 'running' | 'partially_completed' | 'completed' | 'failed' | 'cancelled' | string;
  current_phase?: string;
  progress_percent: number;
  created_at: string;
  started_at?: string;
  completed_at?: string;
  heartbeat_at?: string;
  cancelled_at?: string;
  stalled_reason?: string;
  target_reachable?: boolean;
  stages?: Record<string, StageRecord>;
  finding_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count?: number;
  tool_results?: Record<string, any>;
  exploitation_stages?: Record<string, ExploitationStage>;
  error?: string;
}

export interface ExploitationStage {
  name: string;
  status: 'pending' | 'running' | 'completed' | 'failed' | 'skipped';
  started_at?: string;
  completed_at?: string;
  summary?: string;
  findings_count: number;
}

export interface Finding {
  id: string;
  scan_id: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  owasp_category: string;
  cvss_score: number;
  affected_endpoint: string;
  affected_parameter?: string;
  tool_source: string;
  confirmed?: boolean;
  false_positive?: boolean;
  poc?: {
    request?: string;
    response?: string;
    payload?: string;
    reproduction_steps?: string[];
  };
  remediation?: {
    root_cause?: string;
    fix_steps?: string[];
    secure_code_example?: string;
    references?: string[];
  };
  tags?: string[];
  cve_ids?: string[];
  discovered_at: string;
}

export interface Report {
  id: string;
  scan_id: string;
  format: string;
  generated_at: string;
  pdf_path?: string;
  json_path?: string;
  executive_summary?: string;
  total_findings: number;
  risk_score: number;
  risk_rating: string;
}

export interface SystemAgent {
  id: string;
  name: string;
  role: string;
  description: string;
  status: 'active' | 'inactive';
  prompt_file: string;
}

export interface SystemAgentsResponse {
  active_provider: string;
  active_model: string;
  provider_configured: boolean;
  openai_configured: boolean;
  claude_configured: boolean;
  ollama_configured: boolean;
  native_classifier_ready?: boolean;
  native_classifier_shadow_enabled?: boolean;
  agents: SystemAgent[];
}

export interface NativeIntelligencePrediction {
  source_record_id: string | null;
  source_tool: string;
  predicted_label: string | null;
  confidence: number | null;
  confidence_calibrated: boolean;
  tool_cwe_label: string | null;
  agrees_with_tool_cwe: boolean | null;
  model_id: string;
  model_version: string;
  status: string;
}

export interface NativeIntelligenceResponse {
  mode: 'shadow';
  predictions_are_findings: false;
  predictions: NativeIntelligencePrediction[];
  total: number;
  skip: number;
  limit: number;
}

export interface SystemTool {
  id: string;
  name: string;
  phase: string;
  description: string;
  binary: string;
  execution_mode: 'docker' | 'subprocess';
  docker_image: string | null;
  status: 'available' | 'fallback' | 'missing';
  binary_path: string | null;
  fallback_implemented: boolean;
}

export interface SystemToolsResponse {
  execution_mode: string;
  tools: SystemTool[];
}

// ── V1.7 Interfaces ──────────────────────────────────────────────────────────

export type MissionMode = 'DISCOVERY' | 'ASSESSMENT' | 'VALIDATION' | 'CONTINUOUS';

export interface Mission {
  id: string;
  name: string;
  target: string;
  mode: MissionMode;
  status: string;
  current_phase: string;
  progress_percent: number;
  budget_seconds: number;
  scope_whitelist: string[];
  scope_blacklist: string[];
  active_agent_count: number;
  findings_count: number;
  verified_count: number;
  capabilities_count: number;
  risk_score: number;
  created_at: string;
  completed_at?: string;
}

export interface AgentProfile {
  id: string;
  code: string;
  name: string;
  category: string;
  description: string;
  tools: string[];
  status: string;
  capabilities: string[];
  confidence_weight: number;
}

export interface CapabilityNode {
  id: string;
  name: string;
  description: string;
  target_asset: string;
  finding_id?: string;
  prerequisite_node_ids?: string[];
  confidence: number;
  terminal_impact: boolean;
  evidence_hash?: string;
  discovered_at: string;
}

export interface CapabilityEdge {
  source_id: string;
  target_id: string;
  transition_vulnerability: string;
  transition_confidence: number;
  evidence_hash: string;
}

export interface AttackChain {
  id: string;
  scan_id: string;
  title: string;
  entry_point: string;
  terminal_impact: string;
  path_nodes: CapabilityNode[];
  overall_confidence: number;
  severity: string;
  created_at: string;
}

export interface CapabilityGraph {
  scan_id: string;
  target: string;
  total_nodes: number;
  total_edges: number;
  nodes: CapabilityNode[];
  edges: CapabilityEdge[];
  attack_chains: AttackChain[];
  generated_at: string;
}

export interface CyberRiskQuantification {
  scan_id: string;
  score: number;
  rating: string;
  severity_factor: number;
  exploitability_factor: number;
  asset_criticality_factor: number;
  exposure_factor: number;
  business_impact_factor: number;
  threat_relevance_factor: number;
  confidence_factor: number;
  calculation_breakdown: Record<string, any>;
  calculated_at: string;
}

export interface RemediationAction {
  id: string;
  finding_id?: string;
  title: string;
  recommended_control: string;
  estimated_cost: string;
  cost_index: number;
  risk_reduction_points: number;
  residual_risk_points: number;
  roi_score: number;
  priority: 'P1' | 'P2' | 'P3' | 'P4';
  effort_hours: number;
  compliance_mappings: string[];
}

export interface InvestmentPlan {
  scan_id: string;
  initial_risk_score: number;
  projected_residual_risk: number;
  total_risk_reduction: number;
  actions: RemediationAction[];
  generated_at: string;
}

export interface ControlPlaneStatus {
  global_kill_switch_active: boolean;
  terminated_mission_count: number;
  enforced_gates: string[];
  destructive_pattern_count: number;
  status: string;
}

// ── Auth Helpers ──────────────────────────────────────────────────────────────

export function isTokenExpired(token: string | null): boolean {
  if (!token) return true;
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return false;
    const payload = JSON.parse(atob(parts[1]));
    if (!payload.exp) return false;
    // Check expiration with a 30-second clock skew buffer
    return Date.now() >= (payload.exp * 1000) - 30000;
  } catch {
    return false;
  }
}

export function getStoredToken(): string | null {
  const token = localStorage.getItem('auth_token');
  if (!token) return null;
  if (isTokenExpired(token)) {
    clearAuthSession();
    return null;
  }
  return token;
}

export function setAuthSession(token: string, email: string, role?: string): void {
  localStorage.setItem('auth_token', token);
  localStorage.setItem('auth_email', email);
  if (role) localStorage.setItem('auth_role', role);
}

export function clearAuthSession(): void {
  localStorage.removeItem('auth_token');
  localStorage.removeItem('auth_email');
  localStorage.removeItem('auth_role');
}

export function handleSessionExpired(): void {
  clearAuthSession();
}

// ── Sequential Tool Cell Pipeline Types ──────────────────────────────────────

export interface ToolCellManifest {
  tool_id: string;
  tool_name: string;
  tool_version: string;
  adapter_version: string;
  image_digest: string;
  risk_class: string;
  allowed_profiles: string[];
  target_types: string[];
  network_egress_policy: Record<string, any>;
  resource_limits: Record<string, any>;
  rate_limit_per_second: number;
  concurrency_limit: number;
  raw_evidence_policy: Record<string, any>;
  paired_ai_role: string;
  paired_ai_profile_version: string;
}

export interface StageApproval {
  approval_id: string;
  stage_key: string;
  tool_id: string;
  method_name: string;
  target_count: number;
  target_summary: string[];
  exclusions: string[];
  rate_ceiling: number;
  timeout_seconds: number;
  expected_traffic_class: string;
  credential_reference?: string;
  approval_expiry: string;
  plan_digest: string;
  is_approved: boolean;
  approved_by?: string;
  approved_at?: string;
  invalidated_reason?: string;
}

export interface SequentialStageRecord {
  stage_key: string;
  stage_name: string;
  tool_id: string;
  profile_used: string;
  status: 'PLANNED' | 'PREFLIGHTED' | 'RUNNING' | 'RAW_CAPTURED' | 'PARSED' | 'NORMALIZED' | 'REVIEWED' | 'HANDOFF_ALLOWED' | 'APPROVAL_REQUIRED' | 'SKIPPED' | 'QUARANTINED' | 'FAILED' | 'CANCELLED' | 'PARTIAL' | 'COMPLETED';
  started_at?: string;
  completed_at?: string;
  duration_seconds?: number;
  target_count: number;
  targets_in_scope: string[];
  raw_artifact_ref?: string;
  raw_artifact_sha256?: string;
  normalized_count: number;
  quarantined_count: number;
  error_message?: string;
  coverage_notes?: string;
  approval_id?: string;
  input_handoff_ref?: string;
  output_handoff_ref?: string;
}

export interface FindingCandidateRecord {
  id: string;
  candidate_type: string;
  asset: string;
  endpoint: string;
  rule_or_template_id: string;
  evidence_summary: string;
  severity_hint: string;
  confidence_hint: number;
  source_refs: string[];
  raw_ref: string;
  reproduction_class: string;
  review_state: 'candidate' | 'confirmed' | 'duplicate' | 'inconclusive' | 'non_applicable' | 'remediated';
  duplicate_of_id?: string;
  reviewer_rationale?: string;
  reviewed_by?: string;
  reviewed_at?: string;
  observed_at: string;
}

export interface SequentialPipelineRun {
  scan_id: string;
  target_seed: string;
  assessment_type: string;
  scope_version: string;
  approved_roots: string[];
  exclusions: string[];
  status: string;
  current_stage: string;
  progress_percent: number;
  stages: Record<string, SequentialStageRecord>;
  approvals: Record<string, StageApproval>;
  approved_target_set?: {
    set_id: string;
    asset_id: string;
    scope_version: string;
    targets: string[];
    resolved_ips: string[];
    allow_decision: string;
    is_cdn_or_shared: boolean;
    shared_provider?: string;
    exclusions_applied: string[];
  };
  domain_candidates: any[];
  service_endpoints: any[];
  service_fingerprints: any[];
  web_origins: any[];
  route_observations: any[];
  finding_candidates: FindingCandidateRecord[];
  raw_artifacts: any[];
  ai_proposals: any[];
  error?: string;
  created_at: string;
  completed_at?: string;
}

// ── HTTP Client ───────────────────────────────────────────────────────────────

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const token = getStoredToken();

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options?.headers as Record<string, string>),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    headers,
    ...options,
  });

  if (!res.ok) {
    if (res.status === 401) {
      clearAuthSession();
    }

    let errMsg = res.statusText;
    try {
      const body = await res.json();
      errMsg = body.detail ?? body.message ?? body.error ?? JSON.stringify(body);
    } catch (_) {}

    throw new Error(errMsg);
  }
  return res.json();
}

// ── Auth API ──────────────────────────────────────────────────────────────────

export const authApi = {
  login: async (email: string, password: string) => {
    const res = await request<{ access_token: string; token_type: string; email: string; role?: string }>(
      '/auth/login',
      { method: 'POST', body: JSON.stringify({ email, password }) }
    );
    if (res?.access_token) {
      setAuthSession(res.access_token, res.email, res.role);
    }
    return res;
  },

  register: async (email: string, password: string, name: string, role = 'viewer') => {
    const res = await request<{ access_token: string; token_type: string; email: string; role?: string }>(
      '/auth/register',
      { method: 'POST', body: JSON.stringify({ email, password, name, role }) }
    );
    if (res?.access_token) {
      setAuthSession(res.access_token, res.email, res.role);
    }
    return res;
  },

  logout: () => {
    clearAuthSession();
  },

  sendOtp: (email: string) =>
    request<{ message: string }>('/auth/otp/send', {
      method: 'POST',
      body: JSON.stringify({ email }),
    }),

  verifyOtp: async (email: string, code: string) => {
    const res = await request<{ access_token: string; token_type: string; email: string; role?: string }>(
      '/auth/otp/verify',
      { method: 'POST', body: JSON.stringify({ email, code }) }
    );
    if (res?.access_token) {
      setAuthSession(res.access_token, res.email, res.role);
    }
    return res;
  },

  googleUrl: () => `${API_BASE}/auth/google`,
  githubUrl: () => `${API_BASE}/auth/github`,

  me: () => request<any>('/auth/me'),
};

// ── Main API Client ───────────────────────────────────────────────────────────

export const api = {
  scans: {
    create: (data: CreateScanRequest) =>
      request<{ scan_id: string; status: string; message: string }>('/scans', {
        method: 'POST',
        body: JSON.stringify(data),
      }),
    list: (skip = 0, limit = 20) =>
      request<{ scans: Scan[]; skip: number; limit: number }>(
        `/scans?skip=${skip}&limit=${limit}`
      ),
    get: (id: string) => request<Scan>(`/scans/${id}`),
    findings: (id: string, severity?: string) =>
      request<{ findings: Finding[]; total: number }>(
        `/scans/${id}/findings${severity ? `?severity=${severity}` : ''}`
      ),
    nativeIntelligence: (id: string) =>
      request<NativeIntelligenceResponse>(`/scans/${id}/native-intelligence?limit=500`),
    cancel: (id: string) =>
      request<{ message: string; scan_id?: string; status?: string }>(`/scans/${id}/cancel`, { method: 'POST' }),
  },

  findings: {
    list: (params?: { severity?: string; skip?: number; limit?: number }) => {
      const cleanParams: Record<string, string> = {};
      if (params) {
        for (const [k, v] of Object.entries(params)) {
          if (v !== undefined && v !== null && v !== '' && v !== 'undefined') {
            cleanParams[k] = String(v);
          }
        }
      }
      const q = new URLSearchParams(cleanParams).toString();
      return request<{ findings: Finding[]; total: number }>(`/findings${q ? `?${q}` : ''}`);
    },
    get: (id: string) => request<Finding>(`/findings/${id}`),
  },

  reports: {
    get: (scanId: string) => request<Report>(`/reports/${scanId}`),
    downloadPdfUrl: (scanId: string) =>
      `${API_BASE}/reports/${scanId}/download/pdf`,
    downloadJsonUrl: (scanId: string) =>
      `${API_BASE}/reports/${scanId}/download/json`,
    downloadPdfAbsUrl: (scanId: string) => {
      const base = import.meta.env.VITE_API_URL || 'http://localhost:8000/api';
      return `${base}/reports/${scanId}/download/pdf`;
    },
    downloadJsonAbsUrl: (scanId: string) => {
      const base = import.meta.env.VITE_API_URL || 'http://localhost:8000/api';
      return `${base}/reports/${scanId}/download/json`;
    },
  },

  health: () => request<{ status: string }>('/health'),

  system: {
    agents: () => request<SystemAgentsResponse>('/system/agents'),
    tools: () => request<SystemToolsResponse>('/system/tools'),
    clearHistory: () =>
      request<{ status: string; message: string; purged_counts: Record<string, number> }>(
        '/system/clear-history',
        { method: 'POST' }
      ),
  },

  vapt: {
    getAuthorizations: async () => {
      return await request<any[]>('/vapt/authorizations');
    },
    createAuthorization: async (data: any) => {
      return await request<any>('/vapt/authorizations', { method: 'POST', body: JSON.stringify(data) });
    },
    getApprovals: async (status?: string) => {
      return await request<any[]>(`/vapt/approvals${status ? `?status=${status}` : ''}`);
    },
    requestApproval: async (data: any) => {
      return await request<any>('/vapt/approvals', { method: 'POST', body: JSON.stringify(data) });
    },
    approve: async (id: string, notes?: string) => {
      return await request<any>(`/vapt/approvals/${id}/approve`, {
        method: 'POST',
        body: JSON.stringify({ decision_notes: notes }),
      });
    },
    reject: async (id: string, notes?: string) => {
      return await request<any>(`/vapt/approvals/${id}/reject`, {
        method: 'POST',
        body: JSON.stringify({ decision_notes: notes }),
      });
    },
    validateFinding: (findingId: string, testingLevel = 'level_1', approvalId?: string) =>
      request<any>(
        `/vapt/findings/${findingId}/validate?testing_level=${testingLevel}${approvalId ? `&approval_id=${approvalId}` : ''}`,
        { method: 'POST' }
      ),
    getExploitability: (findingId: string) =>
      request<any>(`/vapt/findings/${findingId}/exploitability`),
    getRisk: (findingId: string) =>
      request<any>(`/vapt/risk/${findingId}`),
    getEvidence: (findingId: string) =>
      request<any>(`/vapt/findings/${findingId}/evidence`),
    getRemediationPlan: (findingId: string) =>
      request<any>(`/vapt/findings/${findingId}/remediation`),
    retestFinding: (findingId: string) =>
      request<any>(`/vapt/findings/${findingId}/retest`, { method: 'POST' }),
    getAttackPaths: () =>
      request<any>('/vapt/attack-paths'),
    getMitreMappings: () =>
      request<any[]>('/vapt/mitre-mappings'),
    getToolsHealth: () =>
      request<any[]>('/vapt/tools/health'),
    getAuditTrail: (limit = 50) =>
      request<any[]>(`/vapt/audit?limit=${limit}`),
  },

  sequentialPipeline: {
    manifests: () => request<ToolCellManifest[]>('/sequential-pipeline/manifests'),
    getManifest: (toolId: string) =>
      request<ToolCellManifest>(`/sequential-pipeline/manifests/${toolId}`),
    createRun: async (data: {
      scan_id: string;
      target_seed: string;
      assessment_type?: string;
      exclusions?: string[];
      auto_approve_gated_stages?: boolean;
      enable_active_zap?: boolean;
    }): Promise<SequentialPipelineRun> => {
      try {
        return await request<SequentialPipelineRun>('/sequential-pipeline/runs', {
          method: 'POST',
          body: JSON.stringify(data),
        });
      } catch (primaryError) {
        try {
          return await request<SequentialPipelineRun>(`/scans/${data.scan_id}/sequential-pipeline/runs`, {
            method: 'POST',
            body: JSON.stringify(data),
          });
        } catch {
          throw primaryError;
        }
      }
    },
    getRun: async (scanId: string): Promise<SequentialPipelineRun> => {
      try {
        return await request<SequentialPipelineRun>(`/sequential-pipeline/runs/${scanId}`);
      } catch (primaryError) {
        try {
          return await request<SequentialPipelineRun>(`/scans/${scanId}/sequential-pipeline/runs`);
        } catch {
          throw primaryError;
        }
      }
    },
    approveStage: async (scanId: string, approvalId: string, notes?: string) => {
      try {
        return await request<any>(`/sequential-pipeline/runs/${scanId}/approve-stage/${approvalId}`, {
          method: 'POST',
          body: JSON.stringify({ approval_id: approvalId, decision_notes: notes }),
        });
      } catch (primaryError) {
        try {
          return await request<any>(`/scans/${scanId}/sequential-pipeline/runs/approve-stage/${approvalId}`, {
            method: 'POST',
            body: JSON.stringify({ approval_id: approvalId, decision_notes: notes }),
          });
        } catch {
          throw primaryError;
        }
      }
    },
    reviewFinding: async (scanId: string, findingId: string, reviewState: string, rationale: string, duplicateOfId?: string) => {
      try {
        return await request<any>(`/sequential-pipeline/runs/${scanId}/review-finding/${findingId}`, {
          method: 'POST',
          body: JSON.stringify({ review_state: reviewState, reviewer_rationale: rationale, duplicate_of_id: duplicateOfId }),
        });
      } catch (primaryError) {
        try {
          return await request<any>(`/scans/${scanId}/sequential-pipeline/runs/review-finding/${findingId}`, {
            method: 'POST',
            body: JSON.stringify({ review_state: reviewState, reviewer_rationale: rationale, duplicate_of_id: duplicateOfId }),
          });
        } catch {
          throw primaryError;
        }
      }
    },
    getArtifact: async (scanId: string, artifactId: string) => {
      try {
        return await request<any>(`/sequential-pipeline/runs/${scanId}/artifacts/${artifactId}`);
      } catch (primaryError) {
        try {
          return await request<any>(`/scans/${scanId}/sequential-pipeline/runs/artifacts/${artifactId}`);
        } catch {
          throw primaryError;
        }
      }
    },
  },

  v17: {
    listMissions: () => request<Mission[]>('/v1/missions'),
    createMission: (data: {
      name?: string;
      target: string;
      mode: MissionMode;
      budget_seconds?: number;
      scope_whitelist?: string[];
      scope_blacklist?: string[];
    }) => request<Mission>('/v1/missions', { method: 'POST', body: JSON.stringify(data) }),
    getMission: (id: string) => request<Mission>(`/v1/missions/${id}`),
    listAgents: (category?: string) =>
      request<{ total_agents: number; categories: string[]; agents: AgentProfile[] }>(
        `/v1/agents${category ? `?category=${category}` : ''}`
      ),
    getAgent: (codeOrId: string) => request<AgentProfile>(`/v1/agents/${codeOrId}`),
    getCapabilityGraph: (scanId: string) => request<CapabilityGraph>(`/v1/capability-graph/${scanId}`),
    getCyberRisk: (scanId: string, assetCriticality = 1.2, exposure = 1.3) =>
      request<CyberRiskQuantification>(
        `/v1/risk/${scanId}?asset_criticality=${assetCriticality}&exposure=${exposure}`
      ),
    getInvestmentPlan: (scanId: string) => request<InvestmentPlan>(`/v1/investment/${scanId}`),
    getControlPlaneStatus: () => request<ControlPlaneStatus>('/v1/security-control-plane/status'),
    toggleKillSwitch: (activate: boolean, missionId?: string) =>
      request<any>('/v1/security-control-plane/kill-switch', {
        method: 'POST',
        body: JSON.stringify({ activate, mission_id: missionId }),
      }),
    adversarialValidate: (finding: any) =>
      request<any>('/v1/adversarial-validate', {
        method: 'POST',
        body: JSON.stringify(finding),
      }),
  },

  riskAnalyzer: {
    _routeMissing: false,
    _cachedContext: new Map<string, { scans: Scan[]; findings: Finding[]; ts: number }>(),
    _fetchLiveContext: async (force = false, scanId?: string): Promise<{ scans: Scan[]; findings: Finding[] }> => {
      const cacheKey = scanId || '__ALL__';
      const cached = api.riskAnalyzer._cachedContext.get(cacheKey);
      if (!force && cached && Date.now() - cached.ts < 30000) {
        return { scans: cached.scans, findings: cached.findings };
      }
      let data: { scans: Scan[]; findings: Finding[] };
      if (scanId) {
        const [scanObj, findingsRes] = await Promise.all([
          api.scans.get(scanId).catch(() => null),
          api.scans.findings(scanId).catch(() => null),
        ]);
        if ((!scanObj || !findingsRes) && cached) {
          return { scans: cached.scans, findings: cached.findings };
        }
        data = {
          scans: scanObj ? [scanObj] : [],
          findings: findingsRes?.findings || [],
        };
      } else {
        const [scansRes, findingsRes] = await Promise.all([
          api.scans.list(0, 50).catch(() => null),
          api.findings.list({ limit: 200 }).catch(() => null),
        ]);
        if ((!scansRes || !findingsRes) && cached) {
          return { scans: cached.scans, findings: cached.findings };
        }
        data = { scans: scansRes?.scans || [], findings: findingsRes?.findings || [] };
      }
      api.riskAnalyzer._cachedContext.set(cacheKey, { ...data, ts: Date.now() });
      return data;
    },
    _withFallback: async <T>(primary: () => Promise<T>, fallback: () => Promise<T>): Promise<T> => {
      if (api.riskAnalyzer._routeMissing) {
        return await fallback();
      }
      try {
        return await primary();
      } catch (err: any) {
        const msg = String(err?.message || '').toLowerCase();
        const isMissingRoute = msg.includes('not found') || msg.includes('404') || err?.name === 'TypeError';
        if (!isMissingRoute) throw err;
        api.riskAnalyzer._routeMissing = true;
        return await fallback();
      }
    },
    syncAll: (scanId?: string) => {
      api.riskAnalyzer._routeMissing = false;
      api.riskAnalyzer._cachedContext.clear();
      return api.riskAnalyzer._withFallback(
        () =>
          request<any>(`/risk-analyzer/sync-all${scanId ? `?scan_id=${encodeURIComponent(scanId)}` : ''}`, {
            method: 'POST',
          }),
        async () => {
          const { scans, findings } = await api.riskAnalyzer._fetchLiveContext(true, scanId);
          const assessments = riskEngine.evaluateAssessments(scans, findings);
          const assets = riskEngine.buildAssetsFromScansAndFindings(scans, findings);
          return {
            scans_processed: scans.length,
            findings_processed: findings.length,
            assets_synced: assets.length,
            risk_assessments_updated: assessments.length,
            scan_id: scanId || null,
            mode: 'client_live_sync',
          };
        }
      );
    },
    getExecutiveOverview: (scanId?: string) =>
      api.riskAnalyzer._withFallback(
        () => request<any>(`/risk-analyzer/executive/overview${scanId ? `?scan_id=${encodeURIComponent(scanId)}` : ''}`),
        async () => {
          const { scans, findings } = await api.riskAnalyzer._fetchLiveContext(false, scanId);
          return riskEngine.computeClientExecutiveOverview(scans, findings, scanId);
        }
      ),
    getFinancialProfile: () =>
      api.riskAnalyzer._withFallback(
        () => request<any>('/risk-analyzer/financial/profile'),
        async () => riskEngine.getClientProfile()
      ),
    updateFinancialProfile: (data: Record<string, any>) =>
      api.riskAnalyzer._withFallback(
        () =>
          request<any>('/risk-analyzer/financial/profile', {
            method: 'PUT',
            body: JSON.stringify(data),
          }),
        async () => riskEngine.updateClientProfile(data)
      ),
    runMonteCarlo: (data: {
      scan_id?: string;
      asset_id?: string;
      simulation_count?: number;
      random_seed?: number;
      risk_score_override?: number;
      custom_annual_probability?: number;
    }) =>
      api.riskAnalyzer._withFallback(
        () =>
          request<any>('/risk-analyzer/financial/simulate', {
            method: 'POST',
            body: JSON.stringify(data),
          }),
        async () => {
          const { scans, findings } = await api.riskAnalyzer._fetchLiveContext(false, data.scan_id);
          return riskEngine.runClientMonteCarlo(scans, findings, data);
        }
      ),
    listSimulations: (limit = 10, scanId?: string) =>
      api.riskAnalyzer._withFallback(
        () =>
          request<any[]>(
            `/risk-analyzer/financial/simulations?limit=${limit}${scanId ? `&scan_id=${encodeURIComponent(scanId)}` : ''}`
          ),
        async () => riskEngine.listClientSimulations(scanId).slice(0, limit)
      ),
    listAssets: (scanId?: string) =>
      api.riskAnalyzer._withFallback(
        () => request<any[]>('/risk-analyzer/assets'),
        async () => {
          const { scans, findings } = await api.riskAnalyzer._fetchLiveContext(false, scanId);
          return riskEngine.buildAssetsFromScansAndFindings(scans, findings);
        }
      ),
    createAsset: (data: Record<string, any>) =>
      api.riskAnalyzer._withFallback(
        () =>
          request<any>('/risk-analyzer/assets', {
            method: 'POST',
            body: JSON.stringify(data),
          }),
        async () => riskEngine.addClientAsset(data)
      ),
    deleteAsset: (assetId: string) =>
      request<any>(`/risk-analyzer/assets/${assetId}`, { method: 'DELETE' }),
    addNetworkRelationship: (data: Record<string, any>) =>
      request<any>('/risk-analyzer/network/relationships', {
        method: 'POST',
        body: JSON.stringify(data),
      }),
    listRiskAssessments: (scanId?: string) =>
      api.riskAnalyzer._withFallback(
        () => request<any[]>(`/risk-analyzer/risk/assessments${scanId ? `?scan_id=${encodeURIComponent(scanId)}` : ''}`),
        async () => {
          const { scans, findings } = await api.riskAnalyzer._fetchLiveContext(false, scanId);
          return riskEngine.evaluateAssessments(scans, findings);
        }
      ),
    listRiskRegister: (status?: string, scanId?: string) =>
      api.riskAnalyzer._withFallback(
        () => request<any[]>(`/risk-analyzer/risk/register${status ? `?status=${encodeURIComponent(status)}` : ''}`),
        async () => {
          const { scans, findings } = await api.riskAnalyzer._fetchLiveContext(false, scanId);
          const items = riskEngine.getClientRiskRegister(scans, findings);
          return status ? items.filter(i => i.status === status.toUpperCase()) : items;
        }
      ),
    createRiskRegisterItem: (data: Record<string, any>) =>
      api.riskAnalyzer._withFallback(
        () =>
          request<any>('/risk-analyzer/risk/register', {
            method: 'POST',
            body: JSON.stringify(data),
          }),
        async () => {
          const { scans, findings } = await api.riskAnalyzer._fetchLiveContext(false);
          return riskEngine.createClientRiskRegisterItem(data, scans, findings);
        }
      ),
    updateRiskRegisterItem: (itemId: string, data: Record<string, any>) =>
      api.riskAnalyzer._withFallback(
        () =>
          request<any>(`/risk-analyzer/risk/register/${itemId}`, {
            method: 'PATCH',
            body: JSON.stringify(data),
          }),
        async () => {
          const { scans, findings } = await api.riskAnalyzer._fetchLiveContext(false);
          return riskEngine.updateClientRiskRegisterItem(itemId, data, scans, findings);
        }
      ),
    getAttackPaths: (scanId?: string) =>
      api.riskAnalyzer._withFallback(
        () => request<any>(`/risk-analyzer/attack-paths${scanId ? `?scan_id=${encodeURIComponent(scanId)}` : ''}`),
        async () => {
          const { scans, findings } = await api.riskAnalyzer._fetchLiveContext(false, scanId);
          return riskEngine.computeClientAttackPaths(scans, findings);
        }
      ),
    runOptimization: (data: { scan_id?: string; budget: number; algorithm: 'KNAPSACK' | 'GREEDY'; horizon_years?: number }) =>
      api.riskAnalyzer._withFallback(
        () =>
          request<any>('/risk-analyzer/optimization/run', {
            method: 'POST',
            body: JSON.stringify(data),
          }),
        async () => {
          const { scans, findings } = await api.riskAnalyzer._fetchLiveContext(false, data.scan_id);
          return riskEngine.runClientOptimization(scans, findings, data);
        }
      ),
    getComplianceOverview: (scanId?: string) =>
      api.riskAnalyzer._withFallback(
        () => request<any>(`/risk-analyzer/compliance/overview${scanId ? `?scan_id=${encodeURIComponent(scanId)}` : ''}`),
        async () => {
          const { findings } = await api.riskAnalyzer._fetchLiveContext(false, scanId);
          return riskEngine.computeClientCompliance(findings);
        }
      ),
    toggleControl: (controlId: string, implemented: boolean, notes = '') =>
      api.riskAnalyzer._withFallback(
        () =>
          request<any>(`/risk-analyzer/compliance/controls/${encodeURIComponent(controlId)}/toggle`, {
            method: 'POST',
            body: JSON.stringify({ implemented, notes }),
          }),
        async () => riskEngine.toggleClientControl(controlId, implemented)
      ),
    getSocOverview: () =>
      api.riskAnalyzer._withFallback(
        () => request<any>('/risk-analyzer/soc/overview'),
        async () => {
          const { scans, findings } = await api.riskAnalyzer._fetchLiveContext();
          return riskEngine.computeClientSocOverview(scans, findings);
        }
      ),
    triageIncident: (incidentId: string, decision: string, notes?: string) =>
      api.riskAnalyzer._withFallback(
        () =>
          request<any>(`/risk-analyzer/soc/incidents/${incidentId}/triage`, {
            method: 'POST',
            body: JSON.stringify({ decision, notes }),
          }),
        async () => {
          const { scans, findings } = await api.riskAnalyzer._fetchLiveContext();
          return riskEngine.triageClientIncident(incidentId, decision, scans, findings);
        }
      ),
    executePlaybook: (playbookId: string, target: string, incidentId?: string) =>
      api.riskAnalyzer._withFallback(
        () =>
          request<any>(`/risk-analyzer/soc/playbooks/${playbookId}/execute`, {
            method: 'POST',
            body: JSON.stringify({ target, incident_id: incidentId }),
          }),
        async () => riskEngine.executeClientPlaybook(playbookId, target)
      ),
    decideApproval: (approvalId: string, approved: boolean) =>
      api.riskAnalyzer._withFallback(
        () =>
          request<any>(`/risk-analyzer/soc/approvals/${approvalId}/decide`, {
            method: 'POST',
            body: JSON.stringify({ approved }),
          }),
        async () => riskEngine.decideClientApproval(approvalId, approved)
      ),
  },
};

// ── Date Utility ─────────────────────────────────────────────────────────────

/**
 * Safely parse ISO date strings from backend APIs.
 * Ensures UTC timestamps missing a timezone designation ('Z') are treated as UTC,
 * preventing local timezone offset shifts (e.g. 5.5 hours skew).
 */
export function parseUtcDate(dateInput?: string | Date | null): Date {
  if (!dateInput) return new Date();
  if (dateInput instanceof Date) return dateInput;
  let s = String(dateInput).trim();
  if (s.includes('T') && !s.endsWith('Z') && !/[+-]\d{2}:?\d{2}$/.test(s)) {
    s += 'Z';
  }
  return new Date(s);
}

// Export API base path for direct URL construction
export { API_BASE };

