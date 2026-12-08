"""
Comprehensive Unit & API Integration Tests for Integrated AI-Risk Analyzer inside ArgoLock.
Validates:
- 7-factor Contextual RiskEngine + dampening + explainability
- 11-factor FinancialImpactEngine + MonteCarloEngine (P10-P95, histogram) + AnnualizedLossEngine
- AttackGraphEngine + PathScoringEngine + Chokepoints + ThreatScenarioEngine
- RemediationPriorityEngine + RiskReductionEngine + InvestmentOptimizer (0/1 Knapsack, Greedy, Budget Curve)
- End-to-End FastAPI Router (/api/risk-analyzer/*) with automatic ArgoLock scan/finding sync
"""
from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional
import pytest
from httpx import ASGITransport, AsyncClient

from app.engines.attack_graph_scoring_engine import (
    AttackGraphEngine,
    PathScoringEngine,
    ThreatScenarioEngine,
)
from app.engines.financial_simulation_engine import (
    AnnualizedLossEngine,
    FinancialImpactEngine,
    MonteCarloEngine,
)
from app.engines.portfolio_optimization_engine import (
    CandidateAction,
    FindingContext,
    InvestmentOptimizer,
    RemediationPriorityEngine,
    RiskReductionEngine,
)
from app.engines.risk_quantification_engine import RiskEngine
from app.main import app
from app.models.risk_analyzer_models import (
    AssetCriticality,
    AssetEnvironment,
    BusinessService,
    DataClassification,
    ExploitAvailability,
    FinancialProfile,
    NetworkRelationship,
    OptimizationAlgorithm,
    RemediationType,
    RiskAsset,
    RiskLevel,
)
from app.routers import risk_analyzer_router


# ─── In-Memory Async MongoDB Mock for Isolated API Testing ───────────────────────

class _MockInsertResult:
    def __init__(self, inserted_id: Any = None):
        self.inserted_id = inserted_id


class _MockUpdateResult:
    def __init__(self, matched: int = 1, modified: int = 1):
        self.matched_count = matched
        self.modified_count = modified


class _MockDeleteResult:
    def __init__(self, deleted: int = 0):
        self.deleted_count = deleted


class _MockCursor:
    def __init__(self, docs: List[Dict[str, Any]]):
        self._docs = list(docs)

    def sort(self, key: str, direction: int = 1):
        self._docs.sort(key=lambda d: d.get(key) or "", reverse=(direction < 0))
        return self

    def limit(self, n: int):
        self._docs = self._docs[:n]
        return self

    async def to_list(self, length: Optional[int] = None) -> List[Dict[str, Any]]:
        if length is not None:
            return copy.deepcopy(self._docs[:length])
        return copy.deepcopy(self._docs)


def _match_query(doc: Dict[str, Any], query: Dict[str, Any]) -> bool:
    for k, v in query.items():
        val = doc.get(k)
        if isinstance(v, dict):
            if "$ne" in v and val == v["$ne"]:
                return False
            if "$in" in v and val not in v["$in"]:
                return False
        else:
            if val != v:
                return False
    return True


class _MockCollection:
    def __init__(self, initial: Optional[List[Dict[str, Any]]] = None):
        self._docs: List[Dict[str, Any]] = copy.deepcopy(initial or [])

    def find(self, query: Dict[str, Any], projection: Optional[Dict[str, Any]] = None) -> _MockCursor:
        matched = [d for d in self._docs if _match_query(d, query or {})]
        return _MockCursor(matched)

    async def find_one(self, query: Dict[str, Any], projection: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        for d in self._docs:
            if _match_query(d, query or {}):
                return copy.deepcopy(d)
        return None

    async def insert_one(self, doc: Dict[str, Any]) -> _MockInsertResult:
        self._docs.append(copy.deepcopy(doc))
        return _MockInsertResult(doc.get("id"))

    async def update_one(self, query: Dict[str, Any], update: Dict[str, Any], upsert: bool = False) -> _MockUpdateResult:
        for idx, d in enumerate(self._docs):
            if _match_query(d, query):
                if "$set" in update:
                    self._docs[idx].update(copy.deepcopy(update["$set"]))
                return _MockUpdateResult(1, 1)
        if upsert:
            new_doc = copy.deepcopy(query)
            if "$set" in update:
                new_doc.update(copy.deepcopy(update["$set"]))
            self._docs.append(new_doc)
            return _MockUpdateResult(0, 1)
        return _MockUpdateResult(0, 0)

    async def delete_one(self, query: Dict[str, Any]) -> _MockDeleteResult:
        for idx, d in enumerate(self._docs):
            if _match_query(d, query):
                self._docs.pop(idx)
                return _MockDeleteResult(1)
        return _MockDeleteResult(0)

    async def count_documents(self, query: Dict[str, Any]) -> int:
        return sum(1 for d in self._docs if _match_query(d, query or {}))


class _MockDB:
    def __init__(self):
        self._cols: Dict[str, _MockCollection] = {}

    def __getitem__(self, name: str) -> _MockCollection:
        if name not in self._cols:
            self._cols[name] = _MockCollection()
        return self._cols[name]


# ─── 1. Quantitative Risk Engine Tests ───────────────────────────────────────────

def test_contextual_risk_engine_scoring_and_dampening():
    asset = RiskAsset(
        id="asset-prod-api",
        name="Payments API",
        hostname_or_url="https://pay.example.com",
        criticality=AssetCriticality.CRITICAL,
        environment=AssetEnvironment.PRODUCTION,
        data_classification=DataClassification.RESTRICTED,
        internet_exposed=True,
        business_value=2000000.0,
    )
    crit_finding = {
        "id": "f-sqli-1",
        "title": "SQL Injection in Checkout Endpoint",
        "description": "Unauthenticated SQL injection allowing database dump",
        "severity": "critical",
        "cvss_score": 9.8,
        "confirmed": True,
        "validation_confidence": 0.95,
        "tags": ["kev"],
    }
    res = RiskEngine.evaluate(asset=asset, finding=crit_finding)
    assert res.final_risk_score >= 80.0
    assert res.risk_level == RiskLevel.CRITICAL
    assert len(res.factors_snapshot) == 7
    assert any("KEV" in r or "critical" in r.lower() for r in res.explanation)

    # False positive dampening
    fp_finding = {**crit_finding, "false_positive": True}
    fp_res = RiskEngine.evaluate(asset=asset, finding=fp_finding)
    assert fp_res.final_risk_score < 20.0
    assert fp_res.risk_level == RiskLevel.LOW


# ─── 2. Financial Impact, Monte Carlo & ALE Tests ────────────────────────────────

def test_monte_carlo_and_ale_simulation():
    profile = FinancialProfile(currency="USD", hourly_revenue=5000.0, customer_count=4000, cost_per_record=150.0)
    asset = RiskAsset(
        id="asset-web",
        name="Customer Portal",
        hostname_or_url="https://portal.example.com",
        criticality=AssetCriticality.HIGH,
        environment=AssetEnvironment.PRODUCTION,
        data_classification=DataClassification.CONFIDENTIAL,
        internet_exposed=True,
    )
    factor_set = FinancialImpactEngine.generate_factors(profile, asset, risk_score=72.0)
    assert len(factor_set.factors) == 11

    mc1 = MonteCarloEngine.run(factor_set.factors, simulation_count=2000, random_seed=123)
    mc2 = MonteCarloEngine.run(factor_set.factors, simulation_count=2000, random_seed=123)
    assert mc1.expected_loss == mc2.expected_loss
    assert mc1.minimum_loss <= mc1.p10_loss <= mc1.p50_loss <= mc1.p90_loss <= mc1.p95_loss <= mc1.maximum_loss
    assert sum(mc1.histogram_frequencies) == 2000

    ale = AnnualizedLossEngine.evaluate(expected_single_loss=mc1.expected_loss, risk_score=72.0)
    assert ale.annual_probability == 0.65
    assert ale.annual_expected_loss == round(0.65 * mc1.expected_loss, 2)


# ─── 3. Attack Graph, Path Scoring & Chokepoints Tests ───────────────────────────

def test_attack_graph_path_discovery_and_chokepoints():
    edge_web = RiskAsset(
        id="web-01",
        name="Edge Web",
        hostname_or_url="web.example.com",
        criticality=AssetCriticality.HIGH,
        internet_exposed=True,
    )
    core_db = RiskAsset(
        id="db-01",
        name="Core DB",
        hostname_or_url="db.internal",
        criticality=AssetCriticality.CRITICAL,
        internet_exposed=False,
        business_service_id="svc-1",
    )
    svc = BusinessService(id="svc-1", name="Banking Core", criticality=AssetCriticality.CRITICAL)
    rel = NetworkRelationship(source_asset_id="web-01", destination_asset_id="db-01", port=5432)
    findings = [
        {"id": "f1", "title": "SSRF on Edge Web", "severity": "critical", "cvss_score": 9.1, "risk_asset_id": "web-01", "confirmed": True}
    ]

    graph = AttackGraphEngine.build_graph(
        assets=[edge_web, core_db],
        findings=findings,
        network_relationships=[rel],
        business_services=[svc],
    )
    paths = PathScoringEngine.discover_paths(graph)
    assert len(paths) >= 1
    assert paths[0].path_score > 0
    chokepoints = PathScoringEngine.identify_chokepoints(paths)
    assert len(chokepoints) >= 1

    scen = ThreatScenarioEngine.generate_from_attack_path(paths[0], expected_loss=200000.0)
    assert scen["risk_score"] == paths[0].path_score
    assert "T1190" in scen["techniques"]


# ─── 4. Investment Optimizer & Priority Tests ────────────────────────────────────

def test_knapsack_investment_optimizer_and_priority():
    prio = RemediationPriorityEngine.calculate_priority(
        FindingContext(
            risk_score=88.0,
            expected_loss=300000.0,
            attack_path_count=3,
            max_attack_path_score=85.0,
            is_chokepoint=True,
            chokepoint_reduction_potential=0.6,
            criticality=AssetCriticality.CRITICAL,
            exploit_available=ExploitAvailability.YES,
            known_exploited=True,
            is_internet_exposed=True,
            estimated_cost=10000.0,
        )
    )
    assert prio.priority_score >= 80.0

    red = RiskReductionEngine.simulate_reduction(
        initial_risk=88.0,
        expected_loss=300000.0,
        remediation_type=RemediationType.PATCH,
        implementation_cost=10000.0,
    )
    assert red.residual_risk < 88.0
    assert red.roi > 0

    candidates = [
        CandidateAction(action_id="a1", title="Patch SQLi", action_type="REMEDIATION", cost=10000, expected_loss_reduction=90000, risk_reduction=30, priority_score=90),
        CandidateAction(action_id="a2", title="Add WAF", action_type="CONTROL", cost=15000, expected_loss_reduction=75000, risk_reduction=20, priority_score=75),
        CandidateAction(action_id="a3", title="Segment DB", action_type="CONTROL", cost=40000, expected_loss_reduction=100000, risk_reduction=25, priority_score=70),
    ]
    out = InvestmentOptimizer.optimize(candidates, budget=25000, current_expected_loss=300000, algorithm=OptimizationAlgorithm.KNAPSACK)
    assert out.total_cost <= 25000
    assert len(out.selected_actions) == 2

    alts = InvestmentOptimizer.generate_alternatives(candidates, budget=30000, current_expected_loss=300000)
    assert len(alts) == 4


# ─── 5. Integrated FastAPI Router End-to-End Tests ───────────────────────────────

@pytest.mark.asyncio
async def test_risk_analyzer_router_end_to_end(monkeypatch):
    mock_db = _MockDB()
    # Seed ArgoLock scan & findings
    await mock_db["scans"].insert_one({
        "id": "scan-e2e-1",
        "name": "Prod API Audit",
        "scope": {"target": "https://api.argolock-demo.com", "authorized": True},
        "status": "completed",
        "finding_count": 2,
        "critical_count": 1,
        "high_count": 1,
        "medium_count": 0,
        "low_count": 0,
        "tool_results": {
            "nmap": {"parsed_data": {"open_ports": [{"port": 443, "protocol": "tcp", "service": "https"}]}},
            "subfinder": {"parsed_data": {"subdomains": [{"subdomain": "auth.argolock-demo.com"}]}},
        },
        "created_at": "2026-12-01T10:00:00Z",
    })
    await mock_db["findings"].insert_one({
        "id": "find-e2e-1",
        "scan_id": "scan-e2e-1",
        "title": "Unauthenticated SQL Injection",
        "description": "SQL injection in login handler",
        "severity": "critical",
        "owasp_category": "A03:2021 Injection",
        "cvss_score": 9.8,
        "affected_endpoint": "https://api.argolock-demo.com/auth/login",
        "confirmed": True,
        "false_positive": False,
        "tags": ["sqli", "kev"],
    })
    await mock_db["findings"].insert_one({
        "id": "find-e2e-2",
        "scan_id": "scan-e2e-1",
        "title": "Weak TLS 1.1 Cipher Suite",
        "description": "Outdated TLS protocol enabled",
        "severity": "high",
        "owasp_category": "A02:2021 Cryptographic Failures",
        "cvss_score": 7.4,
        "affected_endpoint": "https://api.argolock-demo.com",
        "confirmed": True,
        "false_positive": False,
        "tags": ["tls"],
    })

    monkeypatch.setattr(risk_analyzer_router.risk_analyzer_service, "_db_getter", lambda: mock_db)
    monkeypatch.setattr(risk_analyzer_router.compliance_soc_service, "_db_getter", lambda: mock_db)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Sync ArgoLock scans into Risk Analyzer
        sync_res = await client.post("/api/risk-analyzer/sync-all")
        assert sync_res.status_code == 200
        sync_data = sync_res.json()
        assert sync_data["scans_processed"] == 1
        assert sync_data["findings_processed"] == 2
        assert sync_data["risk_assessments_updated"] == 2
        assert sync_data["soc_incidents_created"] == 2

        # 2. Executive Overview (global + scan-scoped)
        exec_res = await client.get("/api/risk-analyzer/executive/overview?scan_id=scan-e2e-1")
        assert exec_res.status_code == 200
        exec_data = exec_res.json()
        assert exec_data["overall_risk_score"] > 0
        assert exec_data["financial"]["annual_expected_loss"] > 0

        # Verify scan.tool_results open_ports & subdomains were ingested into assets
        assets_res = await client.get("/api/risk-analyzer/assets")
        assert assets_res.status_code == 200
        asset_names = [a["name"] for a in assets_res.json()]
        assert "api.argolock-demo.com" in asset_names
        assert "auth.argolock-demo.com" in asset_names
        main_asset = next(a for a in assets_res.json() if a["name"] == "api.argolock-demo.com")
        assert any("443/tcp" in p for p in main_asset["open_ports"])

        # 3. Monte Carlo Simulation
        sim_res = await client.post("/api/risk-analyzer/financial/simulate", json={
            "simulation_count": 2000,
            "random_seed": 7,
        })
        assert sim_res.status_code == 200
        sim_data = sim_res.json()
        assert len(sim_data["factors_summary"]) == 11
        assert sim_data["p95_loss"] >= sim_data["p50_loss"]

        # 4. Attack Paths
        ap_res = await client.get("/api/risk-analyzer/attack-paths")
        assert ap_res.status_code == 200
        assert ap_res.json()["summary"]["total_paths"] >= 1

        # 5. Investment Optimization
        opt_res = await client.post("/api/risk-analyzer/optimization/run", json={
            "budget": 50000,
            "algorithm": "KNAPSACK",
        })
        assert opt_res.status_code == 200
        assert len(opt_res.json()["strategies"]) == 4
        assert len(opt_res.json()["budget_curve"]) == 8

        # 6. Compliance Overview & Toggle
        comp_res = await client.get("/api/risk-analyzer/compliance/overview")
        assert comp_res.status_code == 200
        assert comp_res.json()["summary"]["frameworks_count"] == 6
        assert comp_res.json()["summary"]["open_gaps_count"] >= 1

        toggle_res = await client.post("/api/risk-analyzer/compliance/controls/ISO-A.8.8/toggle", json={
            "implemented": True,
            "notes": "Mitigated in staging",
        })
        assert toggle_res.status_code == 200
        assert toggle_res.json()["implemented"] is True

        # 7. SOC Operations, Triage & SOAR Playbook + Approval Gate
        soc_res = await client.get("/api/risk-analyzer/soc/overview")
        assert soc_res.status_code == 200
        incidents = soc_res.json()["incidents"]
        assert len(incidents) == 2

        triage_res = await client.post(f"/api/risk-analyzer/soc/incidents/{incidents[0]['id']}/triage", json={
            "decision": "CONFIRMED",
            "notes": "Validated exploitability",
        })
        assert triage_res.status_code == 200
        assert triage_res.json()["status"] == "INVESTIGATING"

        exec_pb_res = await client.post("/api/risk-analyzer/soc/playbooks/pb-ransomware-01/execute", json={
            "target": "api.argolock-demo.com",
            "incident_id": incidents[0]["id"],
        })
        assert exec_pb_res.status_code == 200
        pb_data = exec_pb_res.json()
        assert pb_data["status"] == "AWAITING_APPROVAL"
        assert pb_data["approval_id"] is not None

        appr_res = await client.post(f"/api/risk-analyzer/soc/approvals/{pb_data['approval_id']}/decide", json={
            "approved": True,
        })
        assert appr_res.status_code == 200
        assert appr_res.json()["status"] == "APPROVED"
