"""
Integrated AI-Risk Analyzer REST API Router (/api/risk-analyzer)
Exposes:
- Automatic Scan/Finding Synchronization
- Executive Risk & Financial Overview
- Financial Profile Configuration & Monte Carlo Loss Simulation (ALE, P10-P95)
- Asset Inventory & Network Topology
- 7-Factor Contextual Cyber Risk Assessments & Risk Register
- Attack Graph, Path Scoring, Chokepoints & Threat Scenarios
- 0/1 Knapsack Investment Portfolio Optimization & Budget Curve
- Compliance Frameworks (ISO 27001, NIST CSF, SOC 2, PCI-DSS, CIS, GDPR)
- SOC Incident Correlation, Triage & SOAR Playbook Execution
"""
from __future__ import annotations

from typing import Any, Dict, Optional
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.models.risk_analyzer_models import (
    MonteCarloSimulationRequest,
    OptimizationRequest,
)
from app.services.compliance_soc_service import ComplianceAndSOCService
from app.services.risk_analyzer_service import RiskAnalyzerService

router = APIRouter(prefix="/api/risk-analyzer", tags=["AI Risk Analyzer"])

risk_analyzer_service = RiskAnalyzerService()
compliance_soc_service = ComplianceAndSOCService()


# ─── Request Schemas ─────────────────────────────────────────────────────────────

class FinancialProfileUpdateRequest(BaseModel):
    currency: Optional[str] = None
    annual_revenue: Optional[float] = None
    hourly_revenue: Optional[float] = None
    operating_days_per_year: Optional[int] = None
    hours_per_day: Optional[int] = None
    incident_response_hourly_cost: Optional[float] = None
    backup_recovery_hourly_cost: Optional[float] = None
    employee_count: Optional[int] = None
    average_hourly_employee_cost: Optional[float] = None
    customer_count: Optional[int] = None
    cost_per_record: Optional[float] = None
    average_customer_value: Optional[float] = None
    security_budget_default: Optional[float] = None


class CreateAssetRequest(BaseModel):
    name: str
    hostname_or_url: str
    asset_type: str = "WEB_APPLICATION"
    criticality: str = "HIGH"
    environment: str = "PRODUCTION"
    data_classification: str = "CONFIDENTIAL"
    internet_exposed: bool = True
    business_value: float = 500000.0
    financial_dependency_factor: float = 0.75
    active_controls: list[str] = Field(default_factory=list)


class CreateNetworkLinkRequest(BaseModel):
    source_asset_id: str
    destination_asset_id: str
    relationship_type: str = "NETWORK_REACHABILITY"
    protocol: str = "TCP"
    port: Optional[int] = None
    verified: bool = True
    confidence: float = 0.85


class CreateRiskRegisterRequest(BaseModel):
    title: str
    description: str = ""
    asset_name: str = ""
    risk_score: float = 65.0
    risk_level: str = "HIGH"
    expected_annual_loss: float = 50000.0
    owner: str = "Security Team"
    mitigation_plan: str = ""


class UpdateRiskRegisterRequest(BaseModel):
    status: Optional[str] = None
    owner: Optional[str] = None
    mitigation_plan: Optional[str] = None
    due_date: Optional[str] = None
    risk_score: Optional[float] = None


class ToggleControlRequest(BaseModel):
    implemented: bool
    notes: str = ""


class TriageIncidentRequest(BaseModel):
    decision: str
    analyst: str = "SOC Operator"
    notes: Optional[str] = None


class ExecutePlaybookRequest(BaseModel):
    target: str
    incident_id: Optional[str] = None
    actor: str = "SOC Operator"


class DecideApprovalRequest(BaseModel):
    approved: bool
    approver: str = "SOC Commander"


# ─── 1. Sync & Executive Overview ────────────────────────────────────────────────

@router.post("/sync-all")
async def sync_all_scans(scan_id: Optional[str] = None):
    """Ingest ArgoLock scans and findings into Risk Analyzer models and Risk Register."""
    res = await risk_analyzer_service.sync_from_scans(scan_id=scan_id)
    soc_created = await compliance_soc_service.sync_incidents_from_findings()
    res["soc_incidents_created"] = soc_created
    return res


@router.get("/executive/overview")
async def get_executive_overview(scan_id: Optional[str] = None):
    """Aggregate Cyber Risk Score, Financial ALE, Attack Paths, Risk Drivers, and Trends."""
    return await risk_analyzer_service.get_executive_overview(scan_id=scan_id)


# ─── 2. Financial Profile & Monte Carlo Simulation ───────────────────────────────

@router.get("/financial/profile")
async def get_financial_profile():
    profile = await risk_analyzer_service.get_financial_profile()
    return profile.model_dump()


@router.put("/financial/profile")
async def update_financial_profile(req: FinancialProfileUpdateRequest):
    profile = await risk_analyzer_service.update_financial_profile(req.model_dump(exclude_none=True))
    return profile.model_dump()


@router.post("/financial/simulate")
async def run_monte_carlo_simulation(req: MonteCarloSimulationRequest):
    return await risk_analyzer_service.run_monte_carlo_simulation(req)


@router.get("/financial/simulations")
async def list_financial_simulations(limit: int = 15, scan_id: Optional[str] = None):
    return await risk_analyzer_service.list_financial_simulations(limit=limit, scan_id=scan_id)


# ─── 3. Assets & Network Topology ────────────────────────────────────────────────

@router.get("/assets")
async def list_assets():
    assets = await risk_analyzer_service.list_assets()
    return [a.model_dump() for a in assets]


@router.post("/assets")
async def create_asset(req: CreateAssetRequest):
    asset = await risk_analyzer_service.create_asset(req.model_dump())
    return asset.model_dump()


@router.delete("/assets/{asset_id}")
async def delete_asset(asset_id: str):
    deleted = await risk_analyzer_service.delete_asset(asset_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Asset not found")
    return {"deleted": True, "asset_id": asset_id}


@router.post("/network/relationships")
async def add_network_relationship(req: CreateNetworkLinkRequest):
    rel = await risk_analyzer_service.add_network_relationship(req.model_dump())
    return rel.model_dump()


# ─── 4. Contextual Risk Assessments & Risk Register ──────────────────────────────

@router.get("/risk/assessments")
async def list_risk_assessments(scan_id: Optional[str] = None):
    return await risk_analyzer_service.get_risk_assessments(scan_id=scan_id)


@router.get("/risk/register")
async def list_risk_register(status: Optional[str] = None):
    return await compliance_soc_service.list_risk_register(status=status)


@router.post("/risk/register")
async def create_risk_register_item(req: CreateRiskRegisterRequest):
    item = await compliance_soc_service.create_risk_register_item(req.model_dump())
    return item.model_dump()


@router.patch("/risk/register/{item_id}")
async def update_risk_register_item(item_id: str, req: UpdateRiskRegisterRequest):
    updated = await compliance_soc_service.update_risk_register_item(item_id, req.model_dump(exclude_none=True))
    if not updated:
        raise HTTPException(status_code=404, detail="Risk register item not found")
    return updated


# ─── 5. Attack Paths, Chokepoints & Threat Scenarios ─────────────────────────────

@router.get("/attack-paths")
async def get_attack_paths(scan_id: Optional[str] = None):
    return await risk_analyzer_service.analyze_attack_paths(scan_id=scan_id)


# ─── 6. Investment Portfolio Optimization ────────────────────────────────────────

@router.post("/optimization/run")
async def run_investment_optimization(req: OptimizationRequest):
    return await risk_analyzer_service.run_investment_optimization(req)


# ─── 7. Compliance Frameworks & Controls ─────────────────────────────────────────

@router.get("/compliance/overview")
async def get_compliance_overview(scan_id: Optional[str] = None):
    return await compliance_soc_service.get_compliance_overview(scan_id=scan_id)


@router.post("/compliance/controls/{control_id}/toggle")
async def toggle_compliance_control(control_id: str, req: ToggleControlRequest):
    return await compliance_soc_service.toggle_control_status(
        control_id=control_id,
        implemented=req.implemented,
        notes=req.notes,
    )


# ─── 8. SOC Operations & SOAR Playbooks ──────────────────────────────────────────

@router.get("/soc/overview")
async def get_soc_overview():
    return await compliance_soc_service.get_soc_overview()


@router.post("/soc/incidents/{incident_id}/triage")
async def triage_soc_incident(incident_id: str, req: TriageIncidentRequest):
    updated = await compliance_soc_service.triage_incident(
        incident_id=incident_id,
        decision=req.decision,
        analyst=req.analyst,
        notes=req.notes,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="SOC incident not found")
    return updated


@router.post("/soc/playbooks/{playbook_id}/execute")
async def execute_soar_playbook(playbook_id: str, req: ExecutePlaybookRequest):
    res = await compliance_soc_service.execute_playbook(
        playbook_id=playbook_id,
        target=req.target,
        incident_id=req.incident_id,
        actor=req.actor,
    )
    if not res:
        raise HTTPException(status_code=404, detail="Playbook not found")
    return res


@router.post("/soc/approvals/{approval_id}/decide")
async def decide_soc_approval(approval_id: str, req: DecideApprovalRequest):
    res = await compliance_soc_service.decide_approval(
        approval_id=approval_id,
        approved=req.approved,
        approver=req.approver,
    )
    if not res:
        raise HTTPException(status_code=404, detail="Approval request not found")
    return res
