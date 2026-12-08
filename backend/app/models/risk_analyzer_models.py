"""
Data Models & Schemas for Integrated AI-Risk Analyzer inside ArgoLock.
Provides typed Pydantic v2 models for Assets, Financial Profiles, Contextual Risk Scoring,
Monte Carlo Financial Simulation, Attack Graphs, Threat Scenarios, Investment Optimization,
Compliance Frameworks, Risk Register, SOC Incidents, and SOAR Playbooks.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


# ─── Enumerations ────────────────────────────────────────────────────────────────

class AssetCriticality(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AssetEnvironment(str, Enum):
    PRODUCTION = "PRODUCTION"
    DISASTER_RECOVERY = "DISASTER_RECOVERY"
    STAGING = "STAGING"
    TESTING = "TESTING"
    DEVELOPMENT = "DEVELOPMENT"
    OTHER = "OTHER"


class AssetType(str, Enum):
    WEB_APPLICATION = "WEB_APPLICATION"
    API_SERVICE = "API_SERVICE"
    DATABASE = "DATABASE"
    SERVER = "SERVER"
    NETWORK_DEVICE = "NETWORK_DEVICE"
    CLOUD_RESOURCE = "CLOUD_RESOURCE"
    IDENTITY_PROVIDER = "IDENTITY_PROVIDER"
    CONTAINER = "CONTAINER"


class DataClassification(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    VERY_HIGH = "VERY_HIGH"
    CRITICAL = "CRITICAL"


class ExploitAvailability(str, Enum):
    YES = "YES"
    NO = "NO"
    UNKNOWN = "UNKNOWN"


class ValidationStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    LIKELY_EXPLOITABLE = "LIKELY_EXPLOITABLE"
    INCONCLUSIVE = "INCONCLUSIVE"
    LIKELY_NOT_VULNERABLE = "LIKELY_NOT_VULNERABLE"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class AttackPathNodeType(str, Enum):
    ENTRY_POINT = "ENTRY_POINT"
    ASSET = "ASSET"
    VULNERABILITY = "VULNERABILITY"
    BUSINESS_SERVICE = "BUSINESS_SERVICE"
    TARGET = "TARGET"


class AttackPathEdgeType(str, Enum):
    REACHES = "REACHES"
    EXPLOITS = "EXPLOITS"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    ACCESSES = "ACCESSES"


class AttackPathStatus(str, Enum):
    HIGH_CONFIDENCE = "HIGH_CONFIDENCE"
    POSSIBLE = "POSSIBLE"
    BLOCKED = "BLOCKED"


class AttackerProfile(str, Enum):
    EXTERNAL_ATTACKER = "EXTERNAL_ATTACKER"
    RANSOMWARE_GROUP = "RANSOMWARE_GROUP"
    INSIDER = "INSIDER"
    APT = "APT"


class OptimizationAlgorithm(str, Enum):
    KNAPSACK = "KNAPSACK"
    GREEDY = "GREEDY"


class RemediationType(str, Enum):
    PATCH = "PATCH"
    UPGRADE = "UPGRADE"
    CONFIGURATION_CHANGE = "CONFIGURATION_CHANGE"
    NETWORK_SEGMENTATION = "NETWORK_SEGMENTATION"
    ACCESS_CONTROL = "ACCESS_CONTROL"
    MFA = "MFA"
    WAF_RULE = "WAF_RULE"
    FIREWALL_RULE = "FIREWALL_RULE"
    VIRTUAL_PATCH = "VIRTUAL_PATCH"
    COMPENSATING_CONTROL = "COMPENSATING_CONTROL"
    ASSET_RETIREMENT = "ASSET_RETIREMENT"


class RemediationPriorityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


# ─── Core Domain Records ─────────────────────────────────────────────────────────

class RiskAsset(BaseModel):
    id: str = Field(default_factory=lambda: f"asset-{uuid.uuid4().hex[:8]}")
    name: str
    hostname_or_url: str
    asset_type: AssetType = AssetType.WEB_APPLICATION
    criticality: AssetCriticality = AssetCriticality.HIGH
    environment: AssetEnvironment = AssetEnvironment.PRODUCTION
    data_classification: DataClassification = DataClassification.CONFIDENTIAL
    internet_exposed: bool = True
    business_value: float = 500000.0
    financial_dependency_factor: float = 0.75
    business_service_id: Optional[str] = None
    active_controls: List[str] = Field(default_factory=list)
    scan_ids: List[str] = Field(default_factory=list)
    open_ports: List[str] = Field(default_factory=list)
    source: str = "argolock_scan"
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class BusinessService(BaseModel):
    id: str = Field(default_factory=lambda: f"svc-{uuid.uuid4().hex[:8]}")
    name: str
    criticality: AssetCriticality = AssetCriticality.CRITICAL
    revenue_dependency: float = 0.85
    daily_transaction_count: int = 25000
    description: str = ""


class NetworkRelationship(BaseModel):
    id: str = Field(default_factory=lambda: f"rel-{uuid.uuid4().hex[:8]}")
    source_asset_id: str
    destination_asset_id: str
    relationship_type: str = "NETWORK_REACHABILITY"
    protocol: str = "TCP"
    port: Optional[int] = None
    direction: str = "OUTBOUND"
    verified: bool = True
    confidence: float = 0.85
    evidence: Dict[str, Any] = Field(default_factory=dict)


class FinancialProfile(BaseModel):
    id: str = "default_org_profile"
    currency: str = "USD"
    annual_revenue: float = 12000000.0
    hourly_revenue: float = 6000.0
    operating_days_per_year: int = 250
    hours_per_day: int = 8
    incident_response_hourly_cost: float = 250.0
    backup_recovery_hourly_cost: float = 180.0
    employee_count: int = 120
    average_hourly_employee_cost: float = 55.0
    customer_count: int = 5000
    cost_per_record: float = 165.0
    average_customer_value: float = 1200.0
    security_budget_default: float = 150000.0
    updated_at: str = Field(default_factory=utc_now_iso)


class RiskAssessmentRecord(BaseModel):
    id: str = Field(default_factory=lambda: f"risk-{uuid.uuid4().hex[:8]}")
    scan_id: Optional[str] = None
    finding_id: str
    finding_title: str
    asset_id: str
    asset_name: str
    cve_id: Optional[str] = None
    cvss_score: float = 0.0
    final_risk_score: float
    risk_level: RiskLevel
    risk_method: str = "CONTEXTUAL_WEIGHTED"
    risk_model_version: str = "2.0"
    likelihood_score: float
    impact_score: float
    exposure_score: float
    exploitability_score: float
    validation_score: float
    control_score: float
    business_criticality_score: float
    factors_snapshot: List[Dict[str, Any]] = Field(default_factory=list)
    explanation: List[str] = Field(default_factory=list)
    risk_reducers: List[str] = Field(default_factory=list)
    configuration_snapshot: Dict[str, Any] = Field(default_factory=dict)
    input_snapshot: Dict[str, Any] = Field(default_factory=dict)
    calculated_at: str = Field(default_factory=utc_now_iso)


class MonteCarloSimulationRequest(BaseModel):
    scan_id: Optional[str] = None
    asset_id: Optional[str] = None
    simulation_count: int = Field(default=10000, ge=1000, le=50000)
    random_seed: int = 42
    risk_score_override: Optional[float] = None
    custom_downtime: Optional[Dict[str, float]] = None
    custom_annual_probability: Optional[float] = None


class RiskRegisterItem(BaseModel):
    id: str = Field(default_factory=lambda: f"reg-{uuid.uuid4().hex[:8]}")
    title: str
    description: str
    asset_id: Optional[str] = None
    asset_name: str = ""
    scan_id: Optional[str] = None
    finding_id: Optional[str] = None
    risk_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.HIGH
    expected_annual_loss: float = 0.0
    status: str = "OPEN"  # OPEN | MITIGATING | ACCEPTED | CLOSED
    owner: str = "Security Team"
    mitigation_plan: str = ""
    due_date: Optional[str] = None
    source: str = "argolock_sync"
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class OptimizationRequest(BaseModel):
    scan_id: Optional[str] = None
    budget: float = Field(default=150000.0, ge=0.0)
    algorithm: OptimizationAlgorithm = OptimizationAlgorithm.KNAPSACK
    horizon_years: int = 1


class SOCIncident(BaseModel):
    id: str = Field(default_factory=lambda: f"inc-{uuid.uuid4().hex[:8]}")
    incident_number: str
    title: str
    description: str = ""
    severity: str = "HIGH"
    status: str = "OPEN"  # OPEN | INVESTIGATING | CONTAINED | RESOLVED | FALSE_POSITIVE
    triage_decision: Optional[str] = None
    owner: str = "Unassigned"
    assigned_team: str = "SOC Tier 2"
    scan_id: Optional[str] = None
    finding_id: Optional[str] = None
    asset_name: str = ""
    financial_exposure: float = 0.0
    source: str = "argolock_correlation"
    notes: List[Dict[str, Any]] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
