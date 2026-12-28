from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid

from pydantic import BaseModel, Field, ConfigDict, field_serializer


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


# ── Enumerations ──────────────────────────────────────────────────────────────

class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    PARTIALLY_COMPLETED = "partially_completed"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    # Legacy backward-compatible aliases
    PENDING = "queued"
    RECON = "running"
    SCANNING = "running"
    EXPLOITING = "running"
    AI_ANALYSIS = "running"
    REPORTING = "running"


class StageStatus(str, Enum):
    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIALLY_COMPLETED = "partially_completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    SKIPPED = "skipped"


class StageOutcome(str, Enum):
    UNREACHABLE = "unreachable"
    BLOCKED = "blocked"
    SCANNED_WITH_NO_FINDINGS = "scanned_with_no_findings"
    FINDINGS_FOUND = "findings_found"
    PARTIAL = "partial"
    ERROR = "error"
    CLEAN = "clean"


class StageRecord(BaseModel):
    name: str
    status: StageStatus = StageStatus.PENDING
    outcome: Optional[StageOutcome] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    heartbeat_at: Optional[datetime] = None
    summary: Optional[str] = None
    error: Optional[str] = None
    findings_count: int = 0
    tools_executed: List[str] = Field(default_factory=list)

    model_config = ConfigDict(use_enum_values=True)


def default_stages() -> Dict[str, StageRecord]:
    return {
        "recon": StageRecord(name="Reconnaissance"),
        "scanning": StageRecord(name="Vulnerability Scanning"),
        "exploitation": StageRecord(name="Controlled Exploitation"),
        "ai_analysis": StageRecord(name="AI Risk Scoring & Remediation"),
        "reporting": StageRecord(name="Report Generation"),
    }


class ScanPhase(str, Enum):
    RECON = "recon"
    SCANNING = "scanning"
    EXPLOITATION = "exploitation"
    AI_ANALYSIS = "ai_analysis"
    REPORTING = "reporting"


class ToolStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"


class ExploitationStageStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"


class ExploitationStageInfo(BaseModel):
    name: str
    status: ExploitationStageStatus = ExploitationStageStatus.PENDING
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    summary: Optional[str] = None
    findings_count: int = 0


def default_exploitation_stages() -> Dict[str, ExploitationStageInfo]:
    return {
        "web_app": ExploitationStageInfo(name="Web Application Exploits"),
        "xss": ExploitationStageInfo(name="Cross-Site Scripting (XSS)"),
        "network": ExploitationStageInfo(name="Network Exploits"),
        "system_host": ExploitationStageInfo(name="System & Host Exploits"),
        "personnel_social": ExploitationStageInfo(name="Personnel & Social Engineering Exploits"),
        "shannon_secrets": ExploitationStageInfo(name="Shannon Entropy Secrets Audit"),
    }


# ── Tool Result ───────────────────────────────────────────────────────────────


class ToolResult(BaseModel):
    tool_name: str
    status: ToolStatus = ToolStatus.PENDING
    tool_version: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    raw_output: Optional[str] = None
    parsed_data: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    exit_code: Optional[int] = None


# ── Scan Models ───────────────────────────────────────────────────────────────

class ScanScope(BaseModel):
    """Authorized scope declaration for a scan target."""
    target: str = Field(..., description="Target domain, IP, or CIDR range")
    authorized: bool = Field(True, description="User confirms they own/have authorization")
    authorization_note: Optional[str] = Field(None, description="Authorization details (e.g. bug bounty program)")
    excluded_paths: List[str] = Field(default_factory=list)
    max_depth: int = Field(3, ge=1, le=10)


class ScanConfig(BaseModel):
    """Configuration for a scan run."""
    phases: List[ScanPhase] = Field(
        default=[ScanPhase.RECON, ScanPhase.SCANNING, ScanPhase.AI_ANALYSIS, ScanPhase.REPORTING]
    )
    safe_mode: bool = True
    enable_exploitation: bool = False
    nuclei_severity: List[str] = Field(default=["critical", "high", "medium"])
    nmap_ports: str = "top-1000"
    timeout_minutes: int = Field(60, ge=5, le=480)


class ScopeDraftRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=2048)
    excluded_paths: List[str] = Field(default_factory=list, max_length=100)


class CreateScanRequest(BaseModel):
    scope: ScanScope
    config: ScanConfig = Field(default_factory=ScanConfig)
    name: Optional[str] = None


class ScanDocument(BaseModel):
    """MongoDB document for a scan."""
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    tenant_id: str = Field(default="tenant_default", description="Tenant isolation identifier")
    name: Optional[str] = None
    scope: ScanScope
    config: ScanConfig
    status: ScanStatus = ScanStatus.QUEUED
    current_phase: Optional[str] = None
    progress_percent: int = 0
    created_at: datetime = Field(default_factory=utc_now)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    heartbeat_at: Optional[datetime] = None
    cancelled_at: Optional[datetime] = None
    stalled_reason: Optional[str] = None
    tool_results: Dict[str, ToolResult] = Field(default_factory=dict)
    finding_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    error: Optional[str] = None
    stages: Dict[str, StageRecord] = Field(default_factory=default_stages)
    exploitation_stages: Dict[str, ExploitationStageInfo] = Field(default_factory=default_exploitation_stages)
    coverage: Optional[str] = None
    coverage_summary: Optional[str] = None
    target_reachable: Optional[bool] = None
    agent_plan: Optional[Dict[str, Any]] = None

    model_config = ConfigDict(use_enum_values=True)
    
    @field_serializer("created_at", "started_at", "completed_at", "heartbeat_at", "cancelled_at")
    def serialize_dt(self, v: Optional[datetime]) -> Optional[str]:
        if v is None:
            return None
        return (v.replace(tzinfo=timezone.utc) if v.tzinfo is None else v).isoformat().replace("+00:00", "Z")
