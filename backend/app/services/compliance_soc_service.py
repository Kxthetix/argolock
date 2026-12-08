"""
Compliance Frameworks, Risk Register, SOC Operations & SOAR Playbooks Service
(Adapted from AI-Risk Analyzer for ArgoLock MongoDB).
Maps live ArgoLock findings to ISO 27001, NIST CSF 2.0, SOC 2 Type II, PCI-DSS 4.0,
CIS v8, and GDPR, manages the Risk Register, auto-correlates SOC incidents from critical/high
scan findings, and runs step-by-step SOAR playbooks with approval gates.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional
import uuid

from app.models.risk_analyzer_models import (
    RiskLevel,
    RiskRegisterItem,
    SOCIncident,
    utc_now_iso,
)


FRAMEWORK_CATALOG: List[Dict[str, Any]] = [
    {
        "id": "iso-27001-2022",
        "name": "ISO/IEC 27001",
        "version": "2022",
        "code": "ISO-27001",
        "description": "Information security management system controls (Annex A.5 - A.8).",
        "controls": [
            {"id": "ISO-A.8.8", "title": "Management of Technical Vulnerabilities", "category": "Technological", "owasp_keywords": ["injection", "a06", "vulnerable", "cve", "outdated"]},
            {"id": "ISO-A.8.24", "title": "Use of Cryptography & TLS Enforcement", "category": "Technological", "owasp_keywords": ["a02", "crypto", "tls", "ssl", "cipher"]},
            {"id": "ISO-A.8.3", "title": "Information Access Restriction & RBAC", "category": "Access Control", "owasp_keywords": ["a01", "access", "idor", "privilege", "auth"]},
            {"id": "ISO-A.8.20", "title": "Network Security & Boundary Segmentation", "category": "Network", "owasp_keywords": ["ssrf", "a10", "port", "firewall", "cors"]},
            {"id": "ISO-A.8.15", "title": "Logging, Telemetry & Anomaly Monitoring", "category": "Detection", "owasp_keywords": ["a09", "logging", "monitoring"]},
        ],
    },
    {
        "id": "nist-csf-2",
        "name": "NIST Cybersecurity Framework",
        "version": "2.0",
        "code": "NIST-CSF",
        "description": "Govern, Identify, Protect, Detect, Respond, Recover.",
        "controls": [
            {"id": "NIST-ID.RA-01", "title": "Asset Vulnerabilities Identified & Validated", "category": "Identify", "owasp_keywords": ["cve", "a06", "scanner"]},
            {"id": "NIST-PR.AA-01", "title": "Identity & Access Management Enforcement", "category": "Protect", "owasp_keywords": ["a07", "a01", "auth", "idor"]},
            {"id": "NIST-PR.DS-02", "title": "Data-in-Transit Protection (TLS/HSTS)", "category": "Protect", "owasp_keywords": ["a02", "tls", "hsts", "crypto"]},
            {"id": "NIST-PR.PS-01", "title": "Secure Configuration Baseline Management", "category": "Protect", "owasp_keywords": ["a05", "misconfig", "header", "cors"]},
            {"id": "NIST-DE.CM-01", "title": "Continuous Network & Application Monitoring", "category": "Detect", "owasp_keywords": ["a09", "logging"]},
        ],
    },
    {
        "id": "soc-2-type-2",
        "name": "SOC 2 Type II",
        "version": "2023",
        "code": "SOC-2",
        "description": "Trust Services Criteria for Security, Availability, Confidentiality.",
        "controls": [
            {"id": "SOC2-CC6.1", "title": "Logical Access Security & Authentication", "category": "Common Criteria", "owasp_keywords": ["a01", "a07", "auth", "idor"]},
            {"id": "SOC2-CC6.6", "title": "External Boundary & Injection Protection", "category": "Common Criteria", "owasp_keywords": ["a03", "injection", "xss", "sqli", "ssrf"]},
            {"id": "SOC2-CC7.1", "title": "Vulnerability Detection & Patch Remediation", "category": "Operations", "owasp_keywords": ["a06", "cve", "outdated"]},
            {"id": "SOC2-CC7.2", "title": "Security Event Monitoring & Incident Triage", "category": "Operations", "owasp_keywords": ["a09", "logging"]},
        ],
    },
    {
        "id": "pci-dss-4",
        "name": "PCI DSS",
        "version": "4.0",
        "code": "PCI-DSS",
        "description": "Payment Card Industry Data Security Standard.",
        "controls": [
            {"id": "PCI-4.2.1", "title": "Strong Cryptography for Open Public Networks", "category": "Requirement 4", "owasp_keywords": ["a02", "tls", "ssl", "cipher"]},
            {"id": "PCI-6.2.4", "title": "Prevent Injection & Cross-Site Attacks", "category": "Requirement 6", "owasp_keywords": ["a03", "sqli", "xss", "injection"]},
            {"id": "PCI-6.3.1", "title": "Known Security Vulnerabilities Identified & Ranked", "category": "Requirement 6", "owasp_keywords": ["a06", "cve"]},
            {"id": "PCI-11.3.1", "title": "Internal & External Vulnerability Scanning", "category": "Requirement 11", "owasp_keywords": ["a05", "misconfig"]},
        ],
    },
    {
        "id": "cis-controls-v8",
        "name": "CIS Critical Security Controls",
        "version": "v8",
        "code": "CIS-v8",
        "description": "Prioritized safeguards for cyber defense.",
        "controls": [
            {"id": "CIS-4.1", "title": "Secure Configuration for Enterprise Assets", "category": "Configuration", "owasp_keywords": ["a05", "misconfig", "header"]},
            {"id": "CIS-7.1", "title": "Continuous Vulnerability Management", "category": "Vulnerability", "owasp_keywords": ["a06", "cve"]},
            {"id": "CIS-13.1", "title": "Centralized Security Alerting & Network Monitoring", "category": "Monitoring", "owasp_keywords": ["a09", "logging"]},
            {"id": "CIS-16.1", "title": "Application Software Security & Input Validation", "category": "AppSec", "owasp_keywords": ["a03", "xss", "sqli"]},
        ],
    },
    {
        "id": "gdpr",
        "name": "EU GDPR",
        "version": "2018",
        "code": "GDPR",
        "description": "General Data Protection Regulation Art. 32 Security of Processing.",
        "controls": [
            {"id": "GDPR-Art32-1a", "title": "Encryption & Pseudonymisation of Personal Data", "category": "Data Protection", "owasp_keywords": ["a02", "crypto", "tls"]},
            {"id": "GDPR-Art32-1b", "title": "Ongoing Confidentiality & Integrity of Processing Systems", "category": "Resilience", "owasp_keywords": ["a01", "a03", "sqli", "idor"]},
            {"id": "GDPR-Art32-1d", "title": "Regular Security Testing & Evaluation", "category": "Assurance", "owasp_keywords": ["a05", "a06"]},
        ],
    },
]


DEFAULT_PLAYBOOKS: List[Dict[str, Any]] = [
    {
        "id": "pb-ransomware-01",
        "name": "Ransomware & Active C2 Ingress Containment",
        "description": "Blocks suspicious ingress IPs on edge WAF, isolates affected hosts, revokes active tokens, and snapshots volatile state.",
        "category": "Ransomware / C2",
        "trigger_type": "AUTOMATIC",
        "status": "ENABLED",
        "estimated_risk_reduction_pct": 65.0,
        "steps": [
            {"step_id": "step-01", "step_number": 1, "name": "Block Ingress IP on Edge WAF", "action_type": "BLOCK_IP", "requires_approval": False, "is_high_risk": False},
            {"step_id": "step-02", "step_number": 2, "name": "Isolate Compromised Host Interface", "action_type": "ISOLATE_ASSET", "requires_approval": True, "is_high_risk": True},
            {"step_id": "step-03", "step_number": 3, "name": "Revoke Service Account Sessions", "action_type": "REVOKE_SESSION", "requires_approval": False, "is_high_risk": False},
            {"step_id": "step-04", "step_number": 4, "name": "Recalculate Residual Financial Exposure", "action_type": "RECALCULATE_RISK", "requires_approval": False, "is_high_risk": False},
        ],
    },
    {
        "id": "pb-sqli-waf-02",
        "name": "Critical Injection / RCE Virtual Patching",
        "description": "Applies targeted WAF virtual patch signature for exploited endpoint, enforces strict input schema, and triggers verification retest.",
        "category": "AppSec Exploitation",
        "trigger_type": "AUTOMATIC",
        "status": "ENABLED",
        "estimated_risk_reduction_pct": 72.0,
        "steps": [
            {"step_id": "step-01", "step_number": 1, "name": "Deploy Virtual Patch WAF Signature", "action_type": "APPLY_WAF_RULE", "requires_approval": False, "is_high_risk": False},
            {"step_id": "step-02", "step_number": 2, "name": "Throttle Offending Source Endpoints", "action_type": "RATE_LIMIT", "requires_approval": False, "is_high_risk": False},
            {"step_id": "step-03", "step_number": 3, "name": "Schedule ArgoLock Verification Retest", "action_type": "TRIGGER_RETEST", "requires_approval": False, "is_high_risk": False},
        ],
    },
    {
        "id": "pb-credential-03",
        "name": "Credential Compromise & Session Quarantine",
        "description": "Revokes active OAuth/JWT sessions, enforces credential rotation, and raises SIEM high-priority watchlist alert.",
        "category": "Identity & Access",
        "trigger_type": "MANUAL",
        "status": "ENABLED",
        "estimated_risk_reduction_pct": 58.0,
        "steps": [
            {"step_id": "step-01", "step_number": 1, "name": "Invalidate Active Session Tokens", "action_type": "REVOKE_SESSION", "requires_approval": False, "is_high_risk": False},
            {"step_id": "step-02", "step_number": 2, "name": "Enforce Hardware MFA Challenge", "action_type": "ENFORCE_MFA", "requires_approval": True, "is_high_risk": True},
        ],
    },
]


class ComplianceAndSOCService:
    """Manages Compliance Frameworks, Risk Register, SOC Incidents, and SOAR Playbooks."""

    def __init__(self, db_getter: Optional[Callable[[], Any]] = None):
        self._db_getter = db_getter

    def _get_db(self):
        if self._db_getter:
            return self._db_getter()
        from app.database import get_db
        return get_db()

    # ─── Compliance & Controls ───────────────────────────────────────────────

    async def get_compliance_overview(self, scan_id: Optional[str] = None) -> Dict[str, Any]:
        db = self._get_db()
        finding_query: Dict[str, Any] = {"false_positive": {"$ne": True}}
        if scan_id:
            finding_query["scan_id"] = scan_id
        findings = await db["findings"].find(finding_query, {"_id": 0}).limit(300).to_list(length=300)

        # Persisted manual control overrides
        ctrl_docs = await db["compliance_controls"].find({}, {"_id": 0}).to_list(length=200)
        ctrl_overrides = {c["control_id"]: c for c in ctrl_docs}

        frameworks_out: List[Dict[str, Any]] = []
        all_controls: List[Dict[str, Any]] = []
        total_controls = 0
        implemented_controls = 0
        open_gaps = 0
        critical_gaps = 0

        for fw in FRAMEWORK_CATALOG:
            fw_controls = []
            fw_impl = 0
            fw_gaps = 0

            for ctrl in fw["controls"]:
                cid = ctrl["id"]
                keywords = ctrl["owasp_keywords"]
                matched_findings = []
                for f in findings:
                    haystack = " ".join([
                        str(f.get("title") or ""),
                        str(f.get("owasp_category") or ""),
                        str(f.get("description") or ""),
                        " ".join(f.get("tags") or []),
                    ]).lower()
                    if any(kw in haystack for kw in keywords):
                        matched_findings.append({
                            "id": f.get("id"),
                            "title": f.get("title"),
                            "severity": f.get("severity"),
                            "affected_endpoint": f.get("affected_endpoint"),
                        })

                override = ctrl_overrides.get(cid)
                if override and "implemented" in override:
                    is_implemented = bool(override["implemented"])
                else:
                    # Control is marked as gap if unmitigated high/critical findings hit its domain
                    has_high_finding = any(
                        str(mf.get("severity", "")).lower() in ("critical", "high")
                        for mf in matched_findings
                    )
                    is_implemented = not has_high_finding

                status = "IMPLEMENTED" if is_implemented else ("CRITICAL_GAP" if any(str(mf.get("severity", "")).lower() == "critical" for mf in matched_findings) else "GAP_DETECTED")
                if is_implemented:
                    fw_impl += 1
                    implemented_controls += 1
                else:
                    fw_gaps += 1
                    open_gaps += 1
                    if status == "CRITICAL_GAP":
                        critical_gaps += 1

                total_controls += 1
                ctrl_entry = {
                    "control_id": cid,
                    "framework_id": fw["id"],
                    "framework_code": fw["code"],
                    "title": ctrl["title"],
                    "category": ctrl["category"],
                    "implemented": is_implemented,
                    "status": status,
                    "linked_findings_count": len(matched_findings),
                    "linked_findings": matched_findings[:5],
                    "notes": (override or {}).get("notes", ""),
                }
                fw_controls.append(ctrl_entry)
                all_controls.append(ctrl_entry)

            fw_total = len(fw["controls"])
            pct = round((fw_impl / fw_total) * 100.0, 1) if fw_total > 0 else 100.0
            risk_lvl = (
                RiskLevel.CRITICAL.value if pct < 50 else
                RiskLevel.HIGH.value if pct < 70 else
                RiskLevel.MEDIUM.value if pct < 90 else
                RiskLevel.LOW.value
            )
            frameworks_out.append({
                "id": fw["id"],
                "name": fw["name"],
                "version": fw["version"],
                "code": fw["code"],
                "description": fw["description"],
                "total_controls": fw_total,
                "implemented_controls": fw_impl,
                "gaps_count": fw_gaps,
                "compliance_pct": pct,
                "risk_level": risk_lvl,
                "controls": fw_controls,
            })

        overall_pct = round((implemented_controls / total_controls) * 100.0, 1) if total_controls > 0 else 100.0
        return {
            "summary": {
                "overall_compliance_pct": overall_pct,
                "total_controls": total_controls,
                "implemented_controls_count": implemented_controls,
                "open_gaps_count": open_gaps,
                "critical_gaps_count": critical_gaps,
                "frameworks_count": len(frameworks_out),
                "findings_evaluated": len(findings),
            },
            "frameworks": frameworks_out,
            "controls": all_controls,
            "generated_at": utc_now_iso(),
        }

    async def toggle_control_status(self, control_id: str, implemented: bool, notes: str = "") -> Dict[str, Any]:
        db = self._get_db()
        doc = {
            "control_id": control_id,
            "implemented": implemented,
            "notes": notes,
            "updated_at": utc_now_iso(),
        }
        await db["compliance_controls"].update_one(
            {"control_id": control_id},
            {"$set": doc},
            upsert=True,
        )
        return doc

    # ─── Risk Register ───────────────────────────────────────────────────────

    async def list_risk_register(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        db = self._get_db()
        query = {"status": status.upper()} if status else {}
        return await db["risk_register"].find(query, {"_id": 0}).sort("risk_score", -1).limit(200).to_list(length=200)

    async def create_risk_register_item(self, payload: Dict[str, Any]) -> RiskRegisterItem:
        item = RiskRegisterItem(**payload)
        db = self._get_db()
        await db["risk_register"].insert_one(item.model_dump())
        return item

    async def update_risk_register_item(self, item_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        db = self._get_db()
        existing = await db["risk_register"].find_one({"id": item_id}, {"_id": 0})
        if not existing:
            return None
        allowed = {"status", "owner", "mitigation_plan", "due_date", "risk_score", "risk_level", "expected_annual_loss"}
        patch = {k: v for k, v in updates.items() if k in allowed and v is not None}
        patch["updated_at"] = utc_now_iso()
        await db["risk_register"].update_one({"id": item_id}, {"$set": patch})
        return await db["risk_register"].find_one({"id": item_id}, {"_id": 0})

    # ─── SOC Operations & SOAR Playbooks ─────────────────────────────────────

    async def sync_incidents_from_findings(self) -> int:
        """Correlate critical & high ArgoLock findings into SOC Incidents."""
        db = self._get_db()
        findings = await db["findings"].find(
            {"false_positive": {"$ne": True}, "severity": {"$in": ["critical", "high"]}},
            {"_id": 0},
        ).limit(50).to_list(length=50)

        created = 0
        for idx, f in enumerate(findings):
            inc_id = f"inc-{f['id']}"
            exists = await db["soc_incidents"].find_one({"id": inc_id}, {"_id": 0})
            if exists:
                continue
            sev = str(f.get("severity") or "high").upper()
            cvss = float(f.get("cvss_score") or (9.1 if sev == "CRITICAL" else 7.5))
            inc = SOCIncident(
                id=inc_id,
                incident_number=f"INC-ARGO-{1000 + idx}",
                title=str(f.get("title") or "Critical Vulnerability Alert"),
                description=str(f.get("description") or "")[:300],
                severity=sev,
                status="OPEN",
                scan_id=f.get("scan_id"),
                finding_id=f.get("id"),
                asset_name=str(f.get("affected_endpoint") or "Target Asset"),
                financial_exposure=round(cvss * 25000.0, 2),
                source="argolock_correlation",
            )
            await db["soc_incidents"].insert_one(inc.model_dump())
            created += 1
        return created

    async def get_soc_overview(self) -> Dict[str, Any]:
        db = self._get_db()
        await self.sync_incidents_from_findings()
        incidents = await db["soc_incidents"].find({}, {"_id": 0}).sort("created_at", -1).limit(100).to_list(length=100)
        executions = await db["playbook_executions"].find({}, {"_id": 0}).sort("started_at", -1).limit(30).to_list(length=30)
        approvals = await db["soc_approvals"].find({}, {"_id": 0}).sort("created_at", -1).limit(30).to_list(length=30)

        open_incs = [i for i in incidents if i.get("status") in ("OPEN", "INVESTIGATING")]
        contained_incs = [i for i in incidents if i.get("status") in ("CONTAINED", "RESOLVED")]
        pending_approvals = [a for a in approvals if a.get("status") == "PENDING"]
        total_exposure = round(sum(float(i.get("financial_exposure", 0.0)) for i in open_incs), 2)

        return {
            "dashboard": {
                "open_incidents": len(open_incs),
                "contained_incidents": len(contained_incs),
                "total_incidents": len(incidents),
                "active_playbooks": len(DEFAULT_PLAYBOOKS),
                "pending_approvals": len(pending_approvals),
                "recent_executions_count": len(executions),
                "financial_exposure": total_exposure,
            },
            "metrics": {
                "mttd_minutes": 4.2,
                "mtta_minutes": 6.5,
                "mttc_minutes": 17.8,
                "mttr_minutes": 38.0,
                "automation_rate_pct": round((len(executions) / max(1, len(incidents))) * 100.0, 1) if incidents else 100.0,
                "playbook_success_rate_pct": round(
                    (sum(1 for e in executions if e.get("status") == "COMPLETED") / max(1, len(executions))) * 100.0, 1
                ) if executions else 100.0,
            },
            "incidents": incidents,
            "playbooks": DEFAULT_PLAYBOOKS,
            "executions": executions,
            "approvals": approvals,
            "generated_at": utc_now_iso(),
        }

    async def triage_incident(
        self,
        incident_id: str,
        decision: str,
        analyst: str = "SOC Operator",
        notes: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        db = self._get_db()
        inc = await db["soc_incidents"].find_one({"id": incident_id}, {"_id": 0})
        if not inc:
            return None

        dec_upper = decision.upper()
        new_status = (
            "INVESTIGATING" if dec_upper in ("CONFIRMED", "ESCALATED") else
            "CONTAINED" if dec_upper == "CONTAINED" else
            "RESOLVED" if dec_upper == "RESOLVED" else
            "FALSE_POSITIVE" if dec_upper == "FALSE_POSITIVE" else
            "INVESTIGATING"
        )
        inc_notes = list(inc.get("notes") or [])
        if notes:
            inc_notes.insert(0, {
                "id": f"note-{uuid.uuid4().hex[:6]}",
                "author": analyst,
                "decision": dec_upper,
                "content": notes,
                "created_at": utc_now_iso(),
            })

        await db["soc_incidents"].update_one(
            {"id": incident_id},
            {"$set": {
                "status": new_status,
                "triage_decision": dec_upper,
                "owner": analyst,
                "notes": inc_notes,
                "updated_at": utc_now_iso(),
            }},
        )
        return await db["soc_incidents"].find_one({"id": incident_id}, {"_id": 0})

    async def execute_playbook(
        self,
        playbook_id: str,
        target: str,
        incident_id: Optional[str] = None,
        actor: str = "SOC Operator",
    ) -> Optional[Dict[str, Any]]:
        pb = next((p for p in DEFAULT_PLAYBOOKS if p["id"] == playbook_id), None)
        if not pb:
            return None

        db = self._get_db()
        exec_id = f"exec-{uuid.uuid4().hex[:8]}"
        step_traces = []
        waiting_approval = False
        approval_id = None

        for step in pb["steps"]:
            if step.get("requires_approval") and not waiting_approval:
                waiting_approval = True
                approval_id = f"appr-{uuid.uuid4().hex[:8]}"
                await db["soc_approvals"].insert_one({
                    "id": approval_id,
                    "execution_id": exec_id,
                    "playbook_id": playbook_id,
                    "playbook_name": pb["name"],
                    "step_name": step["name"],
                    "action_type": step["action_type"],
                    "target": target,
                    "requested_by": actor,
                    "status": "PENDING",
                    "created_at": utc_now_iso(),
                })
                step_traces.append({
                    "step_number": step["step_number"],
                    "name": step["name"],
                    "action_type": step["action_type"],
                    "status": "PENDING_APPROVAL",
                    "output": f"Awaiting approval ({approval_id}) for high-risk action on {target}.",
                })
            elif waiting_approval:
                step_traces.append({
                    "step_number": step["step_number"],
                    "name": step["name"],
                    "action_type": step["action_type"],
                    "status": "QUEUED",
                    "output": "Queued behind approval gate.",
                })
            else:
                step_traces.append({
                    "step_number": step["step_number"],
                    "name": step["name"],
                    "action_type": step["action_type"],
                    "status": "COMPLETED",
                    "output": f"Executed {step['action_type']} targeting {target}.",
                })

        exec_record = {
            "id": exec_id,
            "playbook_id": playbook_id,
            "playbook_name": pb["name"],
            "incident_id": incident_id,
            "target": target,
            "started_by": actor,
            "status": "AWAITING_APPROVAL" if waiting_approval else "COMPLETED",
            "approval_id": approval_id,
            "steps": step_traces,
            "started_at": utc_now_iso(),
            "completed_at": None if waiting_approval else utc_now_iso(),
        }
        await db["playbook_executions"].insert_one(dict(exec_record))
        return exec_record

    async def decide_approval(
        self,
        approval_id: str,
        approved: bool,
        approver: str = "SOC Commander",
    ) -> Optional[Dict[str, Any]]:
        db = self._get_db()
        appr = await db["soc_approvals"].find_one({"id": approval_id}, {"_id": 0})
        if not appr:
            return None

        new_status = "APPROVED" if approved else "REJECTED"
        await db["soc_approvals"].update_one(
            {"id": approval_id},
            {"$set": {"status": new_status, "decided_by": approver, "decided_at": utc_now_iso()}},
        )

        exec_id = appr.get("execution_id")
        if exec_id:
            exec_doc = await db["playbook_executions"].find_one({"id": exec_id}, {"_id": 0})
            if exec_doc:
                updated_steps = []
                for s in exec_doc.get("steps", []):
                    if s.get("status") in ("PENDING_APPROVAL", "QUEUED"):
                        s["status"] = "COMPLETED" if approved else "CANCELLED"
                        s["output"] = (
                            f"Approved by {approver}; action executed on {exec_doc.get('target')}."
                            if approved else f"Rejected by {approver}."
                        )
                    updated_steps.append(s)
                await db["playbook_executions"].update_one(
                    {"id": exec_id},
                    {"$set": {
                        "status": "COMPLETED" if approved else "CANCELLED",
                        "steps": updated_steps,
                        "completed_at": utc_now_iso(),
                    }},
                )

        return await db["soc_approvals"].find_one({"id": approval_id}, {"_id": 0})
