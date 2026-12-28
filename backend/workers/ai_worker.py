"""Local analysis worker — validates findings and generates security reports."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from loguru import logger

import os
import sys
from pathlib import Path

# Ensure the backend directory is in sys.path
backend_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

from app.models.scan import StageOutcome, StageStatus, ScanStatus
from app.services.pipeline_orchestrator import orchestrator, ScanCancelledException
from workers.celery_app import celery_app
from workers.recon_worker import _get_db_sync, _update_scan_status, _log, _broadcast


@celery_app.task(name="workers.ai_worker.run_ai_analysis", bind=True)
def run_ai_analysis(self, scan_results_or_scan_id: Any, scan_id: str | None = None):
    """Run local analysis, evidence validation, and reporting on scan data."""
    if scan_id is None:
        scan_id = scan_results_or_scan_id
        scan_results = None
    else:
        scan_results = scan_results_or_scan_id

    db = None
    try:
        db = _get_db_sync()
        from agents.vulnerability_agent import VulnerabilityAgent
        from agents.risk_scoring_agent import RiskScoringAgent
        from agents.remediation_agent import RemediationAgent
        from agents.report_agent import ReportAgent
        from ai_providers import get_provider
        from app.config import settings
        from agents.native_intelligence_agent import NativeIntelligenceAgent
        from native_intelligence.runtime import LocalFindingClassifierRuntime
        from workers.celery_app import run_async
        import asyncio

        scan_doc = db["scans"].find_one({"id": scan_id})
        if not scan_doc:
            logger.warning(f"Scan {scan_id} not found in database")
            return

        if orchestrator.check_cancellation(scan_id, db=db):
            _log(scan_id, "warning", "Scan was cancelled before AI analysis.")
            return {"status": "cancelled", "scan_id": scan_id}

        orchestrator.record_stage_start(scan_id, "ai_analysis", "AI Risk Scoring & Remediation", 75, db=db)
        _update_scan_status(db, scan_id, "ai_analysis", "Local Analysis", 75)
        _log(scan_id, "info", "Starting local analysis and evidence validation...")

        # Load raw findings
        raw_findings = list(db["raw_findings"].find({"scan_id": scan_id}, {"_id": 0}))
        _log(scan_id, "info", f"Processing {len(raw_findings)} raw findings through local analysis and validation")

        if settings.native_classifier_shadow_enabled:
            artifact_fields = (
                settings.native_classifier_artifact_path,
                settings.native_classifier_artifact_sha256,
                settings.native_classifier_model_version,
            )
            if all(artifact_fields):
                try:
                    native_runtime = LocalFindingClassifierRuntime(
                        artifact_path=Path(settings.native_classifier_artifact_path),
                        artifact_sha256=settings.native_classifier_artifact_sha256,
                        model_version=settings.native_classifier_model_version,
                    )
                    native_agent = NativeIntelligenceAgent(native_runtime)
                    # Retain Mongo source IDs so each model output references the
                    # exact scanner observation that supplied its text.
                    native_raw_findings = list(db["raw_findings"].find({"scan_id": scan_id}))
                    shadow_predictions = run_async(
                        native_agent.classify_in_shadow(native_raw_findings, scan_id=scan_id)
                    )
                    if shadow_predictions:
                        import hashlib

                        for prediction in shadow_predictions:
                            identity = "|".join((
                                scan_id,
                                prediction.get("source_record_id") or "",
                                prediction.get("artifact_sha256") or "",
                            ))
                            prediction_key = hashlib.sha256(identity.encode("utf-8")).hexdigest()
                            db["native_intelligence_shadow"].update_one(
                                {"prediction_key": prediction_key},
                                {"$setOnInsert": {**prediction, "prediction_key": prediction_key}},
                                upsert=True,
                            )
                    _log(
                        scan_id,
                        "info",
                        f"Native classifier shadow pass recorded {len(shadow_predictions)} predictions; findings unchanged.",
                        "native-intelligence",
                    )
                except Exception as native_err:
                    _log(scan_id, "warning", f"Native classifier shadow pass unavailable: {native_err}", "native-intelligence")
            else:
                _log(scan_id, "info", "Native classifier shadow pass skipped: no complete trained artifact configuration is available.", "native-intelligence")

        provider = get_provider()

        # ── Agent 1: Vulnerability Analyzer ──────────────────────────────────────
        _log(scan_id, "info", "Agent 1: Analyzing and deduplicating vulnerabilities...", "vuln-agent")
        try:
            agent1 = VulnerabilityAgent(provider)
            findings = run_async(
                agent1.analyze(raw_findings, scan_id, scan_doc["scope"]["target"])
            )
            _log(scan_id, "success", f"Agent 1 produced {len(findings)} unique findings", "vuln-agent")
        except Exception as e:
            _log(scan_id, "error", f"Vulnerability agent failed: {e}", "vuln-agent")
            findings = []

        # ── Agent 2: Risk Scoring ─────────────────────────────────────────────────
        _update_scan_status(db, scan_id, "ai_analysis", "Risk Scoring", 82)
        _log(scan_id, "info", "Agent 2: Calculating CVSS risk scores...", "risk-agent")
        try:
            agent2 = RiskScoringAgent(provider)
            scored_findings = run_async(agent2.score(findings))
            _log(scan_id, "success", "Agent 2 risk scoring complete", "risk-agent")
        except Exception as e:
            _log(scan_id, "error", f"Risk scoring agent failed: {e}", "risk-agent")
            scored_findings = findings

        # ── Agent 3: Remediation ──────────────────────────────────────────────────
        _update_scan_status(db, scan_id, "ai_analysis", "Generating Remediations", 88)
        _log(scan_id, "info", "Agent 3: Generating root cause and remediation steps...", "remediation-agent")
        try:
            agent3 = RemediationAgent(provider)
            remediated_findings = run_async(agent3.remediate(scored_findings))
            _log(scan_id, "success", "Agent 3 remediation generation complete", "remediation-agent")
        except Exception as e:
            _log(scan_id, "error", f"Remediation agent failed: {e}", "remediation-agent")
            remediated_findings = scored_findings

        # ── Mandatory Verification Pipeline ────────────────────────────────────────
        _update_scan_status(db, scan_id, "ai_analysis", "Validating & Replaying Findings", 90)
        _log(scan_id, "info", "Running deterministic replay, false-positive checks, and adversarial validation...", "validation-engine")
        from app.services.finding_pipeline_service import process_and_validate_findings_pipeline
        target_host = scan_doc.get("scope", {}).get("target", "")
        raw_finding_dicts = [f if isinstance(f, dict) else f.model_dump() for f in (remediated_findings or [])]
        validated_findings, excluded_findings = process_and_validate_findings_pipeline(
            scan_id=scan_id,
            findings=raw_finding_dicts,
            target=target_host,
            db=db,
        )
        _log(
            scan_id,
            "success",
            f"Validation complete: {len(validated_findings)} validated, {len(excluded_findings)} excluded (FP/inconclusive/hypothesis)",
            "validation-engine"
        )

        finding_dicts = validated_findings

        # Save findings to DB (DataSource mandatory, HYPOTHESIS never persisted/reported)
        all_eval_findings = validated_findings + excluded_findings
        if all_eval_findings:
            import copy
            to_persist = [f for f in all_eval_findings if str(f.get("data_source") or "").upper() != "HYPOTHESIS"]
            if to_persist:
                db["findings"].insert_many(copy.deepcopy(to_persist))

        if finding_dicts:
            # Update counts on scan
            counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
            for f in finding_dicts:
                sev = str(f.get("severity", "info")).lower()
                f["severity"] = sev
                counts[sev] = counts.get(sev, 0) + 1

            db["scans"].update_one(
                {"id": scan_id},
                {"$set": {
                    "finding_count": len(finding_dicts),
                    "critical_count": counts["critical"],
                    "high_count": counts["high"],
                    "medium_count": counts["medium"],
                    "low_count": counts["low"],
                    "info_count": counts["info"],
                }}
            )

            # Broadcast each finding to dashboard
            for f in finding_dicts[:20]:  # Cap broadcast to 20 findings
                _broadcast(scan_id, {"type": "finding", "finding": f})
        else:
            db["scans"].update_one(
                {"id": scan_id},
                {"$set": {
                    "finding_count": 0,
                    "critical_count": 0,
                    "high_count": 0,
                    "medium_count": 0,
                    "low_count": 0,
                    "info_count": 0,
                }}
            )

        # Record local analysis stage completion
        ai_outcome = StageOutcome.FINDINGS_FOUND if finding_dicts else StageOutcome.SCANNED_WITH_NO_FINDINGS
        orchestrator.record_stage_completion(
            scan_id=scan_id,
            stage_key="ai_analysis",
            outcome=ai_outcome,
            summary=f"Local analysis complete: {len(finding_dicts)} evidence-validated findings.",
            findings_count=len(finding_dicts),
            tools_executed=["vuln-agent", "risk-agent", "remediation-agent"],
            db=db,
        )

        # ── Agent 4: Report Generator ─────────────────────────────────────────────
        orchestrator.record_stage_start(scan_id, "reporting", "Generating Security Report", 93, db=db)
        _update_scan_status(db, scan_id, "reporting", "Generating Report", 93)
        _log(scan_id, "info", "Agent 4: Generating professional security report...", "report-agent")
        
        # Determine target reachability and assessment coverage
        tr = scan_doc.get("tool_results", {})
        open_ports = (tr.get("nmap", {}).get("parsed_data") or {}).get("open_ports", []) or \
                     (tr.get("naabu", {}).get("parsed_data") or {}).get("open_ports", [])
        live_endpoints = (tr.get("httpx_probe", {}).get("parsed_data") or {}).get("probes", [])

        target_reachable = bool(open_ports or live_endpoints)
        coverage_level = "full" if (target_reachable and len(open_ports) > 0 and len(live_endpoints) > 0) else ("partial" if target_reachable else "none")
        coverage_summary = "none" if not target_reachable else f"{coverage_level} coverage"

        scan_doc["coverage"] = coverage_level
        scan_doc["coverage_summary"] = coverage_summary
        scan_doc["target_reachable"] = target_reachable

        db["scans"].update_one(
            {"id": scan_id},
            {"$set": {
                "coverage": coverage_level,
                "coverage_summary": coverage_summary,
                "target_reachable": target_reachable,
            }}
        )

        try:
            agent4 = ReportAgent(provider)
            report = run_async(
                agent4.generate(scan_id, scan_doc, finding_dicts)
            )
            db["reports"].insert_one({**report, "_inserted": True})
            db["reports"].update_one({"_inserted": True}, {"$unset": {"_inserted": 1}})
            _log(scan_id, "success", "Agent 4 report generation complete", "report-agent")
        except Exception as e:
            _log(scan_id, "error", f"Report agent failed: {e}", "report-agent")

        orchestrator.record_stage_completion(
            scan_id=scan_id,
            stage_key="reporting",
            outcome=StageOutcome.CLEAN,
            summary="Professional security report generation complete.",
            findings_count=len(finding_dicts),
            tools_executed=["report-agent"],
            db=db,
        )

        # ── Auto-Sync into Integrated AI-Risk Analyzer ────────────────────────────
        try:
            from app.engines.risk_quantification_engine import RiskEngine
            from app.models.risk_analyzer_models import (
                AssetCriticality, AssetEnvironment, AssetType, DataClassification,
                RiskAsset, RiskAssessmentRecord, RiskRegisterItem, SOCIncident, utc_now_iso,
            )
            from app.services.risk_analyzer_service import _extract_host, _stable_asset_id

            host = _extract_host(target_host or "target")
            aid = _stable_asset_id(host)
            is_local = any(tok in host.lower() for tok in ("127.0.0.1", "localhost"))
            asset_obj = RiskAsset(
                id=aid,
                name=host,
                hostname_or_url=target_host or host,
                asset_type=AssetType.WEB_APPLICATION if str(target_host).startswith("http") else AssetType.SERVER,
                criticality=AssetCriticality.HIGH,
                environment=AssetEnvironment.DEVELOPMENT if is_local else AssetEnvironment.PRODUCTION,
                data_classification=DataClassification.CONFIDENTIAL,
                internet_exposed=not is_local,
                scan_ids=[scan_id],
            )
            db["risk_assets"].update_one({"id": aid}, {"$set": asset_obj.model_dump()}, upsert=True)
            for idx, f in enumerate(finding_dicts):
                out = RiskEngine.evaluate(asset=asset_obj, finding=f)
                rec = RiskAssessmentRecord(
                    id=f"risk-{f.get('id', idx)}",
                    scan_id=scan_id,
                    finding_id=str(f.get("id", idx)),
                    finding_title=str(f.get("title") or "Security Finding"),
                    asset_id=aid,
                    asset_name=host,
                    cvss_score=out.input_snapshot.get("cvss_score", 0.0),
                    final_risk_score=out.final_risk_score,
                    risk_level=out.risk_level,
                    likelihood_score=out.likelihood_score,
                    impact_score=out.impact_score,
                    exposure_score=out.exposure_score,
                    exploitability_score=out.exploitability_score,
                    validation_score=out.validation_score,
                    control_score=out.control_score,
                    business_criticality_score=out.business_criticality_score,
                    factors_snapshot=out.factors_snapshot,
                    explanation=out.explanation,
                    risk_reducers=out.risk_reducers,
                    configuration_snapshot=out.configuration_snapshot,
                    input_snapshot=out.input_snapshot,
                )
                db["risk_assessments"].update_one({"id": rec.id}, {"$set": rec.model_dump()}, upsert=True)
                sev_l = str(f.get("severity") or "info").lower()
                if sev_l in ("critical", "high"):
                    inc_id = f"inc-{rec.finding_id}"
                    if not db["soc_incidents"].find_one({"id": inc_id}):
                        db["soc_incidents"].insert_one(SOCIncident(
                            id=inc_id,
                            incident_number=f"INC-ARGO-{1000 + idx}",
                            title=rec.finding_title,
                            severity=sev_l.upper(),
                            scan_id=scan_id,
                            finding_id=rec.finding_id,
                            asset_name=host,
                            financial_exposure=round(rec.final_risk_score * 2200.0, 2),
                        ).model_dump())
            _log(scan_id, "info", f"Synced {len(finding_dicts)} findings into AI-Risk Analyzer.", "risk-analyzer")
        except Exception as sync_err:
            logger.warning(f"Non-fatal AI-Risk Analyzer post-scan sync error: {sync_err}")

        # ── Final Status Determination ─────────────────────────────────────────────
        final_status = orchestrator.evaluate_scan_final_status(scan_id, db=db)
        final_status_str = final_status.value if hasattr(final_status, "value") else str(final_status)

        db["scans"].update_one(
            {"id": scan_id},
            {"$set": {
                "status": final_status_str,
                "current_phase": "Complete",
                "progress_percent": 100,
                "completed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }}
        )
        _log(scan_id, "success", f"🎉 ArgoLock scan complete with status '{final_status_str}'! View your report in the dashboard.")

        _broadcast(scan_id, {
            "type": "progress", "phase": "Complete", "percent": 100, "status": final_status_str
        })
    except Exception as e:
        import os
        import sys
        err_msg = f"Local analysis failed: {e}. sys.path={sys.path}, cwd={os.getcwd()}"
        logger.exception(err_msg)
        if db is not None:
            try:
                db["scans"].update_one(
                    {"id": scan_id},
                    {"$set": {"status": "failed", "error": err_msg}},
                )
                _broadcast(scan_id, {"type": "progress", "phase": "Local Analysis", "percent": 0, "status": "failed"})
            except Exception as db_err:
                logger.error(f"Failed to update database status: {db_err}")
        raise
