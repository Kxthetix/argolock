"""
Contextual Cyber Risk Quantification Engine (Adapted from AI-Risk Analyzer).
Implements deterministic, explainable 7-factor weighted scoring:
- CVSS (25%)
- EXPLOITABILITY (20%)
- ASSET_CRITICALITY (20%)
- EXPOSURE (10%)
- VALIDATION_CONFIDENCE (10%)
- BUSINESS_IMPACT (10%)
- CONTROL_GAP (5%)
Includes false-positive / low-confidence dampening and full audit snapshots.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any, Dict, List, Optional

from app.models.risk_analyzer_models import (
    AssetCriticality,
    AssetEnvironment,
    DataClassification,
    ExploitAvailability,
    RiskAsset,
    RiskLevel,
    ValidationStatus,
)


@dataclass
class LikelihoodEngineResult:
    exploitability_score: float
    likelihood_score: float
    known_exploited: bool
    exploit_available: str
    reasons: List[str]


class LikelihoodEngine:
    """Evaluates technical likelihood and exploitability of a finding/vulnerability."""

    @staticmethod
    def evaluate(finding: Dict[str, Any]) -> LikelihoodEngineResult:
        reasons: List[str] = []
        tags_lower = " ".join(str(t).lower() for t in (finding.get("tags") or []))
        title_desc = f"{finding.get('title', '')} {finding.get('description', '')}".lower()

        is_kev = bool(
            finding.get("known_exploited")
            or "kev" in tags_lower
            or "cisa" in tags_lower
        )
        has_poc = bool(
            finding.get("poc")
            or finding.get("confirmed")
            or finding.get("exploit_available") == ExploitAvailability.YES.value
        )
        exploit_avail = (
            ExploitAvailability.YES.value
            if has_poc
            else str(finding.get("exploit_available") or ExploitAvailability.UNKNOWN.value).upper()
        )

        if is_kev:
            score = 95.0
            reasons.append("Vulnerability matches Known Exploited Vulnerabilities (KEV) criteria.")
        elif exploit_avail == ExploitAvailability.YES.value:
            score = 85.0
            reasons.append("Verified PoC / functional exploit path observed.")
        elif exploit_avail == ExploitAvailability.UNKNOWN.value:
            score = 45.0
        else:
            score = 30.0
            reasons.append("No active public weaponized exploit recorded.")

        if any(k in title_desc for k in ("remote code execution", "rce", "command injection", "sql injection", "sqli")):
            score = min(score + 10.0, 100.0)
            reasons.append("Vulnerability class enables high-impact execution or injection.")
        elif "denial of service" in title_desc or "dos" in title_desc:
            score = max(score - 5.0, 15.0)

        if finding.get("evidence_id") or finding.get("evidence_hash"):
            score = min(score + 10.0, 100.0)
            reasons.append("Corroborating technical evidence artifact recorded.")

        exploitability_score = round(max(0.0, min(100.0, score)), 2)
        return LikelihoodEngineResult(
            exploitability_score=exploitability_score,
            likelihood_score=exploitability_score,
            known_exploited=is_kev,
            exploit_available=exploit_avail,
            reasons=reasons,
        )


@dataclass
class ImpactEngineResult:
    business_criticality_score: float
    impact_score: float
    criticality_value: float
    data_classification_value: float
    environment_multiplier: float
    business_value_score: float
    reasons: List[str]


class ImpactEngine:
    """Evaluates organizational and business impact on an asset."""

    CRITICALITY_MAPPING = {
        AssetCriticality.LOW: 25.0,
        AssetCriticality.MEDIUM: 50.0,
        AssetCriticality.HIGH: 75.0,
        AssetCriticality.CRITICAL: 100.0,
    }

    DATA_CLASSIFICATION_MAPPING = {
        DataClassification.PUBLIC: 20.0,
        DataClassification.INTERNAL: 40.0,
        DataClassification.CONFIDENTIAL: 70.0,
        DataClassification.RESTRICTED: 100.0,
    }

    ENVIRONMENT_MULTIPLIER = {
        AssetEnvironment.PRODUCTION: 1.0,
        AssetEnvironment.DISASTER_RECOVERY: 0.85,
        AssetEnvironment.STAGING: 0.70,
        AssetEnvironment.TESTING: 0.40,
        AssetEnvironment.DEVELOPMENT: 0.35,
        AssetEnvironment.OTHER: 0.50,
    }

    @classmethod
    def evaluate(
        cls,
        asset: RiskAsset,
        org_max_asset_value: Optional[float] = None,
    ) -> ImpactEngineResult:
        reasons: List[str] = []

        crit_score = cls.CRITICALITY_MAPPING.get(asset.criticality, 50.0)
        if asset.criticality == AssetCriticality.CRITICAL:
            reasons.append("Asset criticality is designated as CRITICAL to business operations.")
        elif asset.criticality == AssetCriticality.HIGH:
            reasons.append("Asset criticality is designated as HIGH.")

        data_score = cls.DATA_CLASSIFICATION_MAPPING.get(asset.data_classification, 40.0)
        if asset.data_classification == DataClassification.RESTRICTED:
            reasons.append("Asset stores or processes RESTRICTED / regulated data.")
        elif asset.data_classification == DataClassification.CONFIDENTIAL:
            reasons.append("Asset handles CONFIDENTIAL business records.")

        env_mult = cls.ENVIRONMENT_MULTIPLIER.get(asset.environment, 0.50)
        if asset.environment == AssetEnvironment.PRODUCTION:
            reasons.append("Asset operates in live PRODUCTION environment.")
        elif asset.environment in (AssetEnvironment.DEVELOPMENT, AssetEnvironment.TESTING):
            reasons.append(f"Asset operates in non-production {asset.environment.value} environment, reducing impact.")

        raw_val = float(asset.business_value or 0.0)
        if raw_val <= 0.0:
            bv_score = crit_score
        elif org_max_asset_value and org_max_asset_value > 0:
            bv_score = min(100.0, max(10.0, (raw_val / org_max_asset_value) * 100.0))
        else:
            bv_score = min(100.0, max(10.0, math.log10(max(1000.0, raw_val)) * 12.5))

        business_criticality_score = round((0.60 * crit_score + 0.40 * bv_score), 2)
        raw_impact = (0.45 * crit_score + 0.30 * data_score + 0.25 * bv_score) * env_mult
        impact_score = round(max(5.0, min(100.0, raw_impact)), 2)

        return ImpactEngineResult(
            business_criticality_score=business_criticality_score,
            impact_score=impact_score,
            criticality_value=crit_score,
            data_classification_value=data_score,
            environment_multiplier=env_mult,
            business_value_score=round(bv_score, 2),
            reasons=reasons,
        )


@dataclass
class ExposureEngineResult:
    exposure_score: float
    internet_exposed: bool
    reasons: List[str]


class ExposureEngine:
    """Evaluates network exposure and attack surface of an asset."""

    @staticmethod
    def evaluate(asset: RiskAsset) -> ExposureEngineResult:
        reasons: List[str] = []
        target_str = (asset.hostname_or_url or "").lower()
        is_local = any(tok in target_str for tok in ("127.0.0.1", "localhost", "::1"))

        if asset.internet_exposed and not is_local:
            score = 100.0
            reasons.append("Asset is directly exposed to the public Internet, maximizing attack surface.")
        elif is_local:
            score = 20.0
            reasons.append("Asset reachability is restricted to localhost / isolated segment.")
        else:
            score = 40.0
            reasons.append("Asset is internal / intranet-only, requiring pre-existing network foothold.")

        if asset.open_ports and asset.internet_exposed:
            reasons.append(f"Open network services confirmed: {', '.join(asset.open_ports[:4])}")

        return ExposureEngineResult(
            exposure_score=round(score, 2),
            internet_exposed=asset.internet_exposed and not is_local,
            reasons=reasons,
        )


@dataclass
class ControlEngineResult:
    control_score: float
    control_gap: float
    active_controls: List[str]
    risk_reducers: List[str]
    reasons: List[str]


class ControlEngine:
    """Evaluates compensating security controls and residual control gap."""

    CONTROL_WEIGHTS = {
        "waf": 25.0,
        "web application firewall": 25.0,
        "ips": 20.0,
        "intrusion prevention": 20.0,
        "firewall": 20.0,
        "edr": 20.0,
        "endpoint detection": 20.0,
        "segmentation": 20.0,
        "network segmentation": 20.0,
        "virtual patch": 25.0,
        "access control": 15.0,
        "mfa": 15.0,
        "monitoring": 10.0,
        "siem": 10.0,
        "tls": 10.0,
        "hsts": 10.0,
    }

    @classmethod
    def evaluate(cls, controls: Optional[List[str]] = None) -> ControlEngineResult:
        active_controls: List[str] = []
        risk_reducers: List[str] = []
        reasons: List[str] = []
        total_strength = 0.0

        for ctrl in controls or []:
            val = str(ctrl).lower()
            for keyword, pts in cls.CONTROL_WEIGHTS.items():
                if keyword in val:
                    cname = keyword.upper()
                    if cname not in active_controls:
                        active_controls.append(cname)
                        total_strength += pts
                        risk_reducers.append(f"{cname} active: {ctrl}")
                        reasons.append(f"Compensating control identified: {cname}")

        control_score = min(80.0, total_strength)
        control_gap = round(max(15.0, 100.0 - control_score), 2)

        if not active_controls:
            reasons.append("No active compensating controls recorded (maximum control gap).")
        else:
            reasons.append(f"Security controls reduce exploitation probability ({', '.join(active_controls)}).")

        return ControlEngineResult(
            control_score=round(control_score, 2),
            control_gap=control_gap,
            active_controls=active_controls,
            risk_reducers=risk_reducers,
            reasons=reasons,
        )


@dataclass
class RiskFactorData:
    name: str
    raw_value: str
    normalized_value: float
    weight: float
    contribution: float


@dataclass
class RiskEngineOutput:
    final_risk_score: float
    risk_level: RiskLevel
    risk_method: str
    risk_model_version: str
    likelihood_score: float
    impact_score: float
    exposure_score: float
    exploitability_score: float
    validation_score: float
    control_score: float
    business_criticality_score: float
    factors: List[RiskFactorData]
    explanation: List[str]
    risk_reducers: List[str]
    factors_snapshot: List[Dict[str, Any]]
    configuration_snapshot: Dict[str, Any]
    input_snapshot: Dict[str, Any]


class RiskEngine:
    """Deterministic, explainable 7-factor contextual cyber risk scoring engine."""

    DEFAULT_MODEL_VERSION = "2.0"
    DEFAULT_METHOD = "CONTEXTUAL_WEIGHTED"

    DEFAULT_WEIGHTS = {
        "CVSS": 0.25,
        "EXPLOITABILITY": 0.20,
        "ASSET_CRITICALITY": 0.20,
        "EXPOSURE": 0.10,
        "VALIDATION_CONFIDENCE": 0.10,
        "BUSINESS_IMPACT": 0.10,
        "CONTROL_GAP": 0.05,
    }

    DEFAULT_THRESHOLDS = {
        "LOW_MAX": 20.0,
        "MEDIUM_MAX": 40.0,
        "HIGH_MAX": 60.0,
        "VERY_HIGH_MAX": 80.0,
    }

    SEVERITY_TO_CVSS = {
        "critical": 9.5,
        "high": 7.8,
        "medium": 5.3,
        "low": 3.1,
        "info": 1.0,
    }

    @classmethod
    def _resolve_cvss(cls, finding: Dict[str, Any]) -> float:
        raw = finding.get("cvss_score")
        if raw is not None and float(raw) > 0:
            return min(10.0, float(raw))
        sev = str(finding.get("severity") or "medium").lower()
        return cls.SEVERITY_TO_CVSS.get(sev, 5.0)

    @classmethod
    def _resolve_validation(cls, finding: Dict[str, Any]) -> tuple[float, float, Optional[ValidationStatus]]:
        if finding.get("false_positive"):
            return 10.0, 10.0, ValidationStatus.FALSE_POSITIVE

        val_str = str(finding.get("validation_status") or "").upper()
        lifecycle = str(finding.get("lifecycle_state") or "").upper()
        raw_conf = finding.get("validation_confidence") or finding.get("confidence")

        if val_str in ("FALSE_POSITIVE",) or lifecycle == "KILLED":
            return 10.0, 10.0, ValidationStatus.FALSE_POSITIVE
        if val_str in ("CONFIRMED", "VALIDATED") or finding.get("confirmed") or lifecycle in ("CONFIRMED", "VERIFIED"):
            conf = float(raw_conf) if raw_conf and float(raw_conf) > 0 else 0.92
            if conf > 1.0:
                conf = conf / 100.0
            return round(min(100.0, conf * 100.0), 2), 95.0, ValidationStatus.CONFIRMED

        conf = float(raw_conf) if raw_conf and float(raw_conf) > 0 else 0.65
        if conf > 1.0:
            conf = conf / 100.0
        return round(min(100.0, max(10.0, conf * 100.0)), 2), 60.0, ValidationStatus.INCONCLUSIVE

    @classmethod
    def evaluate(
        cls,
        asset: RiskAsset,
        finding: Dict[str, Any],
        custom_weights: Optional[Dict[str, float]] = None,
        org_max_asset_value: Optional[float] = None,
    ) -> RiskEngineOutput:
        likelihood_res = LikelihoodEngine.evaluate(finding)
        impact_res = ImpactEngine.evaluate(asset, org_max_asset_value=org_max_asset_value)
        exposure_res = ExposureEngine.evaluate(asset)
        control_res = ControlEngine.evaluate(asset.active_controls)

        cvss_raw = cls._resolve_cvss(finding)
        cvss_norm = round(min(100.0, max(0.0, cvss_raw * 10.0)), 2)

        conf_norm, val_score, val_status = cls._resolve_validation(finding)

        factor_values: Dict[str, tuple[str, float]] = {
            "CVSS": (f"{cvss_raw:.1f}", cvss_norm),
            "EXPLOITABILITY": (likelihood_res.exploit_available, likelihood_res.exploitability_score),
            "ASSET_CRITICALITY": (asset.criticality.value, impact_res.criticality_value),
            "EXPOSURE": ("INTERNET" if exposure_res.internet_exposed else "INTERNAL", exposure_res.exposure_score),
            "VALIDATION_CONFIDENCE": (f"{conf_norm / 100.0:.2f}", conf_norm),
            "BUSINESS_IMPACT": (asset.data_classification.value, impact_res.impact_score),
            "CONTROL_GAP": (f"Gap {control_res.control_gap:.1f}%", control_res.control_gap),
        }

        effective_weights = dict(cls.DEFAULT_WEIGHTS)
        if custom_weights:
            for k, v in custom_weights.items():
                if k in effective_weights:
                    effective_weights[k] = max(0.0, float(v))

        total_weight = sum(effective_weights.values())
        if total_weight <= 0.0:
            effective_weights = dict(cls.DEFAULT_WEIGHTS)
            total_weight = sum(effective_weights.values())

        normalized_weights = {k: v / total_weight for k, v in effective_weights.items()}

        factors: List[RiskFactorData] = []
        factors_snapshot: List[Dict[str, Any]] = []
        weighted_sum = 0.0

        for name, (raw, norm) in factor_values.items():
            w = normalized_weights.get(name, 0.0)
            contrib = round(norm * w, 2)
            weighted_sum += contrib
            factors.append(
                RiskFactorData(
                    name=name,
                    raw_value=raw,
                    normalized_value=norm,
                    weight=round(w, 4),
                    contribution=contrib,
                )
            )
            factors_snapshot.append({
                "name": name,
                "raw_value": raw,
                "value": norm,
                "weight": round(w, 4),
                "contribution": contrib,
            })

        raw_score = weighted_sum

        # Dampening rules for false positives and low-confidence detections
        if val_status in (ValidationStatus.FALSE_POSITIVE, ValidationStatus.LIKELY_NOT_VULNERABLE):
            raw_score = raw_score * 0.15
        elif conf_norm < 30.0:
            dampening = 0.40 + 0.60 * (conf_norm / 100.0)
            raw_score = raw_score * dampening

        final_risk_score = round(max(0.0, min(100.0, raw_score)), 1)

        if final_risk_score <= cls.DEFAULT_THRESHOLDS["LOW_MAX"]:
            risk_level = RiskLevel.LOW
        elif final_risk_score <= cls.DEFAULT_THRESHOLDS["MEDIUM_MAX"]:
            risk_level = RiskLevel.MEDIUM
        elif final_risk_score <= cls.DEFAULT_THRESHOLDS["HIGH_MAX"]:
            risk_level = RiskLevel.HIGH
        elif final_risk_score <= cls.DEFAULT_THRESHOLDS["VERY_HIGH_MAX"]:
            risk_level = RiskLevel.VERY_HIGH
        else:
            risk_level = RiskLevel.CRITICAL

        explanation: List[str] = []
        if cvss_raw >= 9.0:
            explanation.append(f"Technical severity is critical (CVSS {cvss_raw:.1f}).")
        elif cvss_raw >= 7.0:
            explanation.append(f"Technical severity is high (CVSS {cvss_raw:.1f}).")

        explanation.extend(likelihood_res.reasons)
        explanation.extend(impact_res.reasons)
        explanation.extend(exposure_res.reasons)
        if conf_norm >= 80.0:
            explanation.append(f"Empirical validation confidence is high ({conf_norm / 100.0:.2f}).")
        elif conf_norm <= 35.0:
            explanation.append(f"Low validation confidence ({conf_norm / 100.0:.2f}) dampens calculated risk.")
        explanation.extend(control_res.reasons)

        cve_list = finding.get("cve_ids") or []
        cve_id = cve_list[0] if cve_list else None

        return RiskEngineOutput(
            final_risk_score=final_risk_score,
            risk_level=risk_level,
            risk_method=cls.DEFAULT_METHOD,
            risk_model_version=cls.DEFAULT_MODEL_VERSION,
            likelihood_score=likelihood_res.likelihood_score,
            impact_score=impact_res.impact_score,
            exposure_score=exposure_res.exposure_score,
            exploitability_score=likelihood_res.exploitability_score,
            validation_score=val_score,
            control_score=control_res.control_score,
            business_criticality_score=impact_res.business_criticality_score,
            factors=factors,
            explanation=explanation,
            risk_reducers=control_res.risk_reducers,
            factors_snapshot=factors_snapshot,
            configuration_snapshot={
                "model_version": cls.DEFAULT_MODEL_VERSION,
                "method": cls.DEFAULT_METHOD,
                "weights": normalized_weights,
                "thresholds": cls.DEFAULT_THRESHOLDS,
            },
            input_snapshot={
                "asset_id": asset.id,
                "asset_name": asset.name,
                "criticality": asset.criticality.value,
                "data_classification": asset.data_classification.value,
                "environment": asset.environment.value,
                "internet_exposed": asset.internet_exposed,
                "business_value": float(asset.business_value or 0.0),
                "finding_id": finding.get("id"),
                "cve_id": cve_id,
                "cvss_score": cvss_raw,
                "validation_status": val_status.value if val_status else None,
                "validation_confidence": conf_norm / 100.0,
            },
        )
