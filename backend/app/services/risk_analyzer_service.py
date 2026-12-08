"""
Risk Analyzer Integration Service for ArgoLock.
Bridges ArgoLock MongoDB scans/findings with AI-Risk Analyzer quantitative engines:
- Contextual 7-factor RiskEngine
- FinancialImpactEngine + MonteCarloEngine + AnnualizedLossEngine
- AttackGraphEngine + PathScoringEngine + ThreatScenarioEngine
- RemediationPriorityEngine + InvestmentOptimizer (0/1 Knapsack & Budget Curve)
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import re
from typing import Any, Callable, Dict, List, Optional
import uuid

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
    InvestmentOptimizer,
    RemediationPriorityEngine,
    FindingContext,
    RiskReductionEngine,
)
from app.engines.risk_quantification_engine import RiskEngine
from app.models.risk_analyzer_models import (
    AssetCriticality,
    AssetEnvironment,
    AssetType,
    BusinessService,
    DataClassification,
    ExploitAvailability,
    FinancialProfile,
    MonteCarloSimulationRequest,
    NetworkRelationship,
    OptimizationAlgorithm,
    OptimizationRequest,
    RemediationType,
    RiskAsset,
    RiskAssessmentRecord,
    RiskLevel,
    RiskRegisterItem,
    utc_now_iso,
)


def _extract_host(target: str) -> str:
    cleaned = re.sub(r"^https?://", "", (target or "").strip(), flags=re.IGNORECASE)
    return cleaned.split("/")[0].split(":")[0] or "unknown-target"


def _stable_asset_id(hostname: str) -> str:
    digest = hashlib.sha1(hostname.lower().encode("utf-8")).hexdigest()[:10]
    return f"asset-{digest}"


class RiskAnalyzerService:
    """Orchestrates automatic VAPT-to-Risk ingestion and quantitative analytics."""

    def __init__(self, db_getter: Optional[Callable[[], Any]] = None):
        self._db_getter = db_getter

    def _get_db(self):
        if self._db_getter:
            return self._db_getter()
        from app.database import get_db
        return get_db()

    # ─── Financial Profile ───────────────────────────────────────────────────

    async def get_financial_profile(self) -> FinancialProfile:
        db = self._get_db()
        doc = await db["risk_financial_profiles"].find_one({"id": "default_org_profile"}, {"_id": 0})
        if doc:
            return FinancialProfile(**doc)
        profile = FinancialProfile()
        await db["risk_financial_profiles"].update_one(
            {"id": profile.id},
            {"$set": profile.model_dump()},
            upsert=True,
        )
        return profile

    async def update_financial_profile(self, updates: Dict[str, Any]) -> FinancialProfile:
        current = await self.get_financial_profile()
        merged = current.model_dump()
        for k, v in updates.items():
            if k in merged and v is not None and k != "id":
                merged[k] = v
        merged["updated_at"] = utc_now_iso()
        profile = FinancialProfile(**merged)
        db = self._get_db()
        await db["risk_financial_profiles"].update_one(
            {"id": profile.id},
            {"$set": profile.model_dump()},
            upsert=True,
        )
        return profile

    # ─── Asset Inventory & Sync from ArgoLock Scans ──────────────────────────

    async def list_assets(self) -> List[RiskAsset]:
        db = self._get_db()
        cursor = db["risk_assets"].find({}, {"_id": 0}).sort("updated_at", -1).limit(200)
        docs = await cursor.to_list(length=200)
        return [RiskAsset(**d) for d in docs]

    async def create_asset(self, payload: Dict[str, Any]) -> RiskAsset:
        asset = RiskAsset(**payload)
        db = self._get_db()
        await db["risk_assets"].update_one(
            {"id": asset.id},
            {"$set": asset.model_dump()},
            upsert=True,
        )
        return asset

    async def delete_asset(self, asset_id: str) -> bool:
        db = self._get_db()
        res = await db["risk_assets"].delete_one({"id": asset_id})
        return getattr(res, "deleted_count", 0) > 0

    async def list_network_relationships(self) -> List[NetworkRelationship]:
        db = self._get_db()
        cursor = db["risk_network_relationships"].find({}, {"_id": 0}).limit(200)
        docs = await cursor.to_list(length=200)
        return [NetworkRelationship(**d) for d in docs]

    async def add_network_relationship(self, payload: Dict[str, Any]) -> NetworkRelationship:
        rel = NetworkRelationship(**payload)
        db = self._get_db()
        await db["risk_network_relationships"].update_one(
            {"id": rel.id},
            {"$set": rel.model_dump()},
            upsert=True,
        )
        return rel

    async def sync_from_scans(self, scan_id: Optional[str] = None) -> Dict[str, Any]:
        """
        Automatically ingest ArgoLock scans & findings into:
        - risk_assets
        - risk_assessments (7-factor contextual scoring)
        - risk_register (high/critical items)
        - financial_assessments (Monte Carlo + ALE)
        """
        db = self._get_db()
        scan_query = {"id": scan_id} if scan_id else {}
        scans = await db["scans"].find(scan_query, {"_id": 0}).sort("created_at", -1).limit(50).to_list(length=50)

        finding_query: Dict[str, Any] = {"false_positive": {"$ne": True}}
        if scan_id:
            finding_query["scan_id"] = scan_id
        findings = await db["findings"].find(finding_query, {"_id": 0}).limit(300).to_list(length=300)

        # Build / merge assets from scans and findings
        existing_assets = {a.id: a for a in await self.list_assets()}
        touched_asset_ids: set[str] = set()

        for sc in scans:
            target = (sc.get("scope") or {}).get("target") or sc.get("name") or "target"
            host = _extract_host(target)
            aid = _stable_asset_id(host)
            is_local = any(tok in host.lower() for tok in ("127.0.0.1", "localhost"))

            # Extract open ports & recon telemetry directly from scan.tool_results
            tr = sc.get("tool_results") or {}
            extracted_ports: List[str] = []
            for port_tool in ("nmap", "naabu"):
                pd = (tr.get(port_tool) or {}).get("parsed_data") or {}
                for p in pd.get("open_ports") or []:
                    if isinstance(p, dict):
                        p_str = f"{p.get('port')}/{p.get('protocol', 'tcp')}" + (f" ({p.get('service')})" if p.get("service") else "")
                    else:
                        p_str = str(p)
                    if p_str not in extracted_ports:
                        extracted_ports.append(p_str)

            if aid not in existing_assets:
                asset = RiskAsset(
                    id=aid,
                    name=host,
                    hostname_or_url=target,
                    asset_type=AssetType.WEB_APPLICATION if target.startswith("http") else AssetType.SERVER,
                    criticality=AssetCriticality.HIGH,
                    environment=AssetEnvironment.DEVELOPMENT if is_local else AssetEnvironment.PRODUCTION,
                    data_classification=DataClassification.CONFIDENTIAL,
                    internet_exposed=not is_local,
                    business_value=750000.0 if not is_local else 150000.0,
                    financial_dependency_factor=0.80 if not is_local else 0.30,
                    scan_ids=[sc["id"]],
                    open_ports=extracted_ports[:25],
                    source="argolock_scan",
                )
                existing_assets[aid] = asset
            else:
                asset = existing_assets[aid]
                if sc["id"] not in asset.scan_ids:
                    asset.scan_ids.append(sc["id"])
                for ep_port in extracted_ports[:25]:
                    if ep_port not in asset.open_ports:
                        asset.open_ports.append(ep_port)
                asset.updated_at = utc_now_iso()
            touched_asset_ids.add(aid)

            # Register discovered subdomains from subfinder/amass as linked assets
            for sub_tool in ("subfinder", "amass"):
                pd = (tr.get(sub_tool) or {}).get("parsed_data") or {}
                for sd in (pd.get("subdomains") or [])[:15]:
                    sub_host = _extract_host(sd.get("subdomain") if isinstance(sd, dict) else str(sd))
                    if not sub_host or sub_host == host:
                        continue
                    sub_aid = _stable_asset_id(sub_host)
                    if sub_aid not in existing_assets:
                        existing_assets[sub_aid] = RiskAsset(
                            id=sub_aid,
                            name=sub_host,
                            hostname_or_url=sub_host,
                            asset_type=AssetType.WEB_APPLICATION,
                            criticality=AssetCriticality.MEDIUM,
                            environment=AssetEnvironment.PRODUCTION,
                            data_classification=DataClassification.INTERNAL,
                            internet_exposed=True,
                            business_value=350000.0,
                            financial_dependency_factor=0.45,
                            scan_ids=[sc["id"]],
                            source=f"argolock_{sub_tool}",
                        )
                    elif sc["id"] not in existing_assets[sub_aid].scan_ids:
                        existing_assets[sub_aid].scan_ids.append(sc["id"])
                    touched_asset_ids.add(sub_aid)
                    rel = NetworkRelationship(
                        id=f"rel-{aid}-{sub_aid}",
                        source_asset_id=aid,
                        destination_asset_id=sub_aid,
                        relationship_type="SUBDOMAIN_PIVOT",
                        protocol="HTTPS",
                        port=443,
                        verified=True,
                        confidence=0.80,
                        evidence={"source": sub_tool, "scan_id": sc["id"]},
                    )
                    await db["risk_network_relationships"].update_one(
                        {"id": rel.id},
                        {"$set": rel.model_dump()},
                        upsert=True,
                    )

        for f in findings:
            ep = f.get("affected_endpoint") or ""
            host = _extract_host(ep)
            if host == "unknown-target" and scans:
                host = _extract_host((scans[0].get("scope") or {}).get("target") or "default-target")
            aid = _stable_asset_id(host)
            if aid not in existing_assets:
                is_local = any(tok in host.lower() for tok in ("127.0.0.1", "localhost"))
                existing_assets[aid] = RiskAsset(
                    id=aid,
                    name=host,
                    hostname_or_url=ep or host,
                    asset_type=AssetType.API_SERVICE if "/api" in ep.lower() else AssetType.WEB_APPLICATION,
                    criticality=AssetCriticality.HIGH if str(f.get("severity", "")).lower() in ("critical", "high") else AssetCriticality.MEDIUM,
                    environment=AssetEnvironment.DEVELOPMENT if is_local else AssetEnvironment.PRODUCTION,
                    data_classification=DataClassification.CONFIDENTIAL,
                    internet_exposed=not is_local,
                    scan_ids=[f.get("scan_id")] if f.get("scan_id") else [],
                    source="argolock_finding",
                )
            touched_asset_ids.add(aid)

        for aid in touched_asset_ids:
            asset = existing_assets[aid]
            await db["risk_assets"].update_one(
                {"id": asset.id},
                {"$set": asset.model_dump()},
                upsert=True,
            )

        assets_list = list(existing_assets.values())
        org_max_val = max((a.business_value for a in assets_list), default=500000.0)

        # Evaluate contextual risk for each finding
        assessments: List[RiskAssessmentRecord] = []
        register_created = 0
        for f in findings:
            host = _extract_host(f.get("affected_endpoint") or "")
            aid = _stable_asset_id(host)
            asset = existing_assets.get(aid) or (assets_list[0] if assets_list else RiskAsset(name=host, hostname_or_url=host))

            out = RiskEngine.evaluate(asset=asset, finding=f, org_max_asset_value=org_max_val)
            cve_ids = f.get("cve_ids") or []
            rec = RiskAssessmentRecord(
                id=f"risk-{f.get('id', uuid.uuid4().hex[:8])}",
                scan_id=f.get("scan_id"),
                finding_id=str(f.get("id")),
                finding_title=str(f.get("title") or "Security Finding"),
                asset_id=asset.id,
                asset_name=asset.name,
                cve_id=cve_ids[0] if cve_ids else None,
                cvss_score=out.input_snapshot.get("cvss_score", 0.0),
                final_risk_score=out.final_risk_score,
                risk_level=out.risk_level,
                risk_method=out.risk_method,
                risk_model_version=out.risk_model_version,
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
            await db["risk_assessments"].update_one(
                {"id": rec.id},
                {"$set": rec.model_dump()},
                upsert=True,
            )
            assessments.append(rec)

            # Auto-populate Risk Register for High/Very High/Critical risks
            if rec.final_risk_score >= 55.0:
                reg_id = f"reg-{rec.finding_id}"
                existing_reg = await db["risk_register"].find_one({"id": reg_id}, {"_id": 0})
                if not existing_reg:
                    rem = f.get("remediation") or {}
                    mitigation = rem.get("fix_summary") or "; ".join(rem.get("fix_steps") or []) or "Apply remediation & verify compensating controls."
                    reg_item = RiskRegisterItem(
                        id=reg_id,
                        title=rec.finding_title,
                        description=str(f.get("description") or "")[:300],
                        asset_id=asset.id,
                        asset_name=asset.name,
                        scan_id=rec.scan_id,
                        finding_id=rec.finding_id,
                        risk_score=rec.final_risk_score,
                        risk_level=rec.risk_level,
                        expected_annual_loss=round(rec.final_risk_score * 1850.0, 2),
                        status="OPEN",
                        mitigation_plan=mitigation,
                    )
                    await db["risk_register"].insert_one(reg_item.model_dump())
                    register_created += 1

        return {
            "scans_processed": len(scans),
            "findings_processed": len(findings),
            "assets_synced": len(touched_asset_ids),
            "risk_assessments_updated": len(assessments),
            "risk_register_items_created": register_created,
            "synced_at": utc_now_iso(),
        }

    # ─── Risk Assessments ────────────────────────────────────────────────────

    async def get_risk_assessments(self, scan_id: Optional[str] = None, auto_sync: bool = True) -> List[Dict[str, Any]]:
        db = self._get_db()
        query = {"scan_id": scan_id} if scan_id else {}
        docs = await db["risk_assessments"].find(query, {"_id": 0}).sort("final_risk_score", -1).limit(200).to_list(length=200)
        if not docs and auto_sync:
            await self.sync_from_scans(scan_id=scan_id)
            docs = await db["risk_assessments"].find(query, {"_id": 0}).sort("final_risk_score", -1).limit(200).to_list(length=200)
        return docs

    # ─── Financial Impact & Monte Carlo Simulation ───────────────────────────

    async def run_monte_carlo_simulation(self, req: MonteCarloSimulationRequest) -> Dict[str, Any]:
        db = self._get_db()
        profile = await self.get_financial_profile()

        # Resolve target asset
        assets = await self.list_assets()
        if not assets:
            await self.sync_from_scans(scan_id=req.scan_id)
            assets = await self.list_assets()

        target_asset = None
        if req.asset_id:
            target_asset = next((a for a in assets if a.id == req.asset_id), None)
        if not target_asset and assets:
            target_asset = assets[0]
        if not target_asset:
            target_asset = RiskAsset(
                id="asset-org-baseline",
                name="Primary Enterprise Infrastructure",
                hostname_or_url="enterprise.argolock.local",
                criticality=AssetCriticality.HIGH,
                environment=AssetEnvironment.PRODUCTION,
                data_classification=DataClassification.CONFIDENTIAL,
                internet_exposed=True,
                business_value=1000000.0,
            )

        # Resolve contextual risk score
        risk_score = req.risk_score_override
        if risk_score is None:
            assessments = await self.get_risk_assessments(scan_id=req.scan_id, auto_sync=True)
            matching = [a for a in assessments if a.get("asset_id") == target_asset.id] or assessments
            if matching:
                risk_score = max(float(a.get("final_risk_score", 0.0)) for a in matching)
            else:
                risk_score = 45.0

        overrides = {"downtime": req.custom_downtime} if req.custom_downtime else None
        factor_set = FinancialImpactEngine.generate_factors(
            financial_profile=profile,
            asset=target_asset,
            risk_score=risk_score,
            overrides=overrides,
        )
        mc = MonteCarloEngine.run(
            factors=factor_set.factors,
            simulation_count=req.simulation_count,
            random_seed=req.random_seed,
        )
        ale = AnnualizedLossEngine.evaluate(
            expected_single_loss=mc.expected_loss,
            risk_score=risk_score,
            custom_annual_prob=req.custom_annual_probability,
        )

        record = {
            "id": f"sim-{uuid.uuid4().hex[:8]}",
            "scan_id": req.scan_id,
            "asset_id": target_asset.id,
            "asset_name": target_asset.name,
            "currency": factor_set.currency,
            "risk_score_used": round(risk_score, 1),
            "simulation_count": mc.simulation_count,
            "random_seed": mc.random_seed,
            "expected_loss": mc.expected_loss,
            "minimum_loss": mc.minimum_loss,
            "maximum_loss": mc.maximum_loss,
            "p10_loss": mc.p10_loss,
            "p25_loss": mc.p25_loss,
            "p50_loss": mc.p50_loss,
            "p75_loss": mc.p75_loss,
            "p90_loss": mc.p90_loss,
            "p95_loss": mc.p95_loss,
            "annual_probability": ale.annual_probability,
            "annual_expected_loss": ale.annual_expected_loss,
            "frequency_band": ale.frequency_band,
            "ale_explanation": ale.explanation,
            "downtime_hours": {
                "minimum": factor_set.downtime.minimum_hours,
                "most_likely": factor_set.downtime.most_likely_hours,
                "maximum": factor_set.downtime.maximum_hours,
                "explanation": factor_set.downtime.explanation,
            },
            "category_means": mc.category_means,
            "factors_summary": [
                {
                    "factor_type": fs.factor_type,
                    "distribution_type": fs.distribution_type,
                    "expected_value": fs.expected_value,
                    "contribution_percentage": fs.contribution_percentage,
                    "minimum_value": fs.minimum_value,
                    "most_likely_value": fs.most_likely_value,
                    "maximum_value": fs.maximum_value,
                    "probability": fs.probability,
                }
                for fs in mc.factors_summary
            ],
            "histogram": [
                {
                    "bin_start": mc.histogram_bins[i],
                    "bin_end": mc.histogram_bins[i + 1],
                    "label": f"{int(mc.histogram_bins[i] / 1000)}k-{int(mc.histogram_bins[i + 1] / 1000)}k",
                    "frequency": mc.histogram_frequencies[i],
                }
                for i in range(len(mc.histogram_frequencies))
            ],
            "created_at": utc_now_iso(),
        }
        await db["financial_simulations"].insert_one(dict(record))
        return record

    async def list_financial_simulations(self, limit: int = 15, scan_id: Optional[str] = None) -> List[Dict[str, Any]]:
        db = self._get_db()
        query = {"scan_id": scan_id} if scan_id else {}
        return await db["financial_simulations"].find(query, {"_id": 0}).sort("created_at", -1).limit(limit).to_list(length=limit)

    # ─── Attack Graph, Path Scoring & Threat Scenarios ───────────────────────

    async def analyze_attack_paths(self, scan_id: Optional[str] = None) -> Dict[str, Any]:
        db = self._get_db()
        assets = await self.list_assets()
        if scan_id:
            scoped_assets = [a for a in assets if scan_id in (a.scan_ids or [])]
            if not scoped_assets:
                await self.sync_from_scans(scan_id=scan_id)
                assets = await self.list_assets()
                scoped_assets = [a for a in assets if scan_id in (a.scan_ids or [])]
            if scoped_assets:
                assets = scoped_assets
        elif not assets:
            await self.sync_from_scans(scan_id=None)
            assets = await self.list_assets()

        finding_query: Dict[str, Any] = {"false_positive": {"$ne": True}}
        if scan_id:
            finding_query["scan_id"] = scan_id
        findings = await db["findings"].find(finding_query, {"_id": 0}).limit(150).to_list(length=150)

        relationships = await self.list_network_relationships()
        # Synthesize default crown-jewel business services if none persisted
        services = [
            BusinessService(
                id="svc-core-platform",
                name="Core Customer & Payment Services",
                criticality=AssetCriticality.CRITICAL,
                revenue_dependency=0.85,
                daily_transaction_count=45000,
            ),
            BusinessService(
                id="svc-identity-data",
                name="Enterprise Identity & Data Store",
                criticality=AssetCriticality.HIGH,
                revenue_dependency=0.65,
                daily_transaction_count=18000,
            ),
        ]

        # Ensure fallback asset if DB has neither scans nor manual assets
        if not assets:
            assets = [
                RiskAsset(
                    id="asset-perimeter-web",
                    name="Perimeter Web Gateway",
                    hostname_or_url="app.argolock.local",
                    criticality=AssetCriticality.HIGH,
                    environment=AssetEnvironment.PRODUCTION,
                    data_classification=DataClassification.CONFIDENTIAL,
                    internet_exposed=True,
                    business_service_id="svc-core-platform",
                )
            ]

        graph = AttackGraphEngine.build_graph(
            assets=assets,
            findings=findings,
            network_relationships=relationships,
            business_services=services,
        )
        paths = PathScoringEngine.discover_paths(graph=graph, max_path_length=7, max_paths=50)
        chokepoints = PathScoringEngine.identify_chokepoints(paths)

        # Estimate portfolio expected loss for threat scenario financial attribution
        sims = await self.list_financial_simulations(limit=1)
        base_expected = float(sims[0]["expected_loss"]) if sims else 125000.0
        base_p50 = float(sims[0]["p50_loss"]) if sims else 110000.0
        base_p90 = float(sims[0]["p90_loss"]) if sims else 240000.0

        scenarios = [
            ThreatScenarioEngine.generate_from_attack_path(
                p, expected_loss=base_expected, p50_loss=base_p50, p90_loss=base_p90
            )
            for p in paths[:10]
        ]
        if not scenarios:
            for tpl in ThreatScenarioEngine.STANDARD_TEMPLATES:
                scenarios.append({
                    "id": f"tpl-{abs(hash(tpl['name'])) % 100000:05d}",
                    "name": tpl["name"],
                    "description": tpl["description"],
                    "attacker_profile": tpl["attacker_profile"],
                    "objective": tpl["objective"],
                    "entry_point": "Public Internet",
                    "target_asset_name": "Enterprise Infrastructure",
                    "probability": tpl["default_probability"],
                    "confidence": tpl["default_confidence"],
                    "risk_score": round(tpl["default_probability"] * 85.0, 1),
                    "expected_loss": round(base_expected * tpl["default_probability"], 2),
                    "p50_loss": round(base_p50 * tpl["default_probability"], 2),
                    "p90_loss": round(base_p90 * tpl["default_probability"], 2),
                    "techniques": tpl["techniques"],
                    "status": "TEMPLATE",
                    "path_length": 3,
                    "is_blocked": False,
                })

        return {
            "summary": {
                "total_nodes": len(graph.nodes),
                "total_edges": len(graph.edges),
                "total_paths": len(paths),
                "critical_paths": sum(1 for p in paths if p.path_score >= 70.0 and not p.is_blocked),
                "blocked_paths": sum(1 for p in paths if p.is_blocked),
                "chokepoint_count": len(chokepoints),
            },
            "nodes": [
                {
                    "node_id": n.node_id,
                    "node_type": n.node_type.value,
                    "label": n.label,
                    "asset_id": n.asset_id,
                    "finding_id": n.finding_id,
                    "risk_score": n.risk_score,
                    "is_entry_point": n.is_entry_point,
                    "criticality": n.criticality.value if n.criticality else None,
                    "metadata": n.metadata,
                }
                for n in graph.nodes.values()
            ],
            "edges": [
                {
                    "source_id": e.source_id,
                    "destination_id": e.destination_id,
                    "edge_type": e.edge_type.value,
                    "probability": e.probability,
                    "confidence": e.confidence,
                    "is_blocked": e.is_blocked,
                    "blocking_reason": e.blocking_reason,
                }
                for e in graph.edges
            ],
            "paths": [
                {
                    "id": f"path-{idx + 1}",
                    "node_ids": p.node_ids,
                    "node_labels": [n.label for n in p.nodes],
                    "path_score": p.path_score,
                    "likelihood": p.likelihood,
                    "impact": p.impact,
                    "confidence": p.confidence,
                    "path_length": p.path_length,
                    "status": p.status.value,
                    "is_blocked": p.is_blocked,
                    "blocking_control": p.blocking_control,
                    "target_node": p.nodes[-1].label if p.nodes else "",
                }
                for idx, p in enumerate(paths)
            ],
            "chokepoints": [
                {
                    "node_id": c.node_id,
                    "asset_id": c.asset_id,
                    "node_label": c.node_label,
                    "node_type": c.node_type,
                    "affected_paths_count": c.affected_paths_count,
                    "critical_paths_count": c.critical_paths_count,
                    "risk_reduction_potential": c.risk_reduction_potential,
                }
                for c in chokepoints[:15]
            ],
            "threat_scenarios": scenarios,
            "generated_at": utc_now_iso(),
        }

    # ─── Investment Optimization & Remediation Prioritization ────────────────

    async def run_investment_optimization(self, req: OptimizationRequest) -> Dict[str, Any]:
        profile = await self.get_financial_profile()
        assessments = await self.get_risk_assessments(scan_id=req.scan_id, auto_sync=True)
        assets_map = {a.id: a for a in await self.list_assets()}
        attack_data = await self.analyze_attack_paths(scan_id=req.scan_id)

        chokepoint_map = {c["node_id"]: c for c in attack_data.get("chokepoints", [])}
        paths_list = attack_data.get("paths", [])

        sims = await self.list_financial_simulations(limit=1)
        portfolio_ale = float(sims[0]["annual_expected_loss"]) if sims else 180000.0
        currency = profile.currency

        candidates: List[CandidateAction] = []
        prioritized_findings: List[Dict[str, Any]] = []

        for idx, rec in enumerate(assessments[:40]):
            f_id = rec["finding_id"]
            title = rec["finding_title"]
            risk_score = float(rec.get("final_risk_score", 50.0))
            asset = assets_map.get(rec.get("asset_id", ""))
            crit = asset.criticality if asset else AssetCriticality.HIGH
            is_exposed = asset.internet_exposed if asset else True

            # Match finding against attack paths and chokepoints
            vuln_nid = f"VULN_{f_id}"
            matched_paths = [p for p in paths_list if vuln_nid in p.get("node_ids", [])]
            max_path_score = max((p["path_score"] for p in matched_paths), default=0.0)
            cp = chokepoint_map.get(vuln_nid) or chokepoint_map.get(f"ASSET_{rec.get('asset_id', '')}")

            title_lower = title.lower()
            if any(k in title_lower for k in ("sql", "xss", "rce", "injection", "command")):
                rem_type = RemediationType.PATCH
                est_cost = 6500.0
            elif any(k in title_lower for k in ("tls", "ssl", "header", "cors", "cookie", "misconfig")):
                rem_type = RemediationType.CONFIGURATION_CHANGE
                est_cost = 2500.0
            elif any(k in title_lower for k in ("auth", "idor", "access", "privilege")):
                rem_type = RemediationType.ACCESS_CONTROL
                est_cost = 9500.0
            elif any(k in title_lower for k in ("port", "smb", "rdp", "ssh", "network")):
                rem_type = RemediationType.FIREWALL_RULE
                est_cost = 3500.0
            else:
                rem_type = RemediationType.VIRTUAL_PATCH
                est_cost = 4500.0

            if crit == AssetCriticality.CRITICAL:
                est_cost *= 1.4

            # Share of portfolio ALE proportional to finding risk
            finding_ale = max(5000.0, portfolio_ale * (risk_score / max(1.0, sum(float(a.get("final_risk_score", 1.0)) for a in assessments[:20]))))

            prio = RemediationPriorityEngine.calculate_priority(
                FindingContext(
                    risk_score=risk_score,
                    expected_loss=finding_ale,
                    p90_loss=finding_ale * 1.6,
                    max_portfolio_loss=max(50000.0, portfolio_ale),
                    attack_path_count=len(matched_paths),
                    max_attack_path_score=max_path_score,
                    is_chokepoint=bool(cp),
                    chokepoint_reduction_potential=float(cp["risk_reduction_potential"]) if cp else 0.0,
                    criticality=crit,
                    exploit_available=ExploitAvailability.YES if float(rec.get("exploitability_score", 0)) >= 75 else ExploitAvailability.UNKNOWN,
                    known_exploited=float(rec.get("exploitability_score", 0)) >= 90,
                    validation_confidence=float(rec.get("validation_score", 70.0)) / 100.0,
                    is_internet_exposed=is_exposed,
                    estimated_cost=est_cost,
                    currency=currency,
                )
            )
            red = RiskReductionEngine.simulate_reduction(
                initial_risk=risk_score,
                expected_loss=finding_ale,
                remediation_type=rem_type,
                implementation_cost=est_cost,
                horizon_years=req.horizon_years,
                attack_paths_count=len(matched_paths) or 1,
            )

            candidates.append(CandidateAction(
                action_id=f"act-{f_id}",
                title=f"Remediate: {title}",
                action_type="REMEDIATION",
                remediation_type=rem_type,
                cost=est_cost,
                expected_loss_reduction=red.expected_loss_reduction,
                risk_reduction=red.risk_reduction,
                priority_score=prio.priority_score,
                asset_id=rec.get("asset_id"),
                attack_paths_reduced=red.attack_paths_reduced,
                justifications=prio.justifications,
            ))
            prioritized_findings.append({
                "finding_id": f_id,
                "title": title,
                "asset_name": rec.get("asset_name"),
                "risk_score": risk_score,
                "priority_score": prio.priority_score,
                "priority_level": prio.priority_level.value,
                "remediation_type": rem_type.value,
                "estimated_cost": round(est_cost, 2),
                "expected_loss_reduction": red.expected_loss_reduction,
                "roi_pct": red.roi,
                "attack_paths_impacted": len(matched_paths),
                "factor_breakdown": prio.factor_breakdown,
                "justifications": prio.justifications,
            })

        # Fallback candidate actions if no findings yet
        if not candidates:
            candidates = [
                CandidateAction(
                    action_id="act-baseline-waf",
                    title="Deploy Edge WAF & Virtual Patching Rules",
                    action_type="CONTROL",
                    remediation_type=RemediationType.WAF_RULE,
                    cost=12000.0,
                    expected_loss_reduction=48000.0,
                    risk_reduction=22.0,
                    priority_score=82.0,
                    attack_paths_reduced=2,
                    justifications=["Mitigates external web exploitation vectors across internet-facing perimeter."],
                ),
                CandidateAction(
                    action_id="act-baseline-mfa",
                    title="Enforce Hardware MFA & Privileged Access Segmentation",
                    action_type="CONTROL",
                    remediation_type=RemediationType.MFA,
                    cost=18000.0,
                    expected_loss_reduction=64000.0,
                    risk_reduction=28.0,
                    priority_score=88.0,
                    attack_paths_reduced=3,
                    justifications=["Blocks credential replay and lateral movement paths."],
                ),
                CandidateAction(
                    action_id="act-baseline-seg",
                    title="Implement Zero-Trust Micro-Segmentation for Data Tier",
                    action_type="CONTROL",
                    remediation_type=RemediationType.NETWORK_SEGMENTATION,
                    cost=25000.0,
                    expected_loss_reduction=72000.0,
                    risk_reduction=31.0,
                    priority_score=85.0,
                    attack_paths_reduced=4,
                    justifications=["Isolates crown-jewel databases from perimeter subnets."],
                ),
            ]

        total_expected_loss = max(portfolio_ale, sum(c.expected_loss_reduction for c in candidates) * 1.15)
        opt_out = InvestmentOptimizer.optimize(
            candidates=candidates,
            budget=req.budget,
            current_expected_loss=total_expected_loss,
            algorithm=req.algorithm,
        )
        alternatives = InvestmentOptimizer.generate_alternatives(
            candidates=candidates,
            budget=req.budget,
            current_expected_loss=total_expected_loss,
        )
        max_curve_budget = max(req.budget * 1.5, sum(c.cost for c in candidates), 50000.0)
        curve_points, inflection_pt = InvestmentOptimizer.generate_budget_curve(
            candidates=candidates,
            current_expected_loss=total_expected_loss,
            max_budget=max_curve_budget,
            steps=8,
        )

        prioritized_findings.sort(key=lambda x: x["priority_score"], reverse=True)

        return {
            "currency": currency,
            "budget": req.budget,
            "algorithm": req.algorithm.value,
            "optimization": {
                "selected_actions": opt_out.selected_actions,
                "total_cost": opt_out.total_cost,
                "expected_loss_before": opt_out.expected_loss_before,
                "expected_loss_after": opt_out.expected_loss_after,
                "expected_loss_reduction": opt_out.expected_loss_reduction,
                "roi": opt_out.roi,
                "risk_reduction_per_unit_cost": opt_out.risk_reduction_per_unit_cost,
                "critical_paths_reduced": opt_out.critical_paths_reduced,
            },
            "strategies": [
                {
                    "strategy_name": s.strategy_name,
                    "strategy_key": s.strategy_key,
                    "description": s.description,
                    "total_cost": s.total_cost,
                    "expected_loss_reduction": s.expected_loss_reduction,
                    "roi": s.roi,
                    "actions_count": s.actions_count,
                    "selected_actions": s.selected_actions,
                }
                for s in alternatives
            ],
            "budget_curve": [
                {
                    "budget": pt.budget,
                    "total_cost": pt.total_cost,
                    "expected_loss_reduction": pt.expected_loss_reduction,
                    "roi": pt.roi,
                    "actions_count": pt.actions_count,
                    "marginal_gain_per_unit": pt.marginal_gain_per_unit,
                }
                for pt in curve_points
            ],
            "diminishing_returns_inflection_budget": inflection_pt,
            "prioritized_findings": prioritized_findings,
            "generated_at": utc_now_iso(),
        }

    # ─── Executive Overview ──────────────────────────────────────────────────

    async def get_executive_overview(self, scan_id: Optional[str] = None) -> Dict[str, Any]:
        db = self._get_db()
        profile = await self.get_financial_profile()
        assessments = await self.get_risk_assessments(scan_id=scan_id, auto_sync=True)
        assets = await self.list_assets()
        attack_data = await self.analyze_attack_paths(scan_id=scan_id)

        sims = await self.list_financial_simulations(limit=1, scan_id=scan_id)
        if not sims:
            latest_sim = await self.run_monte_carlo_simulation(
                MonteCarloSimulationRequest(scan_id=scan_id, simulation_count=5000, random_seed=42)
            )
        else:
            latest_sim = sims[0]

        if scan_id:
            scoped_assets = [a for a in assets if scan_id in (a.scan_ids or [])]
            if scoped_assets:
                assets = scoped_assets

        scores = [float(a.get("final_risk_score", 0.0)) for a in assessments]
        overall_risk = round(sum(scores) / len(scores), 1) if scores else 0.0
        if overall_risk >= 80:
            risk_level = RiskLevel.CRITICAL.value
        elif overall_risk >= 60:
            risk_level = RiskLevel.HIGH.value
        elif overall_risk >= 40:
            risk_level = RiskLevel.MEDIUM.value
        elif overall_risk > 0:
            risk_level = RiskLevel.LOW.value
        else:
            risk_level = "MINIMAL"

        dist = {"CRITICAL": 0, "VERY_HIGH": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for a in assessments:
            lvl = str(a.get("risk_level", "LOW")).upper()
            if lvl in dist:
                dist[lvl] += 1

        # Aggregate risk factor averages across assessments
        factor_totals: Dict[str, List[float]] = {}
        for a in assessments:
            for snap in a.get("factors_snapshot", []):
                factor_totals.setdefault(snap["name"], []).append(float(snap["contribution"]))
        risk_drivers = [
            {
                "driver": k.replace("_", " ").title(),
                "contribution": round(sum(v) / len(v), 1),
            }
            for k, v in factor_totals.items()
        ]
        if not risk_drivers:
            risk_drivers = [
                {"driver": "CVSS", "contribution": 0.0},
                {"driver": "Exploitability", "contribution": 0.0},
                {"driver": "Asset Criticality", "contribution": 0.0},
                {"driver": "Exposure", "contribution": 0.0},
            ]

        # Build scan-derived risk trend points from stored scans
        scans = await db["scans"].find({}, {"_id": 0}).sort("created_at", 1).limit(14).to_list(length=14)
        trend_points = []
        for idx, sc in enumerate(scans):
            crit = sc.get("critical_count", 0)
            high = sc.get("high_count", 0)
            med = sc.get("medium_count", 0)
            sc_score = round(min(100.0, crit * 18.0 + high * 10.0 + med * 4.0), 1)
            trend_points.append({
                "label": sc.get("name") or f"Scan {idx + 1}",
                "timestamp": sc.get("created_at") or utc_now_iso(),
                "cyber_risk": sc_score,
                "financial_risk": round(sc_score * 1.1, 1),
                "findings_count": sc.get("finding_count", 0),
            })

        open_reg_count = await db["risk_register"].count_documents({"status": {"$in": ["OPEN", "MITIGATING"]}})
        open_incidents = await db["soc_incidents"].count_documents({"status": {"$in": ["OPEN", "INVESTIGATING"]}})

        return {
            "currency": profile.currency,
            "overall_risk_score": overall_risk,
            "risk_level": risk_level,
            "total_assessments": len(assessments),
            "total_assets": len(assets),
            "critical_assets": sum(1 for a in assets if a.criticality in (AssetCriticality.CRITICAL, AssetCriticality.HIGH)),
            "open_risk_register_items": open_reg_count,
            "open_incidents": open_incidents,
            "risk_distribution": dist,
            "financial": {
                "expected_single_loss": latest_sim["expected_loss"],
                "p50_loss": latest_sim["p50_loss"],
                "p90_loss": latest_sim["p90_loss"],
                "p95_loss": latest_sim["p95_loss"],
                "annual_expected_loss": latest_sim["annual_expected_loss"],
                "annual_probability": latest_sim["annual_probability"],
                "frequency_band": latest_sim["frequency_band"],
            },
            "attack_paths": attack_data["summary"],
            "risk_drivers": risk_drivers,
            "trend_points": trend_points,
            "top_assessments": assessments[:8],
            "generated_at": utc_now_iso(),
        }
