"""
Attack Graph Construction, Path Scoring, Chokepoint Analysis & Threat Scenario Engines
(Adapted from AI-Risk Analyzer for ArgoLock).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from app.models.risk_analyzer_models import (
    AssetCriticality,
    AttackerProfile,
    AttackPathEdgeType,
    AttackPathNodeType,
    AttackPathStatus,
    BusinessService,
    DataClassification,
    NetworkRelationship,
    RiskAsset,
)


@dataclass
class GraphNode:
    node_id: str
    node_type: AttackPathNodeType
    label: str
    asset_id: Optional[str] = None
    finding_id: Optional[str] = None
    service_id: Optional[str] = None
    criticality: Optional[AssetCriticality] = None
    risk_score: float = 0.0
    is_entry_point: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class GraphEdge:
    source_id: str
    destination_id: str
    edge_type: AttackPathEdgeType
    probability: float = 1.0
    confidence: float = 1.0
    is_blocked: bool = False
    blocking_reason: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AttackGraph:
    nodes: Dict[str, GraphNode] = field(default_factory=dict)
    edges: List[GraphEdge] = field(default_factory=list)
    adjacency: Dict[str, List[GraphEdge]] = field(default_factory=dict)
    entry_points: List[str] = field(default_factory=list)
    targets: List[str] = field(default_factory=list)

    def add_node(self, node: GraphNode) -> None:
        self.nodes[node.node_id] = node
        if node.node_id not in self.adjacency:
            self.adjacency[node.node_id] = []
        if node.is_entry_point and node.node_id not in self.entry_points:
            self.entry_points.append(node.node_id)
        if (
            node.criticality in (AssetCriticality.HIGH, AssetCriticality.CRITICAL)
            or node.node_type in (AttackPathNodeType.TARGET, AttackPathNodeType.BUSINESS_SERVICE)
        ) and not node.is_entry_point:
            if node.node_id not in self.targets:
                self.targets.append(node.node_id)

    def add_edge(self, edge: GraphEdge) -> None:
        self.edges.append(edge)
        if edge.source_id not in self.adjacency:
            self.adjacency[edge.source_id] = []
        self.adjacency[edge.source_id].append(edge)


class AttackGraphEngine:
    """Builds directed cyber attack graph G = (V, E) from assets, findings, network links, and controls."""

    @staticmethod
    def is_entry_point_asset(asset: RiskAsset) -> bool:
        if asset.internet_exposed:
            return True
        if asset.environment.value == "PRODUCTION" and asset.data_classification == DataClassification.PUBLIC:
            return True
        return False

    @classmethod
    def build_graph(
        cls,
        assets: List[RiskAsset],
        findings: List[Dict[str, Any]],
        network_relationships: Optional[List[NetworkRelationship]] = None,
        business_services: Optional[List[BusinessService]] = None,
        security_controls: Optional[List[Dict[str, Any]]] = None,
    ) -> AttackGraph:
        graph = AttackGraph()
        asset_map = {a.id: a for a in assets}

        # 1. Public Internet root node
        graph.add_node(GraphNode(
            node_id="INTERNET",
            node_type=AttackPathNodeType.ENTRY_POINT,
            label="Public Internet",
            is_entry_point=True,
            risk_score=100.0,
            metadata={"description": "External untrusted adversary entry point"},
        ))

        # 2. Asset nodes
        crit_weights = {
            AssetCriticality.LOW: 25.0,
            AssetCriticality.MEDIUM: 50.0,
            AssetCriticality.HIGH: 75.0,
            AssetCriticality.CRITICAL: 100.0,
        }
        for asset in assets:
            is_entry = cls.is_entry_point_asset(asset)
            asset_node_id = f"ASSET_{asset.id}"
            graph.add_node(GraphNode(
                node_id=asset_node_id,
                node_type=AttackPathNodeType.ASSET,
                label=asset.name,
                asset_id=asset.id,
                criticality=asset.criticality,
                risk_score=crit_weights.get(asset.criticality, 50.0),
                is_entry_point=is_entry,
                metadata={
                    "hostname": asset.hostname_or_url,
                    "asset_type": asset.asset_type.value,
                    "environment": asset.environment.value,
                    "data_classification": asset.data_classification.value,
                    "internet_exposed": asset.internet_exposed,
                },
            ))
            if is_entry:
                graph.add_edge(GraphEdge(
                    source_id="INTERNET",
                    destination_id=asset_node_id,
                    edge_type=AttackPathEdgeType.REACHES,
                    probability=1.0,
                    confidence=1.0,
                    evidence={"source": "Asset Inventory Internet Exposure"},
                ))

        # 3. Vulnerability nodes derived from ArgoLock findings
        for f in findings:
            if f.get("false_positive"):
                continue
            target_asset_id = f.get("risk_asset_id") or f.get("asset_id")
            if not target_asset_id or target_asset_id not in asset_map:
                # Match by hostname if not explicitly linked
                ep = str(f.get("affected_endpoint") or "").lower()
                matched_asset = next(
                    (a for a in assets if a.hostname_or_url.lower() in ep or ep in a.hostname_or_url.lower()),
                    assets[0] if assets else None,
                )
                if not matched_asset:
                    continue
                target_asset_id = matched_asset.id

            f_id = str(f.get("id") or "finding")
            vuln_node_id = f"VULN_{f_id}"
            sev = str(f.get("severity") or "medium").upper()
            cvss = float(f.get("cvss_score") or (9.2 if sev == "CRITICAL" else 7.5 if sev == "HIGH" else 5.0))
            title = str(f.get("title") or "Vulnerability")

            exploit_prob = 0.55
            if f.get("known_exploited"):
                exploit_prob = 0.95
            elif f.get("confirmed") or f.get("poc"):
                exploit_prob = 0.85
            elif sev == "CRITICAL":
                exploit_prob = 0.80
            elif sev == "HIGH":
                exploit_prob = 0.70

            val_conf = float(f.get("validation_confidence") or (0.92 if f.get("confirmed") else 0.75))
            if val_conf > 1.0:
                val_conf = val_conf / 100.0

            asset_obj = asset_map[target_asset_id]
            graph.add_node(GraphNode(
                node_id=vuln_node_id,
                node_type=AttackPathNodeType.VULNERABILITY,
                label=f"{title[:48]} ({sev})",
                asset_id=target_asset_id,
                finding_id=f_id,
                criticality=asset_obj.criticality,
                risk_score=min(100.0, cvss * 10.0),
                metadata={
                    "cvss_score": cvss,
                    "severity": sev,
                    "affected_endpoint": f.get("affected_endpoint"),
                    "owasp_category": f.get("owasp_category"),
                    "mitre_techniques": f.get("mitre_techniques") or [],
                },
            ))

            asset_node_id = f"ASSET_{target_asset_id}"
            graph.add_edge(GraphEdge(
                source_id=asset_node_id,
                destination_id=vuln_node_id,
                edge_type=AttackPathEdgeType.EXPLOITS,
                probability=exploit_prob,
                confidence=max(0.2, min(1.0, val_conf)),
                evidence={"finding_id": f_id, "tool_source": f.get("tool_source", "argolock")},
            ))

            # Vulnerability enables lateral pivot or crown-jewel compromise on high/critical assets
            for bs in business_services or []:
                if asset_obj.business_service_id == bs.id or asset_obj.criticality in (AssetCriticality.HIGH, AssetCriticality.CRITICAL):
                    bs_node_id = f"SERVICE_{bs.id}"
                    if bs_node_id in graph.nodes:
                        graph.add_edge(GraphEdge(
                            source_id=vuln_node_id,
                            destination_id=bs_node_id,
                            edge_type=AttackPathEdgeType.ACCESSES,
                            probability=0.85 if sev in ("CRITICAL", "HIGH") else 0.50,
                            confidence=max(0.2, min(1.0, val_conf)),
                            evidence={"impact": "Vulnerability enables direct service compromise"},
                        ))

        # 4. Network lateral movement edges
        for rel in network_relationships or []:
            src_id = f"ASSET_{rel.source_asset_id}"
            dst_id = f"ASSET_{rel.destination_asset_id}"
            if src_id in graph.nodes and dst_id in graph.nodes:
                is_blocked = False
                blocking_reason = None
                for ctrl in security_controls or []:
                    if ctrl.get("source_asset_id") == rel.source_asset_id and ctrl.get("dest_asset_id") == rel.destination_asset_id:
                        if ctrl.get("blocks_traffic", False):
                            is_blocked = True
                            blocking_reason = ctrl.get("description", "Network segmentation / firewall control")
                            break
                graph.add_edge(GraphEdge(
                    source_id=src_id,
                    destination_id=dst_id,
                    edge_type=AttackPathEdgeType.LATERAL_MOVEMENT,
                    probability=0.9 if rel.verified else 0.6,
                    confidence=rel.confidence,
                    is_blocked=is_blocked,
                    blocking_reason=blocking_reason,
                    evidence=rel.evidence or {"protocol": rel.protocol, "port": rel.port},
                ))

        # 5. Business Service crown-jewel nodes
        for bs in business_services or []:
            bs_node_id = f"SERVICE_{bs.id}"
            if bs_node_id not in graph.nodes:
                graph.add_node(GraphNode(
                    node_id=bs_node_id,
                    node_type=AttackPathNodeType.BUSINESS_SERVICE,
                    label=bs.name,
                    service_id=bs.id,
                    criticality=bs.criticality,
                    risk_score=100.0 if bs.criticality == AssetCriticality.CRITICAL else 80.0,
                    metadata={
                        "revenue_dependency": bs.revenue_dependency,
                        "daily_transactions": bs.daily_transaction_count,
                    },
                ))
            for asset in assets:
                if asset.business_service_id == bs.id:
                    graph.add_edge(GraphEdge(
                        source_id=f"ASSET_{asset.id}",
                        destination_id=bs_node_id,
                        edge_type=AttackPathEdgeType.ACCESSES,
                        probability=1.0,
                        confidence=0.95,
                        evidence={"source": "Service Dependency Mapping"},
                    ))

        # Re-link any VULN nodes created before business service nodes
        if business_services:
            for n_id, node in list(graph.nodes.items()):
                if node.node_type == AttackPathNodeType.VULNERABILITY and node.asset_id:
                    asset_obj = asset_map.get(node.asset_id)
                    if not asset_obj:
                        continue
                    for bs in business_services:
                        bs_node_id = f"SERVICE_{bs.id}"
                        already = any(e.destination_id == bs_node_id for e in graph.adjacency.get(n_id, []))
                        if not already and (asset_obj.business_service_id == bs.id or asset_obj.criticality in (AssetCriticality.HIGH, AssetCriticality.CRITICAL)):
                            sev = str(node.metadata.get("severity", "MEDIUM")).upper()
                            conf = float(node.metadata.get("validation_confidence", 0.8) if "validation_confidence" in node.metadata else 0.8)
                            graph.add_edge(GraphEdge(
                                source_id=n_id,
                                destination_id=bs_node_id,
                                edge_type=AttackPathEdgeType.ACCESSES,
                                probability=0.85 if sev in ("CRITICAL", "HIGH") else 0.50,
                                confidence=max(0.2, min(1.0, conf)),
                                evidence={"impact": "Vulnerability compromises business service"},
                            ))

        return graph


@dataclass
class DiscoveredPath:
    node_ids: List[str]
    nodes: List[GraphNode]
    edges: List[GraphEdge]
    path_score: float
    likelihood: float
    impact: float
    confidence: float
    path_length: int
    status: AttackPathStatus
    is_blocked: bool = False
    blocking_control: Optional[str] = None
    target_node_id: str = ""
    target_asset_id: Optional[str] = None


@dataclass
class ChokepointFinding:
    asset_id: Optional[str]
    node_id: str
    node_label: str
    node_type: str
    affected_paths_count: int
    critical_paths_count: int
    risk_reduction_potential: float


class PathScoringEngine:
    """Discovers attack paths, computes compounded likelihoods, and ranks chokepoints."""

    @classmethod
    def discover_paths(
        cls,
        graph: AttackGraph,
        max_path_length: int = 8,
        max_paths: int = 100,
        target_asset_id: Optional[str] = None,
    ) -> List[DiscoveredPath]:
        discovered: List[DiscoveredPath] = []

        target_nodes: Set[str] = set()
        if target_asset_id and f"ASSET_{target_asset_id}" in graph.nodes:
            target_nodes.add(f"ASSET_{target_asset_id}")
        else:
            target_nodes = set(graph.targets)
            if not target_nodes:
                for n_id, node in graph.nodes.items():
                    if node.node_type in (
                        AttackPathNodeType.ASSET,
                        AttackPathNodeType.BUSINESS_SERVICE,
                        AttackPathNodeType.VULNERABILITY,
                    ):
                        target_nodes.add(n_id)

        entry_points = graph.entry_points or ["INTERNET"]
        for entry_id in entry_points:
            if entry_id not in graph.nodes:
                continue
            cls._dfs_paths(
                graph=graph,
                current_node_id=entry_id,
                target_nodes=target_nodes,
                current_path_nodes=[entry_id],
                current_path_edges=[],
                visited_nodes={entry_id},
                max_length=max_path_length,
                max_paths=max_paths,
                discovered=discovered,
            )
            if len(discovered) >= max_paths:
                break

        discovered.sort(key=lambda p: (not p.is_blocked, p.path_score), reverse=True)
        return discovered[:max_paths]

    @classmethod
    def _dfs_paths(
        cls,
        graph: AttackGraph,
        current_node_id: str,
        target_nodes: Set[str],
        current_path_nodes: List[str],
        current_path_edges: List[GraphEdge],
        visited_nodes: Set[str],
        max_length: int,
        max_paths: int,
        discovered: List[DiscoveredPath],
    ) -> None:
        if len(discovered) >= max_paths:
            return

        if current_node_id in target_nodes and len(current_path_nodes) > 1:
            discovered.append(cls._evaluate_path(graph, current_path_nodes, current_path_edges))

        if len(current_path_nodes) >= max_length:
            return

        for edge in graph.adjacency.get(current_node_id, []):
            next_node_id = edge.destination_id
            if next_node_id not in visited_nodes:
                visited_nodes.add(next_node_id)
                current_path_nodes.append(next_node_id)
                current_path_edges.append(edge)
                cls._dfs_paths(
                    graph, next_node_id, target_nodes,
                    current_path_nodes, current_path_edges, visited_nodes,
                    max_length, max_paths, discovered,
                )
                current_path_edges.pop()
                current_path_nodes.pop()
                visited_nodes.remove(next_node_id)

    @classmethod
    def _evaluate_path(
        cls,
        graph: AttackGraph,
        node_ids: List[str],
        edges: List[GraphEdge],
    ) -> DiscoveredPath:
        nodes = [graph.nodes[n_id] for n_id in node_ids if n_id in graph.nodes]
        target_node = nodes[-1] if nodes else None

        likelihood = 1.0
        confidence = 1.0
        is_blocked = False
        blocking_control = None

        for edge in edges:
            likelihood *= max(0.05, min(1.0, edge.probability))
            confidence *= max(0.1, min(1.0, edge.confidence))
            if edge.is_blocked and not is_blocked:
                is_blocked = True
                blocking_control = edge.blocking_reason or "Security Control Blocked"

        impact = 50.0
        target_asset_id = None
        if target_node:
            target_asset_id = target_node.asset_id
            crit_impact = {
                AssetCriticality.CRITICAL: 100.0,
                AssetCriticality.HIGH: 80.0,
                AssetCriticality.MEDIUM: 55.0,
                AssetCriticality.LOW: 30.0,
            }
            impact = crit_impact.get(target_node.criticality, 70.0 if target_node.node_type == AttackPathNodeType.BUSINESS_SERVICE else 50.0)

        if is_blocked:
            path_score = 0.0
            status = AttackPathStatus.BLOCKED
        else:
            raw_score = likelihood * impact * (0.7 + 0.3 * confidence)
            path_score = round(max(0.0, min(100.0, raw_score)), 1)
            status = AttackPathStatus.HIGH_CONFIDENCE if (confidence >= 0.75 and likelihood >= 0.4) else AttackPathStatus.POSSIBLE

        return DiscoveredPath(
            node_ids=list(node_ids),
            nodes=nodes,
            edges=list(edges),
            path_score=path_score,
            likelihood=round(likelihood, 3),
            impact=round(impact, 1),
            confidence=round(confidence, 3),
            path_length=len(node_ids),
            status=status,
            is_blocked=is_blocked,
            blocking_control=blocking_control,
            target_node_id=target_node.node_id if target_node else "",
            target_asset_id=target_asset_id,
        )

    @classmethod
    def identify_chokepoints(cls, paths: List[DiscoveredPath]) -> List[ChokepointFinding]:
        if not paths:
            return []

        total_score_sum = sum(p.path_score for p in paths if not p.is_blocked) or 1.0
        node_stats: Dict[str, Dict[str, Any]] = {}

        for path in paths:
            if path.is_blocked:
                continue
            intermediates = path.nodes[1:-1] if len(path.nodes) > 2 else path.nodes
            is_critical = path.path_score >= 60.0
            for node in intermediates:
                n_id = node.node_id
                if n_id not in node_stats:
                    node_stats[n_id] = {
                        "node": node,
                        "affected_paths": 0,
                        "critical_paths": 0,
                        "disrupted_score": 0.0,
                    }
                node_stats[n_id]["affected_paths"] += 1
                if is_critical:
                    node_stats[n_id]["critical_paths"] += 1
                node_stats[n_id]["disrupted_score"] += path.path_score

        chokepoints: List[ChokepointFinding] = []
        for n_id, stats in node_stats.items():
            node: GraphNode = stats["node"]
            potential = min(1.0, round(stats["disrupted_score"] / total_score_sum, 3))
            chokepoints.append(ChokepointFinding(
                asset_id=node.asset_id,
                node_id=n_id,
                node_label=node.label,
                node_type=node.node_type.value,
                affected_paths_count=stats["affected_paths"],
                critical_paths_count=stats["critical_paths"],
                risk_reduction_potential=potential,
            ))

        chokepoints.sort(key=lambda c: (c.critical_paths_count, c.affected_paths_count, c.risk_reduction_potential), reverse=True)
        return chokepoints


class ThreatScenarioEngine:
    """Synthesizes contextual threat scenarios from discovered attack paths and standard adversary templates."""

    STANDARD_TEMPLATES = [
        {
            "name": "Ransomware Deployment & Business Interruption",
            "description": "Adversary gains initial access via exposed service, pivots laterally, and executes operational disruption.",
            "attacker_profile": AttackerProfile.RANSOMWARE_GROUP.value,
            "objective": "Data Encryption & Extortion",
            "techniques": ["T1190", "T1068", "T1021", "T1486"],
            "default_probability": 0.65,
            "default_confidence": 0.85,
        },
        {
            "name": "Confidential Customer Data Exfiltration",
            "description": "External threat actor exploits application flaw to reach backend databases and extract sensitive PII.",
            "attacker_profile": AttackerProfile.EXTERNAL_ATTACKER.value,
            "objective": "Sensitive Data Exfiltration",
            "techniques": ["T1190", "T1005", "T1048"],
            "default_probability": 0.70,
            "default_confidence": 0.90,
        },
        {
            "name": "Compromised Account Privilege Escalation",
            "description": "Actor leverages configuration gaps and service vulnerabilities to obtain administrative control.",
            "attacker_profile": AttackerProfile.INSIDER.value,
            "objective": "Administrative Control & Critical Asset Access",
            "techniques": ["T1078", "T1068"],
            "default_probability": 0.45,
            "default_confidence": 0.80,
        },
    ]

    @classmethod
    def generate_from_attack_path(
        cls,
        path: DiscoveredPath,
        expected_loss: float = 0.0,
        p50_loss: float = 0.0,
        p90_loss: float = 0.0,
    ) -> Dict[str, Any]:
        target_name = path.nodes[-1].label if path.nodes else "Target Asset"
        entry_name = path.nodes[0].label if path.nodes else "External Perimeter"

        techniques = ["T1190"]
        if path.path_length > 2:
            techniques.append("T1021")
        if any("VULN_" in n_id for n_id in path.node_ids):
            techniques.append("T1068")
        for n in path.nodes:
            for t in n.metadata.get("mitre_techniques") or []:
                if t not in techniques:
                    techniques.append(t)

        return {
            "id": f"scen-{abs(hash(tuple(path.node_ids))) % 1000000:06d}",
            "name": f"Multi-Hop Intrusion to {target_name}",
            "description": (
                f"Adversary enters via {entry_name}, traverses {path.path_length} nodes, "
                f"and threatens {target_name}."
            ),
            "attacker_profile": AttackerProfile.EXTERNAL_ATTACKER.value,
            "objective": f"Compromise {target_name}",
            "entry_point": entry_name,
            "target_asset_id": path.target_asset_id,
            "target_asset_name": target_name,
            "probability": path.likelihood,
            "confidence": path.confidence,
            "risk_score": path.path_score,
            "expected_loss": round(expected_loss * (path.path_score / 100.0), 2),
            "p50_loss": round(p50_loss * (path.path_score / 100.0), 2),
            "p90_loss": round(p90_loss * (path.path_score / 100.0), 2),
            "techniques": techniques,
            "status": "BLOCKED" if path.is_blocked else "ACTIVE",
            "path_length": path.path_length,
            "is_blocked": path.is_blocked,
        }
