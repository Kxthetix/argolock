"""
Remediation Priority, Risk Reduction Simulation, and 0/1 Knapsack Investment Optimization Engines
(Adapted from AI-Risk Analyzer for ArgoLock).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from app.models.risk_analyzer_models import (
    AssetCriticality,
    ExploitAvailability,
    OptimizationAlgorithm,
    RemediationPriorityLevel,
    RemediationType,
)


@dataclass
class RemediationWeightConfig:
    risk_weight: float = 0.30
    financial_weight: float = 0.20
    attack_path_weight: float = 0.15
    criticality_weight: float = 0.10
    exploitability_weight: float = 0.10
    known_exploited_weight: float = 0.10
    validation_weight: float = 0.05


@dataclass
class FindingContext:
    risk_score: float = 0.0
    expected_loss: float = 0.0
    p90_loss: float = 0.0
    max_portfolio_loss: float = 1000000.0
    attack_path_count: int = 0
    max_attack_path_score: float = 0.0
    is_chokepoint: bool = False
    chokepoint_reduction_potential: float = 0.0
    criticality: AssetCriticality = AssetCriticality.MEDIUM
    exploit_available: ExploitAvailability = ExploitAvailability.UNKNOWN
    known_exploited: bool = False
    validation_confidence: float = 0.8
    is_internet_exposed: bool = False
    estimated_cost: float = 0.0
    currency: str = "USD"


@dataclass
class PriorityResult:
    priority_score: float
    priority_level: RemediationPriorityLevel
    justifications: List[str]
    factor_breakdown: Dict[str, float]


class RemediationPriorityEngine:
    """Computes multi-factor contextual remediation priority and structured explanations."""

    @classmethod
    def calculate_priority(
        cls,
        context: FindingContext,
        config: Optional[RemediationWeightConfig] = None,
    ) -> PriorityResult:
        if config is None:
            config = RemediationWeightConfig()

        norm_risk = max(0.0, min(100.0, context.risk_score))
        ref_loss = max(50000.0, context.max_portfolio_loss)
        fin_metric = max(context.expected_loss, context.p90_loss * 0.7)
        norm_financial = min(100.0, (fin_metric / ref_loss) * 100.0)

        path_density = min(50.0, context.attack_path_count * 10.0)
        path_severity = context.max_attack_path_score * 0.3
        choke_bonus = (context.chokepoint_reduction_potential * 100.0) * 0.2 if context.is_chokepoint else 0.0
        norm_path = min(100.0, path_density + path_severity + choke_bonus)

        crit_map = {
            AssetCriticality.LOW: 25.0,
            AssetCriticality.MEDIUM: 50.0,
            AssetCriticality.HIGH: 75.0,
            AssetCriticality.CRITICAL: 100.0,
        }
        norm_criticality = crit_map.get(context.criticality, 50.0)

        exploit_map = {
            ExploitAvailability.NO: 25.0,
            ExploitAvailability.UNKNOWN: 50.0,
            ExploitAvailability.YES: 100.0,
        }
        norm_exploit = exploit_map.get(context.exploit_available, 50.0)
        norm_kev = 100.0 if context.known_exploited else 0.0
        norm_validation = max(0.0, min(100.0, context.validation_confidence * 100.0))

        weighted_score = (
            (norm_risk * config.risk_weight)
            + (norm_financial * config.financial_weight)
            + (norm_path * config.attack_path_weight)
            + (norm_criticality * config.criticality_weight)
            + (norm_exploit * config.exploitability_weight)
            + (norm_kev * config.known_exploited_weight)
            + (norm_validation * config.validation_weight)
        )

        if context.estimated_cost > 0 and context.expected_loss > (context.estimated_cost * 5):
            weighted_score = min(100.0, weighted_score + 5.0)

        priority_score = round(max(0.0, min(100.0, weighted_score)), 1)
        if priority_score >= 80.0:
            priority_level = RemediationPriorityLevel.CRITICAL
        elif priority_score >= 60.0:
            priority_level = RemediationPriorityLevel.HIGH
        elif priority_score >= 40.0:
            priority_level = RemediationPriorityLevel.MEDIUM
        else:
            priority_level = RemediationPriorityLevel.LOW

        justifications: List[str] = []
        if context.criticality in (AssetCriticality.HIGH, AssetCriticality.CRITICAL):
            justifications.append(f"Finding impacts a {context.criticality.value} criticality asset.")
        if context.is_internet_exposed:
            justifications.append("Affected asset is directly internet-exposed.")
        if context.known_exploited:
            justifications.append("Vulnerability matches Known Exploited Vulnerabilities (KEV) criteria.")
        if context.attack_path_count > 0:
            justifications.append(f"Appears on {context.attack_path_count} attack path(s) (max path score {context.max_attack_path_score:.1f}).")
        if context.is_chokepoint:
            justifications.append(f"Chokepoint node with {context.chokepoint_reduction_potential * 100:.0f}% path disruption leverage.")
        if context.expected_loss > 0:
            justifications.append(f"Modeled expected exposure: {context.currency} {context.expected_loss:,.0f}.")

        return PriorityResult(
            priority_score=priority_score,
            priority_level=priority_level,
            justifications=justifications,
            factor_breakdown={
                "cyber_risk": round(norm_risk, 1),
                "financial_exposure": round(norm_financial, 1),
                "attack_path_importance": round(norm_path, 1),
                "asset_criticality": round(norm_criticality, 1),
                "exploitability": round(norm_exploit, 1),
                "known_exploitation": round(norm_kev, 1),
                "validation_confidence": round(norm_validation, 1),
            },
        )


@dataclass
class RiskReductionResult:
    initial_risk: float
    residual_risk: float
    risk_reduction: float
    expected_loss_before: float
    expected_loss_after: float
    expected_loss_reduction: float
    roi: float
    risk_reduction_per_unit_cost: float
    attack_paths_reduced: int
    tco: float


class RiskReductionEngine:
    """Simulates pre- and post-remediation risk and financial impact deltas."""

    TYPE_EFFICIENCY = {
        RemediationType.PATCH: 0.95,
        RemediationType.UPGRADE: 0.90,
        RemediationType.ASSET_RETIREMENT: 1.00,
        RemediationType.CONFIGURATION_CHANGE: 0.80,
        RemediationType.NETWORK_SEGMENTATION: 0.75,
        RemediationType.ACCESS_CONTROL: 0.70,
        RemediationType.MFA: 0.85,
        RemediationType.WAF_RULE: 0.65,
        RemediationType.FIREWALL_RULE: 0.75,
        RemediationType.VIRTUAL_PATCH: 0.70,
        RemediationType.COMPENSATING_CONTROL: 0.60,
    }

    @classmethod
    def simulate_reduction(
        cls,
        initial_risk: float,
        expected_loss: float,
        remediation_type: RemediationType = RemediationType.PATCH,
        control_effectiveness: float = 0.85,
        implementation_cost: float = 10000.0,
        annual_operating_cost: float = 0.0,
        horizon_years: int = 1,
        attack_paths_count: int = 1,
    ) -> RiskReductionResult:
        type_eff = cls.TYPE_EFFICIENCY.get(remediation_type, 0.75)
        eff_fraction = min(1.0, type_eff * (control_effectiveness or 0.85))

        risk_drop = initial_risk * eff_fraction
        residual_risk = max(0.0, round(initial_risk - risk_drop, 1))
        risk_reduction = round(initial_risk - residual_risk, 1)

        loss_drop = expected_loss * eff_fraction
        expected_loss_after = max(0.0, round(expected_loss - loss_drop, 2))
        expected_loss_reduction = round(expected_loss - expected_loss_after, 2)

        tco = implementation_cost + (annual_operating_cost * horizon_years)
        cost_metric = max(100.0, tco if tco > 0 else implementation_cost)
        roi = round(((expected_loss_reduction - cost_metric) / cost_metric) * 100.0, 1)
        rrpu = round(expected_loss_reduction / cost_metric, 2)
        paths_reduced = max(1, int(attack_paths_count * eff_fraction)) if attack_paths_count > 0 else 0

        return RiskReductionResult(
            initial_risk=round(initial_risk, 1),
            residual_risk=residual_risk,
            risk_reduction=risk_reduction,
            expected_loss_before=round(expected_loss, 2),
            expected_loss_after=expected_loss_after,
            expected_loss_reduction=expected_loss_reduction,
            roi=roi,
            risk_reduction_per_unit_cost=rrpu,
            attack_paths_reduced=paths_reduced,
            tco=round(tco, 2),
        )


@dataclass
class CandidateAction:
    action_id: str
    title: str
    action_type: str
    remediation_type: Optional[RemediationType] = None
    cost: float = 0.0
    annual_cost: float = 0.0
    expected_loss_reduction: float = 0.0
    risk_reduction: float = 0.0
    priority_score: float = 0.0
    asset_id: Optional[str] = None
    depends_on_id: Optional[str] = None
    attack_paths_reduced: int = 0
    justifications: List[str] = field(default_factory=list)


@dataclass
class OptimizationOutput:
    selected_actions: List[Dict[str, Any]]
    total_cost: float
    expected_loss_before: float
    expected_loss_after: float
    expected_loss_reduction: float
    roi: float
    risk_reduction_per_unit_cost: float
    critical_paths_reduced: int
    algorithm: OptimizationAlgorithm


@dataclass
class StrategyAlternative:
    strategy_name: str
    strategy_key: str
    description: str
    total_cost: float
    expected_loss_reduction: float
    roi: float
    actions_count: int
    selected_actions: List[Dict[str, Any]]


@dataclass
class BudgetCurvePoint:
    budget: float
    total_cost: float
    expected_loss_reduction: float
    roi: float
    actions_count: int
    marginal_gain_per_unit: float = 0.0


class InvestmentOptimizer:
    """0/1 Knapsack & Greedy Portfolio Optimizer with Strategy Alternatives and Diminishing Returns Curve."""

    @classmethod
    def optimize(
        cls,
        candidates: List[CandidateAction],
        budget: float,
        current_expected_loss: float,
        algorithm: OptimizationAlgorithm = OptimizationAlgorithm.KNAPSACK,
    ) -> OptimizationOutput:
        if not candidates or budget <= 0:
            return OptimizationOutput(
                selected_actions=[],
                total_cost=0.0,
                expected_loss_before=round(current_expected_loss, 2),
                expected_loss_after=round(current_expected_loss, 2),
                expected_loss_reduction=0.0,
                roi=0.0,
                risk_reduction_per_unit_cost=0.0,
                critical_paths_reduced=0,
                algorithm=algorithm,
            )

        selected = (
            cls._solve_knapsack(candidates, budget)
            if algorithm == OptimizationAlgorithm.KNAPSACK
            else cls._solve_greedy(candidates, budget)
        )

        total_cost = sum(a.cost for a in selected)
        asset_counts: Dict[str, int] = {}
        loss_reduction = 0.0
        for a in selected:
            if a.asset_id:
                cnt = asset_counts.get(a.asset_id, 0)
                overlap_mult = 1.0 / (1.0 + 0.25 * cnt)
                asset_counts[a.asset_id] = cnt + 1
                loss_reduction += a.expected_loss_reduction * overlap_mult
            else:
                loss_reduction += a.expected_loss_reduction

        loss_reduction = min(current_expected_loss, round(loss_reduction, 2))
        expected_loss_after = max(0.0, round(current_expected_loss - loss_reduction, 2))
        cost_metric = max(1.0, total_cost)
        roi = round(((loss_reduction - cost_metric) / cost_metric) * 100.0, 1) if total_cost > 0 else 0.0
        rrpu = round(loss_reduction / cost_metric, 2) if total_cost > 0 else 0.0
        total_paths_red = sum(a.attack_paths_reduced for a in selected)

        actions_dicts = [
            {
                "action_id": a.action_id,
                "title": a.title,
                "action_type": a.action_type,
                "remediation_type": a.remediation_type.value if a.remediation_type else "PATCH",
                "cost": round(a.cost, 2),
                "expected_loss_reduction": round(a.expected_loss_reduction, 2),
                "risk_reduction": round(a.risk_reduction, 1),
                "roi": round(((a.expected_loss_reduction - max(1.0, a.cost)) / max(1.0, a.cost)) * 100.0, 1) if a.cost > 0 else 0.0,
                "priority_score": a.priority_score,
                "attack_paths_reduced": a.attack_paths_reduced,
                "justifications": a.justifications,
            }
            for a in selected
        ]

        return OptimizationOutput(
            selected_actions=actions_dicts,
            total_cost=round(total_cost, 2),
            expected_loss_before=round(current_expected_loss, 2),
            expected_loss_after=expected_loss_after,
            expected_loss_reduction=loss_reduction,
            roi=roi,
            risk_reduction_per_unit_cost=rrpu,
            critical_paths_reduced=total_paths_red,
            algorithm=algorithm,
        )

    @classmethod
    def _solve_greedy(cls, candidates: List[CandidateAction], budget: float) -> List[CandidateAction]:
        def _density(a: CandidateAction) -> float:
            c = max(100.0, a.cost)
            return (a.expected_loss_reduction / c) * 100.0 + a.priority_score

        sorted_cands = sorted(candidates, key=_density, reverse=True)
        selected: List[CandidateAction] = []
        selected_ids: Set[str] = set()
        rem_budget = budget

        for a in sorted_cands:
            if a.depends_on_id and a.depends_on_id not in selected_ids:
                prereq = next((c for c in candidates if c.action_id == a.depends_on_id), None)
                if prereq and (prereq.cost + a.cost) <= rem_budget:
                    selected.append(prereq)
                    selected_ids.add(prereq.action_id)
                    rem_budget -= prereq.cost
                else:
                    continue
            if a.cost <= rem_budget and a.action_id not in selected_ids:
                selected.append(a)
                selected_ids.add(a.action_id)
                rem_budget -= a.cost
        return selected

    @classmethod
    def _solve_knapsack(cls, candidates: List[CandidateAction], budget: float) -> List[CandidateAction]:
        if not candidates or budget <= 0:
            return []
        min_nonzero_cost = min((c.cost for c in candidates if c.cost > 0), default=500.0)
        scale = max(1.0, min(min_nonzero_cost, budget / 1500.0))
        scaled_budget = min(2000, max(1, int(budget / scale)))

        dp = [0.0] * (scaled_budget + 1)
        item_sets: List[List[int]] = [[] for _ in range(scaled_budget + 1)]

        for idx, item in enumerate(candidates):
            w = max(1, int(item.cost / scale))
            if w > scaled_budget:
                continue
            v = item.expected_loss_reduction
            for j in range(scaled_budget, w - 1, -1):
                if dp[j - w] + v > dp[j]:
                    dp[j] = dp[j - w] + v
                    item_sets[j] = item_sets[j - w] + [idx]

        selected = [candidates[i] for i in item_sets[scaled_budget]]
        selected_ids = {a.action_id for a in selected}
        valid_selected = [a for a in selected if not (a.depends_on_id and a.depends_on_id not in selected_ids)]
        return valid_selected if valid_selected else cls._solve_greedy(candidates, budget)

    @classmethod
    def generate_alternatives(
        cls,
        candidates: List[CandidateAction],
        budget: float,
        current_expected_loss: float,
    ) -> List[StrategyAlternative]:
        strategies: List[StrategyAlternative] = []
        configs = [
            ("Lowest Cost (Quick Wins)", "LOWEST_COST", "High-efficiency quick wins utilizing 50% of budget.", budget * 0.50, OptimizationAlgorithm.GREEDY),
            ("Maximum Risk Reduction", "MAX_RISK_REDUCTION", "0/1 Knapsack optimization for maximum absolute loss reduction.", budget, OptimizationAlgorithm.KNAPSACK),
            ("Maximum ROI", "MAX_ROI", "Strictly prioritizes highest financial return per unit spent.", budget, OptimizationAlgorithm.GREEDY),
            ("Balanced Security Portfolio", "BALANCED", "Balances risk reduction while reserving 15% contingency buffer.", budget * 0.85, OptimizationAlgorithm.KNAPSACK),
        ]
        for name, key, desc, bgt, algo in configs:
            out = cls.optimize(candidates, bgt, current_expected_loss, algo)
            strategies.append(StrategyAlternative(
                strategy_name=name,
                strategy_key=key,
                description=desc,
                total_cost=out.total_cost,
                expected_loss_reduction=out.expected_loss_reduction,
                roi=out.roi,
                actions_count=len(out.selected_actions),
                selected_actions=out.selected_actions,
            ))
        return strategies

    @classmethod
    def generate_budget_curve(
        cls,
        candidates: List[CandidateAction],
        current_expected_loss: float,
        max_budget: float = 250000.0,
        steps: int = 8,
    ) -> Tuple[List[BudgetCurvePoint], Optional[float]]:
        if max_budget <= 0:
            max_budget = sum(c.cost for c in candidates) or 100000.0

        step_size = max_budget / max(1, steps)
        points: List[BudgetCurvePoint] = []
        prev_reduction = 0.0
        prev_cost = 0.0
        inflection_point: Optional[float] = None

        for i in range(1, steps + 1):
            curr_budget = round(i * step_size, 2)
            res = cls.optimize(candidates, curr_budget, current_expected_loss, OptimizationAlgorithm.KNAPSACK)
            delta_cost = res.total_cost - prev_cost
            delta_gain = res.expected_loss_reduction - prev_reduction
            marginal = (delta_gain / delta_cost) if delta_cost > 0 else 0.0

            if inflection_point is None and i > 2 and marginal < 1.5 and res.expected_loss_reduction > (current_expected_loss * 0.6):
                inflection_point = curr_budget

            points.append(BudgetCurvePoint(
                budget=curr_budget,
                total_cost=res.total_cost,
                expected_loss_reduction=res.expected_loss_reduction,
                roi=res.roi,
                actions_count=len(res.selected_actions),
                marginal_gain_per_unit=round(marginal, 2),
            ))
            prev_reduction = res.expected_loss_reduction
            prev_cost = res.total_cost

        return points, inflection_point
