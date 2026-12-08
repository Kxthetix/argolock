"""
Financial Impact, Monte Carlo Simulation, and Annualized Loss Expectancy (ALE) Engines
(Adapted from AI-Risk Analyzer for ArgoLock).
Includes:
- DistributionEngine (Triangular, Uniform, Normal, Lognormal, Bernoulli, Fixed)
- DowntimeEngine
- RevenueLossEngine
- FinancialImpactEngine (11 probabilistic loss factors)
- MonteCarloEngine (1,000 - 50,000 runs, P10-P95, 15-bin histogram)
- AnnualizedLossEngine (ALE = Annual Probability * Expected Single Loss)
"""
from __future__ import annotations

from dataclasses import dataclass, field
import math
import random
from typing import Any, Dict, List, Optional

from app.models.risk_analyzer_models import (
    AssetCriticality,
    AssetEnvironment,
    BusinessService,
    DataClassification,
    FinancialProfile,
    RiskAsset,
)


class DistributionEngine:
    """Provides pure-Python numerical sampling across supported probability distributions."""

    @staticmethod
    def sample_triangular(min_val: float, mode_val: float, max_val: float) -> float:
        min_v = max(0.0, float(min_val))
        max_v = max(min_v, float(max_val))
        mode_v = max(min_v, min(max_v, float(mode_val)))
        if min_v == max_v:
            return min_v
        return random.triangular(min_v, max_v, mode_v)

    @staticmethod
    def sample_uniform(min_val: float, max_val: float) -> float:
        min_v = max(0.0, float(min_val))
        max_v = max(min_v, float(max_val))
        if min_v == max_v:
            return min_v
        return random.uniform(min_v, max_v)

    @staticmethod
    def sample_normal(
        mean_val: float,
        std_dev: float,
        min_bound: Optional[float] = 0.0,
        max_bound: Optional[float] = None,
    ) -> float:
        mu = max(0.0, float(mean_val))
        sigma = max(0.0, float(std_dev))
        val = random.gauss(mu, sigma) if sigma > 0 else mu
        if min_bound is not None:
            val = max(float(min_bound), val)
        if max_bound is not None:
            val = min(float(max_bound), val)
        return val

    @staticmethod
    def sample_lognormal(
        mu: float,
        sigma: float,
        min_bound: Optional[float] = 0.0,
        max_bound: Optional[float] = None,
    ) -> float:
        s = max(0.0, float(sigma))
        val = random.lognormvariate(float(mu), s) if s > 0 else math.exp(float(mu))
        if min_bound is not None:
            val = max(float(min_bound), val)
        if max_bound is not None:
            val = min(float(max_bound), val)
        return val

    @staticmethod
    def sample_bernoulli(probability: float) -> int:
        p = max(0.0, min(1.0, float(probability)))
        return 1 if random.random() < p else 0

    @staticmethod
    def sample_fixed(value: float) -> float:
        return max(0.0, float(value))

    @classmethod
    def sample_factor(
        cls,
        distribution_type: str,
        minimum: float,
        most_likely: float,
        maximum: float,
        probability: float = 1.0,
    ) -> float:
        prob = max(0.0, min(1.0, float(probability)))
        if prob < 1.0 and random.random() >= prob:
            return 0.0

        dtype = distribution_type.upper()
        if dtype == "TRIANGULAR":
            return cls.sample_triangular(minimum, most_likely, maximum)
        if dtype == "UNIFORM":
            return cls.sample_uniform(minimum, maximum)
        if dtype == "NORMAL":
            std = (maximum - minimum) / 6.0 if maximum > minimum else 0.0
            return cls.sample_normal(most_likely, std, min_bound=minimum, max_bound=maximum)
        if dtype == "LOGNORMAL":
            log_mean = math.log(max(1.0, most_likely))
            return cls.sample_lognormal(log_mean, 0.5, min_bound=minimum, max_bound=maximum)
        if dtype == "BERNOULLI":
            return cls.sample_fixed(most_likely) if cls.sample_bernoulli(prob) else 0.0
        if dtype == "FIXED":
            return cls.sample_fixed(most_likely)
        return cls.sample_triangular(minimum, most_likely, maximum)


@dataclass
class DowntimeParameters:
    minimum_hours: float
    most_likely_hours: float
    maximum_hours: float
    explanation: str


class DowntimeEngine:
    """Calculates probable downtime duration distributions for an affected asset."""

    BASE_DOWNTIME = {
        AssetCriticality.LOW: (0.5, 2.0, 6.0),
        AssetCriticality.MEDIUM: (1.0, 4.0, 12.0),
        AssetCriticality.HIGH: (2.0, 8.0, 24.0),
        AssetCriticality.CRITICAL: (4.0, 16.0, 48.0),
    }

    ENV_MULTIPLIERS = {
        AssetEnvironment.PRODUCTION: 1.25,
        AssetEnvironment.DISASTER_RECOVERY: 1.0,
        AssetEnvironment.STAGING: 0.8,
        AssetEnvironment.TESTING: 0.5,
        AssetEnvironment.DEVELOPMENT: 0.3,
        AssetEnvironment.OTHER: 1.0,
    }

    @classmethod
    def evaluate(
        cls,
        asset: RiskAsset,
        custom_min: Optional[float] = None,
        custom_mode: Optional[float] = None,
        custom_max: Optional[float] = None,
    ) -> DowntimeParameters:
        if custom_min is not None and custom_mode is not None and custom_max is not None:
            return DowntimeParameters(
                minimum_hours=max(0.0, float(custom_min)),
                most_likely_hours=max(float(custom_min), float(custom_mode)),
                maximum_hours=max(float(custom_mode), float(custom_max)),
                explanation="Downtime parameters explicitly provided by operator.",
            )

        crit = asset.criticality or AssetCriticality.MEDIUM
        min_h, mode_h, max_h = cls.BASE_DOWNTIME.get(crit, (1.0, 4.0, 12.0))
        env = asset.environment or AssetEnvironment.PRODUCTION
        env_mult = cls.ENV_MULTIPLIERS.get(env, 1.0)
        min_h *= env_mult
        mode_h *= env_mult
        max_h *= env_mult

        if asset.internet_exposed:
            mode_h *= 1.2
            max_h *= 1.25

        return DowntimeParameters(
            minimum_hours=round(max(0.25, min_h), 2),
            most_likely_hours=round(max(min_h, mode_h), 2),
            maximum_hours=round(max(mode_h, max_h), 2),
            explanation=f"Downtime derived from {crit.value} criticality in {env.value} (internet_exposed={asset.internet_exposed}).",
        )


@dataclass
class RevenueLossParameters:
    hourly_revenue: float
    dependency_factor: float
    minimum_loss: float
    most_likely_loss: float
    maximum_loss: float
    explanation: str


class RevenueLossEngine:
    """Computes revenue interruption loss = Hourly Revenue * Downtime Hours * Dependency Factor."""

    @classmethod
    def evaluate(
        cls,
        financial_profile: FinancialProfile,
        asset: RiskAsset,
        downtime: DowntimeParameters,
        business_service: Optional[BusinessService] = None,
    ) -> RevenueLossParameters:
        hourly_rev = float(financial_profile.hourly_revenue or 0.0)
        if hourly_rev <= 0.0:
            annual = float(financial_profile.annual_revenue or 0.0)
            days = max(1, financial_profile.operating_days_per_year or 250)
            hours = max(1, financial_profile.hours_per_day or 8)
            hourly_rev = annual / (days * hours)

        dep_factor = float(asset.financial_dependency_factor or 1.0)
        if business_service and business_service.revenue_dependency is not None:
            dep_factor = float(business_service.revenue_dependency)
        dep_factor = max(0.0, min(1.0, dep_factor))

        return RevenueLossParameters(
            hourly_revenue=round(hourly_rev, 2),
            dependency_factor=dep_factor,
            minimum_loss=round(hourly_rev * downtime.minimum_hours * dep_factor, 2),
            most_likely_loss=round(hourly_rev * downtime.most_likely_hours * dep_factor, 2),
            maximum_loss=round(hourly_rev * downtime.maximum_hours * dep_factor, 2),
            explanation=(
                f"Revenue loss derived from {financial_profile.currency} {hourly_rev:,.2f}/hr, "
                f"{dep_factor * 100:.0f}% dependency, {downtime.most_likely_hours}h downtime."
            ),
        )


@dataclass
class FactorDefinition:
    factor_type: str
    distribution_type: str
    minimum: float
    most_likely: float
    maximum: float
    probability: float = 1.0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FinancialFactorSet:
    factors: List[FactorDefinition]
    downtime: DowntimeParameters
    revenue_loss: RevenueLossParameters
    currency: str


class FinancialImpactEngine:
    """Decomposes potential cyber incidents into 11 probabilistic loss factors."""

    @classmethod
    def generate_factors(
        cls,
        financial_profile: FinancialProfile,
        asset: RiskAsset,
        risk_score: Optional[float] = None,
        business_service: Optional[BusinessService] = None,
        overrides: Optional[Dict[str, Any]] = None,
    ) -> FinancialFactorSet:
        ov = overrides or {}
        currency = financial_profile.currency or "USD"

        custom_dt = ov.get("downtime") or {}
        downtime = DowntimeEngine.evaluate(
            asset=asset,
            custom_min=custom_dt.get("minimum"),
            custom_mode=custom_dt.get("most_likely"),
            custom_max=custom_dt.get("maximum"),
        )
        revenue_loss = RevenueLossEngine.evaluate(
            financial_profile=financial_profile,
            asset=asset,
            downtime=downtime,
            business_service=business_service,
        )

        factor_list: List[FactorDefinition] = []

        # 1. DOWNTIME (hours - excluded from currency sum in Monte Carlo)
        factor_list.append(FactorDefinition(
            factor_type="DOWNTIME",
            distribution_type="TRIANGULAR",
            minimum=downtime.minimum_hours,
            most_likely=downtime.most_likely_hours,
            maximum=downtime.maximum_hours,
            probability=1.0,
            metadata={"unit": "hours", "explanation": downtime.explanation},
        ))

        # 2. REVENUE_LOSS
        factor_list.append(FactorDefinition(
            factor_type="REVENUE_LOSS",
            distribution_type="TRIANGULAR",
            minimum=revenue_loss.minimum_loss,
            most_likely=revenue_loss.most_likely_loss,
            maximum=revenue_loss.maximum_loss,
            probability=1.0,
            metadata={"unit": currency, "explanation": revenue_loss.explanation},
        ))

        # 3. INCIDENT_RESPONSE
        resp_rate = float(financial_profile.incident_response_hourly_cost or 250.0)
        factor_list.append(FactorDefinition(
            factor_type="INCIDENT_RESPONSE",
            distribution_type="TRIANGULAR",
            minimum=round(15.0 * resp_rate, 2),
            most_likely=round(40.0 * resp_rate, 2),
            maximum=round(100.0 * resp_rate, 2),
            probability=1.0,
            metadata={"unit": currency, "hourly_rate": resp_rate},
        ))

        # 4. FORENSICS
        factor_list.append(FactorDefinition(
            factor_type="FORENSICS",
            distribution_type="TRIANGULAR",
            minimum=round(10.0 * resp_rate, 2),
            most_likely=round(25.0 * resp_rate, 2),
            maximum=round(60.0 * resp_rate, 2),
            probability=1.0,
            metadata={"unit": currency, "hourly_rate": resp_rate},
        ))

        # 5. RECOVERY
        rec_rate = float(financial_profile.backup_recovery_hourly_cost or 180.0)
        crit_scale = {
            AssetCriticality.LOW: 1.0,
            AssetCriticality.MEDIUM: 2.0,
            AssetCriticality.HIGH: 4.0,
            AssetCriticality.CRITICAL: 8.0,
        }.get(asset.criticality, 2.0)
        min_rec = round(20.0 * rec_rate * crit_scale, 2)
        mode_rec = round(50.0 * rec_rate * crit_scale, 2)
        max_rec = round(120.0 * rec_rate * crit_scale, 2)
        factor_list.append(FactorDefinition(
            factor_type="RECOVERY",
            distribution_type="TRIANGULAR",
            minimum=min_rec,
            most_likely=mode_rec,
            maximum=max_rec,
            probability=1.0,
            metadata={"unit": currency, "hourly_rate": rec_rate},
        ))

        # 6. EMPLOYEE_PRODUCTIVITY
        emp_count = int(financial_profile.employee_count or 100)
        emp_rate = float(financial_profile.average_hourly_employee_cost or 55.0)
        affected_pct = 0.20 if asset.criticality == AssetCriticality.CRITICAL else 0.05
        affected_emps = max(1, int(emp_count * affected_pct))
        factor_list.append(FactorDefinition(
            factor_type="EMPLOYEE_PRODUCTIVITY",
            distribution_type="TRIANGULAR",
            minimum=round(affected_emps * downtime.minimum_hours * emp_rate * 0.5, 2),
            most_likely=round(affected_emps * downtime.most_likely_hours * emp_rate * 0.75, 2),
            maximum=round(affected_emps * downtime.maximum_hours * emp_rate * 1.0, 2),
            probability=1.0,
            metadata={"unit": currency, "affected_employees": affected_emps},
        ))

        # 7. DATA_BREACH (hurdle probability)
        data_class = asset.data_classification or DataClassification.INTERNAL
        breach_prob = {
            DataClassification.RESTRICTED: 0.65,
            DataClassification.CONFIDENTIAL: 0.40,
            DataClassification.INTERNAL: 0.15,
            DataClassification.PUBLIC: 0.02,
        }.get(data_class, 0.15)
        if risk_score is not None and risk_score > 0:
            breach_prob = min(1.0, breach_prob * (risk_score / 60.0))

        cost_per_record = float(financial_profile.cost_per_record or 165.0)
        records_exposed = max(100, int((financial_profile.customer_count or 1000) * 0.5))
        min_breach = round(records_exposed * cost_per_record * 0.5, 2)
        mode_breach = round(records_exposed * cost_per_record * 1.0, 2)
        max_breach = round(records_exposed * cost_per_record * 2.5, 2)
        factor_list.append(FactorDefinition(
            factor_type="DATA_BREACH",
            distribution_type="TRIANGULAR",
            minimum=min_breach,
            most_likely=mode_breach,
            maximum=max_breach,
            probability=round(breach_prob, 2),
            metadata={"unit": currency, "records_exposed": records_exposed, "cost_per_record": cost_per_record},
        ))

        # 8. REGULATORY
        factor_list.append(FactorDefinition(
            factor_type="REGULATORY",
            distribution_type="TRIANGULAR",
            minimum=0.0,
            most_likely=round(mode_breach * 0.25, 2),
            maximum=round(mode_breach * 0.75, 2),
            probability=round(breach_prob * 0.5, 2),
            metadata={"unit": currency},
        ))

        # 9. CUSTOMER_COMPENSATION
        comp_per_cust = float(financial_profile.average_customer_value or 1200.0) * 0.05
        factor_list.append(FactorDefinition(
            factor_type="CUSTOMER_COMPENSATION",
            distribution_type="TRIANGULAR",
            minimum=0.0,
            most_likely=round(int(records_exposed * 0.2) * comp_per_cust, 2),
            maximum=round(int(records_exposed * 0.5) * comp_per_cust, 2),
            probability=round(breach_prob * 0.6, 2),
            metadata={"unit": currency},
        ))

        # 10. THIRD_PARTY
        factor_list.append(FactorDefinition(
            factor_type="THIRD_PARTY",
            distribution_type="TRIANGULAR",
            minimum=round(min_rec * 0.2, 2),
            most_likely=round(mode_rec * 0.35, 2),
            maximum=round(max_rec * 0.5, 2),
            probability=0.75,
            metadata={"unit": currency},
        ))

        # 11. REPUTATIONAL
        factor_list.append(FactorDefinition(
            factor_type="REPUTATIONAL",
            distribution_type="TRIANGULAR",
            minimum=0.0,
            most_likely=round(revenue_loss.most_likely_loss * 0.20, 2),
            maximum=round(revenue_loss.maximum_loss * 0.50, 2),
            probability=0.50,
            metadata={"unit": currency, "label": "Modeled Assumption"},
        ))

        return FinancialFactorSet(
            factors=factor_list,
            downtime=downtime,
            revenue_loss=revenue_loss,
            currency=currency,
        )


@dataclass
class FactorSimulationSummary:
    factor_type: str
    distribution_type: str
    expected_value: float
    contribution_percentage: float
    minimum_value: float
    most_likely_value: float
    maximum_value: float
    probability: float


@dataclass
class MonteCarloResult:
    expected_loss: float
    minimum_loss: float
    maximum_loss: float
    p10_loss: float
    p25_loss: float
    p50_loss: float
    p75_loss: float
    p90_loss: float
    p95_loss: float
    simulation_count: int
    random_seed: int
    category_means: Dict[str, float]
    factors_summary: List[FactorSimulationSummary]
    histogram_bins: List[float]
    histogram_frequencies: List[int]


class MonteCarloEngine:
    """High-performance Monte Carlo simulator generating financial loss distributions."""

    @classmethod
    def run(
        cls,
        factors: List[FactorDefinition],
        simulation_count: int = 10000,
        random_seed: int = 42,
    ) -> MonteCarloResult:
        count = max(1000, min(50000, int(simulation_count)))
        seed = int(random_seed)
        random.seed(seed)

        total_losses: List[float] = [0.0] * count
        category_sums: Dict[str, float] = {
            f.factor_type: 0.0 for f in factors if f.factor_type != "DOWNTIME"
        }

        for i in range(count):
            iter_total = 0.0
            for f in factors:
                if f.factor_type == "DOWNTIME":
                    continue
                sample_val = DistributionEngine.sample_factor(
                    distribution_type=f.distribution_type,
                    minimum=f.minimum,
                    most_likely=f.most_likely,
                    maximum=f.maximum,
                    probability=f.probability,
                )
                sample_val = max(0.0, float(sample_val))
                if math.isnan(sample_val) or math.isinf(sample_val):
                    sample_val = 0.0
                category_sums[f.factor_type] += sample_val
                iter_total += sample_val
            total_losses[i] = iter_total

        total_losses.sort()

        def percentile(p: float) -> float:
            idx = int(p * (count - 1))
            return total_losses[idx]

        expected_loss = sum(total_losses) / count
        minimum_loss = total_losses[0]
        maximum_loss = total_losses[-1]

        category_means = {k: v / count for k, v in category_sums.items()}
        factors_summary: List[FactorSimulationSummary] = []
        for f in factors:
            cat_mean = category_means.get(f.factor_type, f.most_likely)
            contrib = (cat_mean / expected_loss * 100.0) if (expected_loss > 0 and f.factor_type != "DOWNTIME") else 0.0
            factors_summary.append(FactorSimulationSummary(
                factor_type=f.factor_type,
                distribution_type=f.distribution_type,
                expected_value=round(cat_mean, 2),
                contribution_percentage=round(contrib, 2),
                minimum_value=f.minimum,
                most_likely_value=f.most_likely,
                maximum_value=f.maximum,
                probability=f.probability,
            ))

        num_bins = 15
        bin_width = (maximum_loss - minimum_loss) / num_bins if maximum_loss > minimum_loss else 1.0
        bins = [minimum_loss + i * bin_width for i in range(num_bins + 1)]
        frequencies = [0] * num_bins
        for val in total_losses:
            bin_idx = min(num_bins - 1, int((val - minimum_loss) / bin_width)) if bin_width > 0 else 0
            frequencies[bin_idx] += 1

        return MonteCarloResult(
            expected_loss=round(expected_loss, 2),
            minimum_loss=round(minimum_loss, 2),
            maximum_loss=round(maximum_loss, 2),
            p10_loss=round(percentile(0.10), 2),
            p25_loss=round(percentile(0.25), 2),
            p50_loss=round(percentile(0.50), 2),
            p75_loss=round(percentile(0.75), 2),
            p90_loss=round(percentile(0.90), 2),
            p95_loss=round(percentile(0.95), 2),
            simulation_count=count,
            random_seed=seed,
            category_means={k: round(v, 2) for k, v in category_means.items()},
            factors_summary=factors_summary,
            histogram_bins=[round(b, 2) for b in bins],
            histogram_frequencies=frequencies,
        )


@dataclass
class AnnualizedLossResult:
    annual_probability: float
    annual_frequency: float
    expected_single_loss: float
    annual_expected_loss: float
    frequency_band: str
    explanation: str


class AnnualizedLossEngine:
    """Translates single-incident expected loss and risk score into Annualized Loss Expectancy (ALE)."""

    SCORE_PROBABILITY_MAPPING = [
        (20.0, 0.05, "VERY_LOW", "0.05 incidents/year (1 in 20 years)"),
        (40.0, 0.15, "LOW", "0.15 incidents/year (1 in ~7 years)"),
        (60.0, 0.35, "MODERATE", "0.35 incidents/year (1 in ~3 years)"),
        (80.0, 0.65, "HIGH", "0.65 incidents/year (1 in ~1.5 years)"),
        (100.0, 0.90, "VERY_HIGH", "0.90 incidents/year (~annual likelihood)"),
    ]

    @classmethod
    def map_risk_score_to_probability(cls, risk_score: float) -> tuple[float, str, str]:
        score = max(0.0, min(100.0, float(risk_score)))
        for threshold, prob, band, desc in cls.SCORE_PROBABILITY_MAPPING:
            if score <= threshold:
                return prob, band, desc
        return 0.90, "VERY_HIGH", "0.90 incidents/year"

    @classmethod
    def evaluate(
        cls,
        expected_single_loss: float,
        risk_score: Optional[float] = None,
        custom_annual_prob: Optional[float] = None,
        custom_annual_freq: Optional[float] = None,
    ) -> AnnualizedLossResult:
        loss = max(0.0, float(expected_single_loss))
        if custom_annual_prob is not None:
            prob = max(0.0, min(1.0, float(custom_annual_prob)))
            freq = custom_annual_freq if custom_annual_freq is not None else prob
            band = "CUSTOM"
            explanation = f"Using user-specified annual probability of {prob * 100:.1f}%."
        elif risk_score is not None:
            prob, band, explanation = cls.map_risk_score_to_probability(risk_score)
            freq = prob
        else:
            prob = 0.10
            freq = 0.10
            band = "DEFAULT"
            explanation = "Using default 10% annual incident probability assumption."

        return AnnualizedLossResult(
            annual_probability=prob,
            annual_frequency=freq,
            expected_single_loss=round(loss, 2),
            annual_expected_loss=round(freq * loss, 2),
            frequency_band=band,
            explanation=explanation,
        )
