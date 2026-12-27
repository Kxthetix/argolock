"""Tests for local intelligence using synthetic classifier fixtures only.

These fixture records are not security scan results and are never persisted.
"""

from __future__ import annotations

import asyncio
import hashlib

import pytest

from native_intelligence import (
    ConfidenceAssessment,
    EvidenceReference,
    InferenceRequest,
    LocalDatasetPreparer,
    LocalFindingClassifierRuntime,
    NaiveBayesTrainer,
    Prediction,
    PredictionStatus,
    TaskKind,
    InferenceLimits,
)
from native_intelligence.errors import (
    ArtifactIntegrityError,
    DatasetPreparationError,
    InvalidPredictionError,
    RuntimeUnavailableError,
    TrainingDataError,
)
from agents.native_intelligence_agent import NativeIntelligenceAgent


def _synthetic_records() -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    for index in range(12):
        records.append({
            "record_id": f"synthetic-injection-{index}",
            "label": "injection",
            "text": f"synthetic SQL injection query parameter payload sample {index}",
            "evidence_ids": [f"fixture-evidence-{index}"],
        })
        records.append({
            "record_id": f"synthetic-config-{index}",
            "label": "misconfiguration",
            "text": f"synthetic missing security header server configuration sample {index}",
            "evidence_ids": [f"fixture-evidence-{index}"],
        })
    return records


def test_local_classifier_training_and_inference_are_versioned(tmp_path):
    data_dir = tmp_path / "datasets"
    artifact_dir = tmp_path / "artifacts"
    manifest = LocalDatasetPreparer(seed=19).prepare(
        _synthetic_records(),
        dataset_id="synthetic-findings",
        version="test-v1",
        task=TaskKind.FINDING_CLASSIFICATION,
        output_dir=data_dir,
    )
    report = NaiveBayesTrainer().train(
        manifest,
        dataset_path=data_dir / "synthetic-findings-test-v1.jsonl",
        artifact_dir=artifact_dir,
    )

    assert report.evaluation_split == "test"
    assert report.metrics["test_record_count"] > 0
    assert len(report.artifact_sha256) == 64
    runtime = LocalFindingClassifierRuntime(
        artifact_path=report.artifact_path,
        artifact_sha256=report.artifact_sha256,
        model_version=report.dataset_version,
    )
    evidence = EvidenceReference("source-1", "synthetic_fixture")
    result = asyncio.run(runtime.infer(InferenceRequest(
        request_id="request-1",
        task=TaskKind.FINDING_CLASSIFICATION,
        input_payload={"text": "SQL injection query payload"},
        evidence=(evidence,),
    )))

    assert result.status is PredictionStatus.PREDICTED
    assert result.output["label"] == "injection"
    assert result.confidence is not None and result.confidence.calibrated is False
    assert result.evidence == (evidence,)
    assert runtime.describe().artifact_sha256 == report.artifact_sha256


def test_native_agent_writes_shadow_comparison_without_mutating_input(tmp_path):
    data_dir = tmp_path / "datasets"
    manifest = LocalDatasetPreparer(seed=19).prepare(
        _synthetic_records(),
        dataset_id="synthetic-findings",
        version="test-v1",
        task=TaskKind.FINDING_CLASSIFICATION,
        output_dir=data_dir,
    )
    report = NaiveBayesTrainer().train(
        manifest,
        dataset_path=data_dir / "synthetic-findings-test-v1.jsonl",
        artifact_dir=tmp_path / "artifacts",
    )
    runtime = LocalFindingClassifierRuntime(
        artifact_path=report.artifact_path,
        artifact_sha256=report.artifact_sha256,
        model_version=report.dataset_version,
    )
    raw = [{
        "id": "raw-1",
        "title": "SQL injection in search query",
        "description": "SQL injection in a query parameter",
        "tool_source": "synthetic-fixture",
    }]
    original = {key: value for key, value in raw[0].items()}
    shadows = asyncio.run(NativeIntelligenceAgent(runtime).classify_in_shadow(raw, scan_id="scan-1"))

    assert raw[0] == original
    assert len(shadows) == 1
    assert shadows[0]["mode"] == "shadow"
    assert shadows[0]["source_record_id"] == "raw-1"
    assert shadows[0]["confidence_calibrated"] is False


@pytest.mark.asyncio
async def test_legacy_provider_factory_fails_closed_without_external_calls():
    from ai_providers import get_provider

    provider = get_provider()
    with pytest.raises(RuntimeUnavailableError, match="hosted and external model providers are disabled"):
        await provider.complete("fixture prompt")


@pytest.mark.asyncio
async def test_agent_status_reports_native_runtime_without_provider_keys():
    from app.routers.system import get_agents_status

    status = await get_agents_status()
    assert status["active_provider"] == "native"
    assert status["openai_configured"] is False
    assert status["claude_configured"] is False
    assert status["ollama_configured"] is False
    assert "native_classifier_ready" in status


def test_dataset_preparation_requires_explicit_labeled_records(tmp_path):
    with pytest.raises(DatasetPreparationError):
        LocalDatasetPreparer().prepare(
            [{"record_id": "no-label", "text": "not labeled"}],
            dataset_id="empty",
            version="v1",
            task=TaskKind.FINDING_CLASSIFICATION,
            output_dir=tmp_path,
        )


def test_dataset_preparation_refuses_to_overwrite(tmp_path):
    preparer = LocalDatasetPreparer()
    kwargs = {
        "dataset_id": "synthetic",
        "version": "v1",
        "task": TaskKind.FINDING_CLASSIFICATION,
        "output_dir": tmp_path,
    }
    preparer.prepare(_synthetic_records(), **kwargs)
    with pytest.raises(DatasetPreparationError):
        preparer.prepare(_synthetic_records(), **kwargs)


def test_trainer_rejects_dataset_digest_mismatch(tmp_path):
    data_dir = tmp_path / "datasets"
    manifest = LocalDatasetPreparer().prepare(
        _synthetic_records(),
        dataset_id="synthetic",
        version="v1",
        task=TaskKind.FINDING_CLASSIFICATION,
        output_dir=data_dir,
    )
    path = data_dir / "synthetic-v1.jsonl"
    path.write_text(path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(ArtifactIntegrityError):
        NaiveBayesTrainer().train(manifest, dataset_path=path, artifact_dir=tmp_path / "artifacts")


def test_trainer_refuses_missing_test_class(tmp_path):
    data_dir = tmp_path / "datasets"
    records = [
        {"record_id": "a1", "label": "a", "text": "alpha one"},
        {"record_id": "a2", "label": "a", "text": "alpha two"},
        {"record_id": "b1", "label": "b", "text": "beta one"},
    ]
    manifest = LocalDatasetPreparer().prepare(
        records,
        dataset_id="sparse",
        version="v1",
        task=TaskKind.FINDING_CLASSIFICATION,
        output_dir=data_dir,
    )
    with pytest.raises(TrainingDataError):
        NaiveBayesTrainer().train(
            manifest,
            dataset_path=data_dir / "sparse-v1.jsonl",
            artifact_dir=tmp_path / "artifacts",
        )


def test_runtime_rejects_modified_model_artifact(tmp_path):
    model = tmp_path / "model.json"
    model.write_text("{}", encoding="utf-8")
    with pytest.raises(ArtifactIntegrityError):
        LocalFindingClassifierRuntime(
            artifact_path=model,
            artifact_sha256=hashlib.sha256(b"different").hexdigest(),
            model_version="v1",
        )


def test_runtime_fails_closed_when_hard_memory_limit_is_requested(tmp_path):
    data_dir = tmp_path / "datasets"
    manifest = LocalDatasetPreparer().prepare(
        _synthetic_records(),
        dataset_id="synthetic",
        version="v1",
        task=TaskKind.FINDING_CLASSIFICATION,
        output_dir=data_dir,
    )
    report = NaiveBayesTrainer().train(
        manifest,
        dataset_path=data_dir / "synthetic-v1.jsonl",
        artifact_dir=tmp_path / "artifacts",
    )
    runtime = LocalFindingClassifierRuntime(
        artifact_path=report.artifact_path,
        artifact_sha256=report.artifact_sha256,
        model_version="v1",
    )
    request = InferenceRequest(
        request_id="memory-bounded",
        task=TaskKind.FINDING_CLASSIFICATION,
        input_payload={"text": "SQL injection"},
        limits=InferenceLimits(max_memory_mb=128),
    )
    with pytest.raises(RuntimeUnavailableError, match="cannot guarantee a hard per-request memory ceiling"):
        asyncio.run(runtime.infer(request))


def test_prediction_cannot_claim_unsupplied_evidence():
    request = InferenceRequest(
        request_id="request-1",
        task=TaskKind.FINDING_CLASSIFICATION,
        input_payload={"text": "fixture"},
        evidence=(EvidenceReference("known", "fixture"),),
    )
    prediction = Prediction(
        request_id="request-1",
        task=TaskKind.FINDING_CLASSIFICATION,
        status=PredictionStatus.PREDICTED,
        output={"label": "example"},
        confidence=ConfidenceAssessment(0.5, "test_uncalibrated"),
        evidence=(EvidenceReference("invented", "fixture"),),
        runtime_id="test-runtime",
        runtime_version="1",
        model_id=None,
        model_version=None,
        artifact_sha256=None,
    )
    with pytest.raises(InvalidPredictionError):
        prediction.validate_for(request)
