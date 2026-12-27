"""Typed, provider-independent input and output contracts.

These contracts describe predictions; they do not validate scan evidence and
must never be treated as a source of vulnerability findings by themselves.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import math
from typing import Any, Mapping


class TaskKind(str, Enum):
    FINDING_CLASSIFICATION = "finding_classification"
    RISK_PRIORITIZATION = "risk_prioritization"
    REMEDIATION_GUIDANCE = "remediation_guidance"
    REPORT_SUMMARIZATION = "report_summarization"


class PredictionStatus(str, Enum):
    PREDICTED = "predicted"
    ABSTAINED = "abstained"


@dataclass(frozen=True)
class InferenceLimits:
    """Per-request resource ceilings that implementations must enforce."""

    timeout_seconds: float = 30.0
    max_memory_mb: int | None = None

    def __post_init__(self) -> None:
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and positive")
        if self.max_memory_mb is not None and self.max_memory_mb < 1:
            raise ValueError("max_memory_mb must be positive when supplied")


@dataclass(frozen=True)
class EvidenceReference:
    """Reference to an existing observation or analyst record.

    The contract stores references only. It does not create or imply evidence.
    """

    evidence_id: str
    source_kind: str
    content_sha256: str | None = None

    def __post_init__(self) -> None:
        if not self.evidence_id.strip():
            raise ValueError("evidence_id must not be empty")
        if not self.source_kind.strip():
            raise ValueError("source_kind must not be empty")
        if self.content_sha256 is not None:
            digest = self.content_sha256.lower()
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError("content_sha256 must be a 64-character SHA-256 hex digest")
            object.__setattr__(self, "content_sha256", digest)


@dataclass(frozen=True)
class ConfidenceAssessment:
    """Confidence metadata with an explicit calibration status.

    A numeric score alone is not evidence of calibration. Calibrated scores
    require the evaluation dataset version and sample count that support them.
    """

    score: float | None
    method: str
    calibrated: bool = False
    calibration_dataset_version: str | None = None
    calibration_sample_count: int | None = None

    def __post_init__(self) -> None:
        if not self.method.strip():
            raise ValueError("confidence method must not be empty")
        if self.score is not None and not 0.0 <= self.score <= 1.0:
            raise ValueError("confidence score must be between 0 and 1")
        if self.calibrated:
            if not self.calibration_dataset_version or not self.calibration_dataset_version.strip():
                raise ValueError("calibrated confidence requires a dataset version")
            if self.calibration_sample_count is None or self.calibration_sample_count < 1:
                raise ValueError("calibrated confidence requires a positive sample count")
        elif self.calibration_dataset_version is not None or self.calibration_sample_count is not None:
            raise ValueError("uncalibrated confidence cannot include calibration metadata")


@dataclass(frozen=True)
class InferenceRequest:
    """Task input and source evidence references for local inference."""

    request_id: str
    task: TaskKind
    input_payload: Mapping[str, Any]
    evidence: tuple[EvidenceReference, ...] = field(default_factory=tuple)
    correlation_id: str | None = None
    limits: InferenceLimits = field(default_factory=InferenceLimits)

    def __post_init__(self) -> None:
        if not self.request_id.strip():
            raise ValueError("request_id must not be empty")
        if not isinstance(self.input_payload, Mapping):
            raise TypeError("input_payload must be a mapping")
        ids = [item.evidence_id for item in self.evidence]
        if len(ids) != len(set(ids)):
            raise ValueError("evidence references must have unique evidence_id values")


@dataclass(frozen=True)
class Prediction:
    """Inference result with task, model, confidence, and evidence provenance."""

    request_id: str
    task: TaskKind
    status: PredictionStatus
    output: Mapping[str, Any]
    confidence: ConfidenceAssessment | None
    evidence: tuple[EvidenceReference, ...]
    runtime_id: str
    runtime_version: str
    model_id: str | None
    model_version: str | None
    artifact_sha256: str | None

    def __post_init__(self) -> None:
        if not self.request_id.strip() or not self.runtime_id.strip() or not self.runtime_version.strip():
            raise ValueError("request and runtime identifiers must not be empty")
        if self.status is PredictionStatus.PREDICTED and not self.output:
            raise ValueError("predicted results must contain structured output")
        if self.status is PredictionStatus.ABSTAINED and self.output:
            raise ValueError("abstained results must not contain a predicted output")
        if (self.model_id is None) != (self.model_version is None):
            raise ValueError("model_id and model_version must be supplied together")
        if self.model_id is not None and not self.artifact_sha256:
            raise ValueError("model predictions require an artifact digest")
        if self.artifact_sha256 is not None:
            EvidenceReference("artifact", "model_artifact", self.artifact_sha256)

    def validate_for(self, request: InferenceRequest) -> None:
        """Ensure a runtime result matches its request and cites only supplied evidence."""
        from .errors import InvalidPredictionError

        if self.request_id != request.request_id or self.task != request.task:
            raise InvalidPredictionError("prediction request id or task does not match the request")
        allowed_evidence = {item.evidence_id for item in request.evidence}
        if any(item.evidence_id not in allowed_evidence for item in self.evidence):
            raise InvalidPredictionError("prediction references evidence absent from the request")


@dataclass(frozen=True)
class RuntimeDescriptor:
    """Observable runtime readiness and supported task metadata."""

    runtime_id: str
    runtime_version: str
    ready: bool
    supported_tasks: frozenset[TaskKind]
    model_id: str | None = None
    model_version: str | None = None
    artifact_sha256: str | None = None
    readiness_reason: str | None = None

    def __post_init__(self) -> None:
        if not self.runtime_id.strip() or not self.runtime_version.strip():
            raise ValueError("runtime identifiers must not be empty")
        if self.ready and not self.supported_tasks:
            raise ValueError("a ready runtime must declare at least one supported task")
        if self.ready and self.model_id is not None:
            if not self.model_version or not self.artifact_sha256:
                raise ValueError("ready model runtimes require model version and artifact digest")
        if self.artifact_sha256 is not None:
            EvidenceReference("artifact", "model_artifact", self.artifact_sha256)
