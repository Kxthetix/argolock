"""Interfaces implemented by local preparation, training, and inference code."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence

from .contracts import InferenceRequest, Prediction, RuntimeDescriptor, TaskKind


@dataclass(frozen=True)
class DatasetManifest:
    """Provenance and split metadata for a prepared local dataset."""

    dataset_id: str
    version: str
    task: TaskKind
    source_record_count: int
    accepted_record_count: int
    excluded_record_count: int
    label_schema_version: str
    split_record_counts: Mapping[str, int]
    split_fractions: Mapping[str, float]
    split_strategy: str
    split_seed: int
    content_sha256: str

    def __post_init__(self) -> None:
        if not self.dataset_id.strip() or not self.version.strip():
            raise ValueError("dataset id and version must not be empty")
        if min(self.source_record_count, self.accepted_record_count, self.excluded_record_count) < 0:
            raise ValueError("dataset record counts cannot be negative")
        if self.accepted_record_count + self.excluded_record_count != self.source_record_count:
            raise ValueError("accepted and excluded counts must account for all source records")
        if not self.label_schema_version.strip():
            raise ValueError("label_schema_version must not be empty")
        if not self.split_strategy.strip():
            raise ValueError("split_strategy must not be empty")
        if sum(self.split_record_counts.values()) != self.accepted_record_count:
            raise ValueError("split counts must account for all accepted records")
        if abs(sum(self.split_fractions.values()) - 1.0) > 1e-9:
            raise ValueError("split fractions must sum to 1")
        if len(self.content_sha256) != 64 or any(
            c not in "0123456789abcdef" for c in self.content_sha256.lower()
        ):
            raise ValueError("content_sha256 must be a SHA-256 hex digest")


@dataclass(frozen=True)
class TrainingReport:
    """Evidence required to describe an actual training run."""

    run_id: str
    task: TaskKind
    dataset_id: str
    dataset_version: str
    algorithm: str
    artifact_path: Path
    artifact_sha256: str
    metrics: Mapping[str, float]
    evaluation_split: str
    completed_at: str


class DataPreparationPort(Protocol):
    """Prepare a versioned dataset from explicitly supplied source records."""

    def prepare(
        self,
        records: Sequence[Mapping[str, Any]],
        *,
        dataset_id: str,
        version: str,
        task: TaskKind,
        output_dir: Path,
    ) -> DatasetManifest: ...


class TrainingPort(Protocol):
    """Train and evaluate a local model from a prepared dataset manifest."""

    def train(
        self,
        dataset: DatasetManifest,
        *,
        dataset_path: Path,
        artifact_dir: Path,
    ) -> TrainingReport: ...


class InferencePort(Protocol):
    """Run local inference for supported tasks and report runtime readiness."""

    async def infer(self, request: InferenceRequest) -> Prediction: ...

    def describe(self) -> RuntimeDescriptor: ...
