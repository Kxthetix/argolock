"""Digest-verified local inference for trained finding classifiers."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
from pathlib import Path

from .contracts import (
    ConfidenceAssessment,
    InferenceRequest,
    Prediction,
    PredictionStatus,
    RuntimeDescriptor,
    TaskKind,
)
from .errors import ArtifactIntegrityError, RuntimeUnavailableError
from .training import ALGORITHM, NaiveBayesTrainer


class LocalFindingClassifierRuntime:
    """Run a locally trained artifact; construction fails on missing or invalid artifacts."""

    def __init__(
        self,
        *,
        artifact_path: Path,
        artifact_sha256: str,
        model_version: str,
        runtime_version: str = "0.1.0",
    ) -> None:
        content = artifact_path.read_bytes()
        actual_digest = hashlib.sha256(content).hexdigest()
        if actual_digest != artifact_sha256.lower():
            raise ArtifactIntegrityError("model artifact digest does not match the supplied digest")
        try:
            model = json.loads(content)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ArtifactIntegrityError("model artifact is not valid UTF-8 JSON") from exc
        if not isinstance(model, dict) or model.get("algorithm") != ALGORITHM:
            raise ArtifactIntegrityError("unsupported or malformed model artifact")
        if model.get("task") != TaskKind.FINDING_CLASSIFICATION.value:
            raise ArtifactIntegrityError("artifact task does not match the local classifier runtime")
        if not isinstance(model.get("classes"), list) or len(model["classes"]) < 2:
            raise ArtifactIntegrityError("artifact has no valid class vocabulary")
        self._model = model
        self._artifact_sha256 = actual_digest
        self._artifact_path = artifact_path
        self._model_version = model_version
        self._runtime_version = runtime_version

    def describe(self) -> RuntimeDescriptor:
        return RuntimeDescriptor(
            runtime_id="argolock.local.finding-classifier",
            runtime_version=self._runtime_version,
            ready=True,
            supported_tasks=frozenset({TaskKind.FINDING_CLASSIFICATION}),
            model_id="argolock.finding-classifier.multinomial-naive-bayes",
            model_version=self._model_version,
            artifact_sha256=self._artifact_sha256,
        )

    async def infer(self, request: InferenceRequest) -> Prediction:
        if request.task is not TaskKind.FINDING_CLASSIFICATION:
            raise RuntimeUnavailableError(f"task is not supported: {request.task.value}")
        if request.limits.max_memory_mb is not None:
            raise RuntimeUnavailableError(
                "this in-process classifier cannot guarantee a hard per-request memory ceiling"
            )
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(self._infer_sync, request),
                timeout=request.limits.timeout_seconds,
            )
        except asyncio.TimeoutError as exc:
            raise RuntimeUnavailableError("local inference exceeded its request time limit") from exc

    def _infer_sync(self, request: InferenceRequest) -> Prediction:
        text = request.input_payload.get("text")
        if not isinstance(text, str) or not text.strip():
            prediction = Prediction(
                request_id=request.request_id,
                task=request.task,
                status=PredictionStatus.ABSTAINED,
                output={},
                confidence=None,
                evidence=request.evidence,
                runtime_id="argolock.local.finding-classifier",
                runtime_version=self._runtime_version,
                model_id="argolock.finding-classifier.multinomial-naive-bayes",
                model_version=self._model_version,
                artifact_sha256=self._artifact_sha256,
            )
            prediction.validate_for(request)
            return prediction

        scores = NaiveBayesTrainer._scores(self._model, text)
        maximum = max(scores.values())
        weights = {label: math.exp(score - maximum) for label, score in scores.items()}
        total = sum(weights.values())
        probabilities = {label: weights[label] / total for label in sorted(weights)}
        predicted_label = min(probabilities, key=lambda label: (-probabilities[label], label))
        prediction = Prediction(
            request_id=request.request_id,
            task=request.task,
            status=PredictionStatus.PREDICTED,
            output={
                "label": predicted_label,
                "class_probabilities": probabilities,
                "algorithm": ALGORITHM,
            },
            confidence=ConfidenceAssessment(
                score=probabilities[predicted_label],
                method="naive_bayes_posterior_uncalibrated",
                calibrated=False,
            ),
            evidence=request.evidence,
            runtime_id="argolock.local.finding-classifier",
            runtime_version=self._runtime_version,
            model_id="argolock.finding-classifier.multinomial-naive-bayes",
            model_version=self._model_version,
            artifact_sha256=self._artifact_sha256,
        )
        prediction.validate_for(request)
        return prediction
