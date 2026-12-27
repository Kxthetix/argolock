"""Small, auditable local Multinomial Naive Bayes training implementation."""

from __future__ import annotations

import hashlib
import json
import math
import re
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .contracts import TaskKind
from .errors import ArtifactIntegrityError, TrainingDataError
from .ports import DatasetManifest, TrainingReport

TOKEN_PATTERN = re.compile(r"[a-z0-9]+", re.IGNORECASE)
ALGORITHM = "argolock-multinomial-naive-bayes-v1"


def _tokens(text: str) -> list[str]:
    return [token.lower() for token in TOKEN_PATTERN.findall(text)]


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


class NaiveBayesTrainer:
    """Train a local text classifier and evaluate it on held-out test records."""

    def train(
        self,
        dataset: DatasetManifest,
        *,
        dataset_path: Path,
        artifact_dir: Path,
    ) -> TrainingReport:
        if dataset.task is not TaskKind.FINDING_CLASSIFICATION:
            raise TrainingDataError(f"unsupported training task: {dataset.task.value}")
        content = dataset_path.read_bytes()
        if _sha256(content) != dataset.content_sha256:
            raise ArtifactIntegrityError("prepared dataset digest does not match its manifest")
        rows = self._read_rows(content)
        if len(rows) != dataset.accepted_record_count:
            raise TrainingDataError("dataset row count does not match manifest")

        train_rows = [row for row in rows if row["split"] == "train"]
        test_rows = [row for row in rows if row["split"] == "test"]
        if not train_rows or not test_rows:
            raise TrainingDataError("training and held-out test records are both required")

        classes = sorted({row["label"] for row in train_rows})
        test_classes = {row["label"] for row in test_rows}
        if len(classes) < 2:
            raise TrainingDataError("at least two labels are required for classification")
        if set(classes) != test_classes:
            missing = sorted(set(classes) - test_classes)
            raise TrainingDataError(f"held-out test split lacks classes: {missing}")

        class_counts: Counter[str] = Counter()
        token_counts: dict[str, Counter[str]] = defaultdict(Counter)
        vocabulary: set[str] = set()
        for row in train_rows:
            label = row["label"]
            tokens = _tokens(row["text"])
            class_counts[label] += 1
            token_counts[label].update(tokens)
            vocabulary.update(tokens)
        if not vocabulary:
            raise TrainingDataError("training text contains no usable tokens")

        model = {
            "algorithm": ALGORITHM,
            "task": TaskKind.FINDING_CLASSIFICATION.value,
            "dataset_id": dataset.dataset_id,
            "dataset_version": dataset.version,
            "dataset_content_sha256": dataset.content_sha256,
            "split_strategy": dataset.split_strategy,
            "split_seed": dataset.split_seed,
            "classes": classes,
            "class_record_counts": dict(class_counts),
            "vocabulary_size": len(vocabulary),
            "alpha": 1.0,
            "class_log_priors": {
                label: math.log(class_counts[label] / len(train_rows)) for label in classes
            },
            "token_log_likelihoods": {
                label: {
                    token: math.log((token_counts[label][token] + 1) / (sum(token_counts[label].values()) + len(vocabulary)))
                    for token in sorted(vocabulary)
                }
                for label in classes
            },
            "unknown_token_log_likelihood": {
                label: math.log(1 / (sum(token_counts[label].values()) + len(vocabulary)))
                for label in classes
            },
        }
        metrics = self._evaluate(model, test_rows)
        artifact_dir.mkdir(parents=True, exist_ok=True)
        run_id = str(uuid.uuid4())
        artifact_path = artifact_dir / f"finding-classifier-{dataset.version}-{run_id}.json"
        artifact_content = (json.dumps(model, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        with artifact_path.open("xb") as artifact_file:
            artifact_file.write(artifact_content)

        return TrainingReport(
            run_id=run_id,
            task=dataset.task,
            dataset_id=dataset.dataset_id,
            dataset_version=dataset.version,
            algorithm=ALGORITHM,
            artifact_path=artifact_path,
            artifact_sha256=_sha256(artifact_content),
            metrics=metrics,
            evaluation_split="test",
            completed_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        )

    @staticmethod
    def _read_rows(content: bytes) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        try:
            for line_number, line in enumerate(content.decode("utf-8").splitlines(), start=1):
                row = json.loads(line)
                if (
                    not isinstance(row, dict)
                    or not all(isinstance(row.get(key), str) for key in ("record_id", "label", "text", "split"))
                    or row["split"] not in {"train", "validation", "test"}
                ):
                    raise TrainingDataError(f"invalid prepared row at line {line_number}")
                rows.append(row)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TrainingDataError("prepared dataset is not valid UTF-8 JSONL") from exc
        return rows

    @staticmethod
    def _scores(model: dict[str, Any], text: str) -> dict[str, float]:
        token_counts = Counter(_tokens(text))
        scores: dict[str, float] = {}
        for label in model["classes"]:
            value = model["class_log_priors"][label]
            likelihoods = model["token_log_likelihoods"][label]
            unknown = model["unknown_token_log_likelihood"][label]
            value += sum(count * likelihoods.get(token, unknown) for token, count in token_counts.items())
            scores[label] = value
        return scores

    @classmethod
    def _probabilities(cls, model: dict[str, Any], text: str) -> dict[str, float]:
        scores = cls._scores(model, text)
        maximum = max(scores.values())
        weights = {label: math.exp(score - maximum) for label, score in scores.items()}
        total = sum(weights.values())
        return {label: weights[label] / total for label in sorted(weights)}

    @classmethod
    def _evaluate(cls, model: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, float]:
        labels = model["classes"]
        matrix = {label: Counter() for label in labels}
        brier_total = 0.0
        confidence_pairs: list[tuple[float, bool]] = []
        for row in rows:
            probabilities = cls._probabilities(model, row["text"])
            predicted = min(labels, key=lambda label: (-probabilities[label], label))
            actual = row["label"]
            matrix[actual][predicted] += 1
            brier_total += sum((probabilities[label] - float(label == actual)) ** 2 for label in labels)
            confidence = probabilities[predicted]
            confidence_pairs.append((confidence, predicted == actual))

        count = len(rows)
        correct = sum(matrix[label][label] for label in labels)
        per_class_precision: list[float] = []
        per_class_recall: list[float] = []
        per_class_f1: list[float] = []
        for label in labels:
            true_positive = matrix[label][label]
            predicted_count = sum(matrix[other][label] for other in labels)
            actual_count = sum(matrix[label].values())
            precision = true_positive / predicted_count if predicted_count else 0.0
            recall = true_positive / actual_count if actual_count else 0.0
            per_class_precision.append(precision)
            per_class_recall.append(recall)
            per_class_f1.append(2 * precision * recall / (precision + recall) if precision + recall else 0.0)

        ece = 0.0
        for bin_index in range(10):
            lower = bin_index / 10
            upper = (bin_index + 1) / 10
            members = [pair for pair in confidence_pairs if lower <= pair[0] < upper or (bin_index == 9 and pair[0] == 1.0)]
            if members:
                accuracy = sum(correctness for _, correctness in members) / len(members)
                confidence = sum(score for score, _ in members) / len(members)
                ece += len(members) / count * abs(accuracy - confidence)

        return {
            "accuracy": correct / count,
            "macro_precision": sum(per_class_precision) / len(labels),
            "macro_recall": sum(per_class_recall) / len(labels),
            "macro_f1": sum(per_class_f1) / len(labels),
            "multiclass_brier_score": brier_total / count,
            "expected_calibration_error_10_bins": ece,
            "test_record_count": float(count),
            "class_count": float(len(labels)),
        }
