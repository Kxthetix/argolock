"""Local, explicit-label dataset preparation for native intelligence tasks."""

from __future__ import annotations

import hashlib
import json
import random
import re
from pathlib import Path
from typing import Any, Mapping, Sequence

from .contracts import TaskKind
from .errors import DatasetPreparationError
from .ports import DatasetManifest


class LocalDatasetPreparer:
    """Write normalized JSONL records and a deterministic stratified split.

    Only records passed by the caller are considered. A record must contain a
    stable ``record_id``, a human or otherwise explicitly supplied ``label``,
    and non-empty ``text``. The preparer does not infer labels.
    """

    def __init__(
        self,
        *,
        seed: int = 20261227,
        train_fraction: float = 0.70,
        validation_fraction: float = 0.15,
        test_fraction: float = 0.15,
    ) -> None:
        fractions = (train_fraction, validation_fraction, test_fraction)
        if any(value < 0.0 or value >= 1.0 for value in fractions):
            raise ValueError("split fractions must be between 0 and 1")
        if abs(sum(fractions) - 1.0) > 1e-9 or train_fraction <= 0:
            raise ValueError("split fractions must sum to 1 and train_fraction must be positive")
        self.seed = seed
        self.fractions = fractions

    def prepare(
        self,
        records: Sequence[Mapping[str, Any]],
        *,
        dataset_id: str,
        version: str,
        task: TaskKind,
        output_dir: Path,
    ) -> DatasetManifest:
        if not dataset_id.strip() or not version.strip():
            raise DatasetPreparationError("dataset id and version must not be empty")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", dataset_id) or not re.fullmatch(r"[A-Za-z0-9_.-]+", version):
            raise DatasetPreparationError("dataset id and version may contain only letters, digits, dot, underscore, and hyphen")

        accepted: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for record in records:
            if not isinstance(record, Mapping):
                continue
            record_id = record.get("record_id")
            label = record.get("label")
            text = record.get("text")
            evidence_ids = record.get("evidence_ids", [])
            if (
                not isinstance(record_id, str)
                or not record_id.strip()
                or record_id in seen_ids
                or not isinstance(label, str)
                or not label.strip()
                or not isinstance(text, str)
                or not text.strip()
                or not isinstance(evidence_ids, (list, tuple))
                or any(not isinstance(item, str) or not item.strip() for item in evidence_ids)
            ):
                continue
            seen_ids.add(record_id)
            accepted.append({
                "record_id": record_id,
                "label": label.strip(),
                "text": text.strip(),
                "evidence_ids": list(dict.fromkeys(evidence_ids)),
            })

        if not accepted:
            raise DatasetPreparationError("no usable explicitly labeled records were supplied")

        by_label: dict[str, list[dict[str, Any]]] = {}
        for row in accepted:
            by_label.setdefault(row["label"], []).append(row)

        rng = random.Random(self.seed)
        assigned: list[dict[str, Any]] = []
        for label in sorted(by_label):
            group = sorted(by_label[label], key=lambda row: row["record_id"])
            rng.shuffle(group)
            count = len(group)
            if count >= 3:
                test_count = max(1, round(count * self.fractions[2]))
                validation_count = max(1, round(count * self.fractions[1]))
                while test_count + validation_count >= count:
                    if validation_count > 1:
                        validation_count -= 1
                    elif test_count > 1:
                        test_count -= 1
                    else:
                        break
                for index, row in enumerate(group):
                    if index < test_count:
                        split = "test"
                    elif index < test_count + validation_count:
                        split = "validation"
                    else:
                        split = "train"
                    assigned.append({**row, "split": split})
            else:
                # Preserve scarce labels in training; the trainer will refuse
                # to claim evaluation coverage for classes absent from test.
                assigned.extend({**row, "split": "train"} for row in group)

        assigned.sort(key=lambda row: (row["split"], row["label"], row["record_id"]))
        content = "".join(
            json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
            for row in assigned
        ).encode("utf-8")
        output_dir.mkdir(parents=True, exist_ok=True)
        dataset_path = output_dir / f"{dataset_id}-{version}.jsonl"
        try:
            with dataset_path.open("xb") as dataset_file:
                dataset_file.write(content)
        except FileExistsError as exc:
            raise DatasetPreparationError(f"refusing to overwrite existing dataset: {dataset_path}") from exc
        digest = hashlib.sha256(content).hexdigest()
        split_counts = {name: sum(row["split"] == name for row in assigned) for name in ("train", "validation", "test")}
        return DatasetManifest(
            dataset_id=dataset_id,
            version=version,
            task=task,
            source_record_count=len(records),
            accepted_record_count=len(assigned),
            excluded_record_count=len(records) - len(accepted),
            label_schema_version="explicit-string-label-v1",
            split_record_counts=split_counts,
            split_fractions={"train": self.fractions[0], "validation": self.fractions[1], "test": self.fractions[2]},
            split_strategy="stratified-record-v1",
            split_seed=self.seed,
            content_sha256=digest,
        )
