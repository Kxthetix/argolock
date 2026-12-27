"""Shadow-only adapter between existing finding records and native inference."""

from __future__ import annotations

from typing import Any, Dict, List

from native_intelligence.contracts import EvidenceReference, InferenceRequest, TaskKind
from native_intelligence.ports import InferencePort

from agents.vulnerability_agent import VulnerabilityAgent


class NativeIntelligenceAgent:
    """Run local finding classification without mutating findings or scan state."""

    def __init__(self, runtime: InferencePort):
        self.runtime = runtime

    async def classify_in_shadow(
        self,
        raw_findings: List[Dict[str, Any]],
        *,
        scan_id: str,
    ) -> List[Dict[str, Any]]:
        predictions: list[dict[str, Any]] = []
        for index, raw in enumerate(raw_findings):
            title = str(raw.get("title") or raw.get("name") or raw.get("template_name") or "")
            description = str(raw.get("description") or raw.get("msg") or "")
            text = "\n".join(part for part in (title, description) if part).strip()
            if not text:
                continue

            source_id = raw.get("id") or raw.get("_id")
            evidence = (
                (EvidenceReference(str(source_id), "scanner_tool_output"),)
                if source_id is not None and str(source_id).strip()
                else ()
            )
            request = InferenceRequest(
                request_id=f"{scan_id}:{source_id or index}",
                task=TaskKind.FINDING_CLASSIFICATION,
                input_payload={"text": text},
                evidence=evidence,
            )
            prediction = await self.runtime.infer(request)
            baseline = VulnerabilityAgent.infer_owasp_category(
                title,
                description,
                str(raw.get("tool_source") or ""),
            )
            class_probabilities = prediction.output.get("class_probabilities", {})
            comparable = isinstance(class_probabilities, dict) and baseline in class_probabilities
            predictions.append({
                "scan_id": scan_id,
                "source_record_id": str(source_id) if source_id is not None else None,
                "task": prediction.task.value,
                "status": prediction.status.value,
                "predicted_label": prediction.output.get("label"),
                "confidence": prediction.confidence.score if prediction.confidence else None,
                "confidence_method": prediction.confidence.method if prediction.confidence else None,
                "confidence_calibrated": prediction.confidence.calibrated if prediction.confidence else False,
                "baseline_label": baseline,
                "baseline_comparable": comparable,
                "agrees_with_baseline": (
                    prediction.output.get("label") == baseline if comparable else None
                ),
                "runtime_id": prediction.runtime_id,
                "runtime_version": prediction.runtime_version,
                "model_id": prediction.model_id,
                "model_version": prediction.model_version,
                "artifact_sha256": prediction.artifact_sha256,
                "evidence_ids": [item.evidence_id for item in prediction.evidence],
                "mode": "shadow",
            })
        return predictions
