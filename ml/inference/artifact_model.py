from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.app.schemas.network import AnomalyResult, FlowFeature, Severity


class JsonRuleAnomalyModel:
    def __init__(self, artifact: dict[str, Any]) -> None:
        self.artifact = artifact
        self.threshold = float(artifact.get("threshold", 0.65))
        self.rules = artifact.get("rules", {})

    @classmethod
    def from_path(cls, path: Path) -> "JsonRuleAnomalyModel":
        with path.open("r", encoding="utf-8") as handle:
            artifact = json.load(handle)
        return cls(artifact)

    def predict_one(self, feature: FlowFeature) -> AnomalyResult:
        score = 0.0
        reasons: list[str] = []

        state_rule = self.rules.get("unusual_connection_state", {})
        allowed_states = set(state_rule.get("allowed_states", ["SF", "S1", "S2", "S3"]))
        if feature.connection_state not in allowed_states:
            score += float(state_rule.get("weight", 0.2))
            reasons.append(f"unusual connection state {feature.connection_state}")

        weird_rule = self.rules.get("zeek_weird_events", {})
        if feature.weird_event_count:
            score += min(
                float(weird_rule.get("max_weight", 0.35)),
                float(weird_rule.get("weight_per_event", 0.12)) * feature.weird_event_count,
            )
            reasons.append(f"{feature.weird_event_count} Zeek weird event(s)")

        missed_rule = self.rules.get("missed_bytes", {})
        if feature.missed_bytes > 0:
            score += float(missed_rule.get("weight", 0.15))
            reasons.append("missed bytes were observed")

        transfer_rule = self.rules.get("large_outbound_small_response", {})
        if (
            feature.origin_bytes > float(transfer_rule.get("origin_bytes_min", 1_000_000))
            and feature.response_bytes < float(transfer_rule.get("response_bytes_max", 1_000))
        ):
            score += float(transfer_rule.get("weight", 0.2))
            reasons.append("large outbound transfer with small response")

        service_rule = self.rules.get("unknown_service", {})
        if feature.service == "unknown":
            score += float(service_rule.get("weight", 0.1))
            reasons.append("unknown service")

        duration_rule = self.rules.get("long_lived_connection", {})
        if feature.duration > float(duration_rule.get("duration_min", 600)):
            score += float(duration_rule.get("weight", 0.1))
            reasons.append("long-lived connection")

        failed_http_rule = self.rules.get("failed_http_no_response", {})
        failed_states = set(failed_http_rule.get("states", ["S0", "SH"]))
        if (
            feature.connection_state in failed_states
            and feature.http_event_count >= int(failed_http_rule.get("http_event_count_min", 1))
            and feature.response_bytes <= float(failed_http_rule.get("response_bytes_max", 0))
        ):
            score += float(failed_http_rule.get("weight", 0.25))
            reasons.append("HTTP session had client data but no server response")

        score = min(score, 1.0)
        return AnomalyResult(
            flow_id=feature.flow_id,
            score=round(score, 4),
            threshold=self.threshold,
            is_anomaly=score >= self.threshold,
            severity=_severity(score),
            reasons=tuple(reasons or ["flow stayed within artifact model thresholds"]),
        )

    def predict(self, features: list[FlowFeature]) -> list[AnomalyResult]:
        return [self.predict_one(feature) for feature in features]


def _severity(score: float) -> Severity:
    if score >= 0.9:
        return "critical"
    if score >= 0.75:
        return "high"
    if score >= 0.5:
        return "medium"
    return "low"
