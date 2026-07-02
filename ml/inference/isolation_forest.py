from __future__ import annotations

import math
import warnings
from pathlib import Path
from typing import Any

import joblib

from backend.app.schemas.network import AnomalyResult, FlowFeature, Severity

FEATURE_NAMES = [
    "duration",
    "origin_bytes_log",
    "response_bytes_log",
    "missed_bytes_log",
    "dns_query_count",
    "http_event_count",
    "weird_event_count",
    "unique_destination_ports",
    "unknown_service",
    "unsuccessful_connection_state",
]


class IsolationForestAnomalyModel:
    def __init__(self, artifact: dict[str, Any]) -> None:
        if artifact.get("model_type") != "isolation_forest":
            raise ValueError("Unsupported IsolationForest artifact")
        self.artifact = artifact
        self.model = artifact["model"]
        self.feature_names = artifact.get("feature_names", FEATURE_NAMES)
        self.raw_threshold = float(artifact["raw_threshold"])
        self.score_min = float(artifact.get("score_min", self.raw_threshold))
        self.score_max = float(artifact.get("score_max", self.raw_threshold + 1.0))
        self.threshold = self._normalize(self.raw_threshold)
        self.feature_stats = artifact.get("feature_stats", {})

    @classmethod
    def from_path(cls, path: Path) -> "IsolationForestAnomalyModel":
        with warnings.catch_warnings():
            warnings.filterwarnings(
                "ignore",
                message="Setting the shape on a NumPy array has been deprecated.*",
                category=DeprecationWarning,
            )
            artifact = joblib.load(path)
        if not isinstance(artifact, dict):
            raise ValueError("IsolationForest artifact must be a dictionary")
        return cls(artifact)

    def predict_one(self, feature: FlowFeature) -> AnomalyResult:
        vector = [feature_vector(feature)]
        raw_score = float(-self.model.score_samples(vector)[0])
        score = self._normalize(raw_score)
        is_anomaly = raw_score >= self.raw_threshold
        return AnomalyResult(
            flow_id=feature.flow_id,
            score=round(score, 4),
            threshold=round(self.threshold, 4),
            is_anomaly=is_anomaly,
            severity=_severity(score),
            reasons=tuple(_reasons(feature, self.feature_stats, is_anomaly)),
        )

    def predict(self, features: list[FlowFeature]) -> list[AnomalyResult]:
        return [self.predict_one(feature) for feature in features]

    def _normalize(self, raw_score: float) -> float:
        if self.score_max <= self.score_min:
            return 1.0 if raw_score >= self.raw_threshold else 0.0
        return max(0.0, min(1.0, (raw_score - self.score_min) / (self.score_max - self.score_min)))


def feature_vector(feature: FlowFeature) -> list[float]:
    return [
        float(feature.duration),
        math.log1p(max(feature.origin_bytes, 0.0)),
        math.log1p(max(feature.response_bytes, 0.0)),
        math.log1p(max(feature.missed_bytes, 0.0)),
        float(feature.dns_query_count),
        float(feature.http_event_count),
        float(feature.weird_event_count),
        float(feature.unique_destination_ports),
        1.0 if feature.service == "unknown" else 0.0,
        1.0 if feature.connection_state not in {"SF", "S1", "S2", "S3"} else 0.0,
    ]


def _reasons(feature: FlowFeature, feature_stats: dict[str, Any], is_anomaly: bool) -> list[str]:
    reasons: list[str] = []
    vector = feature_vector(feature)
    for name, value in zip(FEATURE_NAMES, vector, strict=True):
        high_watermark = feature_stats.get(name, {}).get("p95")
        if high_watermark is not None and value > float(high_watermark):
            reasons.append(f"{name} exceeded trained baseline")

    if feature.service == "unknown":
        reasons.append("unknown service")
    if feature.connection_state not in {"SF", "S1", "S2", "S3"}:
        reasons.append(f"unusual connection state {feature.connection_state}")
    if feature.weird_event_count:
        reasons.append(f"{feature.weird_event_count} Zeek weird event(s)")

    if reasons:
        return reasons[:5]
    if is_anomaly:
        return ["IsolationForest marked this flow outside the trained baseline"]
    return ["flow stayed within trained IsolationForest baseline"]


def _severity(score: float) -> Severity:
    if score >= 0.9:
        return "critical"
    if score >= 0.75:
        return "high"
    if score >= 0.5:
        return "medium"
    return "low"
