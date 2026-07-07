from __future__ import annotations

import json
import math
import warnings
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from backend.app.schemas.network import AnomalyResult, HostWindowFeature, Severity
from ml.feature_engineering.selection import FeatureSelectionState

OBSERVATION_TYPE = "source_host_60s"
DEFAULT_MANIFEST_NAME = "feature_manifest.json"


class IsolationForestArtifactError(RuntimeError):
    pass


class IsolationForestAnomalyModel:
    observation_type = OBSERVATION_TYPE

    def __init__(self, artifact: dict[str, Any], manifest: dict[str, Any]) -> None:
        if artifact.get("model_type") != "isolation_forest":
            raise IsolationForestArtifactError("Unsupported IsolationForest artifact model_type")
        if artifact.get("observation_type") != manifest.get("observation_type"):
            raise IsolationForestArtifactError("IsolationForest artifact and feature manifest observation_type differ")
        if manifest.get("observation_type") != OBSERVATION_TYPE:
            raise IsolationForestArtifactError("Unsupported IsolationForest observation_type")
        self.artifact = artifact
        self.manifest = manifest
        self.model = artifact["model"]
        self.raw_threshold = float(artifact["raw_threshold"])
        self.score_min = float(artifact.get("score_min", self.raw_threshold))
        self.score_max = float(artifact.get("score_max", self.raw_threshold + 1.0))
        self.threshold = self._normalize(self.raw_threshold)
        self.feature_stats = artifact.get("feature_stats", {})
        self.selector_state = FeatureSelectionState.from_dict(manifest["feature_selection"])
        if list(manifest["selected_features"]) != self.selector_state.selected_features:
            raise IsolationForestArtifactError("Feature manifest selected_features do not match selector state")

    @classmethod
    def from_path(cls, path: Path, manifest_path: Path | None = None) -> "IsolationForestAnomalyModel":
        resolved_manifest_path = manifest_path or path.with_name(DEFAULT_MANIFEST_NAME)
        if not path.exists():
            raise IsolationForestArtifactError(f"Missing IsolationForest artifact: {path}")
        if not resolved_manifest_path.exists():
            raise IsolationForestArtifactError(f"Missing feature manifest for IsolationForest artifact: {resolved_manifest_path}")
        with warnings.catch_warnings():
            warnings.filterwarnings(
                "ignore",
                message="Setting the shape on a NumPy array has been deprecated.*",
                category=DeprecationWarning,
            )
            artifact = joblib.load(path)
        if not isinstance(artifact, dict):
            raise IsolationForestArtifactError("IsolationForest artifact must be a dictionary")
        with resolved_manifest_path.open("r", encoding="utf-8") as handle:
            manifest = json.load(handle)
        if not isinstance(manifest, dict):
            raise IsolationForestArtifactError("Feature manifest must be a dictionary")
        return cls(artifact, manifest)

    @property
    def selected_features(self) -> list[str]:
        return self.selector_state.selected_features

    def predict_one(self, feature: HostWindowFeature) -> AnomalyResult:
        return self.predict([feature])[0]

    def predict(self, features: list[HostWindowFeature]) -> list[AnomalyResult]:
        if not features:
            return []
        matrix, transformed_rows = _transform_runtime_features(features, self.selector_state)
        raw_scores = [-float(score) for score in self.model.score_samples(matrix)]
        results: list[AnomalyResult] = []
        for feature, raw_score in zip(features, raw_scores, strict=True):
            score = self._normalize(raw_score)
            is_anomaly = raw_score >= self.raw_threshold
            results.append(
                AnomalyResult(
                    flow_id=f"{feature.source_ip}:{feature.window_start:.0f}-{feature.window_end:.0f}",
                    score=round(score, 4),
                    threshold=round(self.threshold, 4),
                    is_anomaly=is_anomaly,
                    severity=_severity(score),
                    reasons=tuple(_reasons(transformed_rows[len(results)], self.feature_stats, is_anomaly)),
                    run_id=feature.run_id,
                    window_start=feature.window_start,
                    window_end=feature.window_end,
                    source_ip=feature.source_ip,
                )
            )
        return results

    def _normalize(self, raw_score: float) -> float:
        if self.score_max <= self.score_min:
            return 1.0 if raw_score >= self.raw_threshold else 0.0
        return max(0.0, min(1.0, (raw_score - self.score_min) / (self.score_max - self.score_min)))


def _transform_runtime_features(
    features: list[HostWindowFeature],
    state: FeatureSelectionState,
) -> tuple[np.ndarray, list[dict[str, float]]]:
    rows: list[list[float]] = []
    row_maps: list[dict[str, float]] = []
    for feature in features:
        payload = feature.model_dump()
        values: list[float] = []
        value_map: dict[str, float] = {}
        for name in state.selected_features:
            value = _runtime_number(payload.get(name), state.fill_values.get(name, 0.0))
            if name in state.log1p_features:
                value = math.log1p(max(value, 0.0))
            values.append(value)
            value_map[name] = value
        rows.append(values)
        row_maps.append(value_map)
    return np.asarray(rows, dtype=float), row_maps


def _runtime_number(value: Any, fill_value: float) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return fill_value
    return parsed if math.isfinite(parsed) else fill_value


def _reasons(row: dict[str, float], feature_stats: dict[str, Any], is_anomaly: bool) -> list[str]:
    reasons: list[str] = []
    for name, value in row.items():
        high_watermark = feature_stats.get(name, {}).get("p95")
        if high_watermark is not None and float(value) > float(high_watermark):
            reasons.append(f"{name} exceeded trained host-window baseline")
    if reasons:
        return reasons[:5]
    if is_anomaly:
        return ["IsolationForest marked this source-host window outside the trained baseline"]
    return ["source-host window stayed within trained IsolationForest baseline"]


def _severity(score: float) -> Severity:
    if score >= 0.9:
        return "critical"
    if score >= 0.75:
        return "high"
    if score >= 0.5:
        return "medium"
    return "low"
