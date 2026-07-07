from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol

from backend.app.schemas.network import AnomalyResult
from ml.inference.artifact_model import JsonRuleAnomalyModel
from ml.inference.baseline import BaselineAnomalyModel
from ml.inference.isolation_forest import IsolationForestAnomalyModel


class AnomalyModel(Protocol):
    def predict(self, features) -> list[AnomalyResult]:
        ...


DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "baseline_rules.json"


def load_anomaly_model(path: Path | None = None) -> AnomalyModel:
    configured_path = path or Path(os.getenv("ANOMALY_MODEL_PATH", DEFAULT_MODEL_PATH))
    if not configured_path.exists():
        if configured_path.suffix.lower() != ".json" and (path is not None or os.getenv("ANOMALY_MODEL_PATH")):
            raise FileNotFoundError(f"Configured anomaly model artifact does not exist: {configured_path}")
        return BaselineAnomalyModel()
    if configured_path.suffix.lower() == ".json":
        try:
            return JsonRuleAnomalyModel.from_path(configured_path)
        except (OSError, ValueError, ImportError):
            return BaselineAnomalyModel()
    return IsolationForestAnomalyModel.from_path(configured_path)
