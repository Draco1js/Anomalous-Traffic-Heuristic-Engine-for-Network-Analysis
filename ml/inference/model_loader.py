from __future__ import annotations

import json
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
    configured_path, explicit = _configured_model_path(path)
    if not configured_path.exists():
        if configured_path.suffix.lower() != ".json" and explicit:
            raise FileNotFoundError(f"Configured anomaly model artifact does not exist: {configured_path}")
        return BaselineAnomalyModel()
    if configured_path.suffix.lower() == ".json":
        try:
            return JsonRuleAnomalyModel.from_path(configured_path)
        except (OSError, ValueError, ImportError):
            return BaselineAnomalyModel()
    return IsolationForestAnomalyModel.from_path(configured_path)


def anomaly_model_status(path: Path | None = None) -> dict:
    configured_path, explicit = _configured_model_path(path)
    base_status = {
        "configured_path": str(configured_path),
        "source": "configured" if explicit else "default",
        "exists": configured_path.exists(),
        "healthy": True,
    }

    if not configured_path.exists():
        if configured_path.suffix.lower() == ".json" and not explicit:
            return {
                **base_status,
                "model_type": "deterministic_baseline",
                "observation_type": "flow",
                "mode": "fallback",
                "error": None,
                "selected_features": [],
                "training": None,
            }
        return {
            **base_status,
            "healthy": False,
            "model_type": "missing",
            "observation_type": None,
            "mode": "unavailable",
            "error": f"Configured anomaly model artifact does not exist: {configured_path}",
            "selected_features": [],
            "training": None,
        }

    if configured_path.suffix.lower() == ".json":
        return _json_model_status(configured_path, base_status)
    return _isolation_forest_status(configured_path, base_status)


def _configured_model_path(path: Path | None = None) -> tuple[Path, bool]:
    if path is not None:
        return path, True
    raw_path = os.getenv("ANOMALY_MODEL_PATH", "").strip()
    if raw_path:
        return Path(raw_path), True
    return DEFAULT_MODEL_PATH, False


def _json_model_status(configured_path: Path, base_status: dict) -> dict:
    try:
        with configured_path.open("r", encoding="utf-8") as handle:
            artifact = json.load(handle)
        rules = artifact.get("rules", {})
        return {
            **base_status,
            "model_type": artifact.get("model_name", "json_rule_baseline"),
            "model_version": artifact.get("model_version"),
            "observation_type": "flow",
            "mode": "rule_baseline",
            "threshold": artifact.get("threshold"),
            "rule_count": len(rules) if isinstance(rules, dict) else 0,
            "selected_features": [],
            "training": None,
            "error": None,
        }
    except (OSError, ValueError, ImportError) as exc:
        return {
            **base_status,
            "healthy": False,
            "model_type": "json_rule_baseline",
            "observation_type": "flow",
            "mode": "unavailable",
            "selected_features": [],
            "training": None,
            "error": str(exc),
        }


def _isolation_forest_status(configured_path: Path, base_status: dict) -> dict:
    try:
        model = IsolationForestAnomalyModel.from_path(configured_path)
    except Exception as exc:
        return {
            **base_status,
            "healthy": False,
            "model_type": "isolation_forest",
            "observation_type": None,
            "mode": "unavailable",
            "selected_features": [],
            "training": None,
            "error": str(exc),
        }
    return {
        **base_status,
        "model_type": model.artifact.get("model_type", "isolation_forest"),
        "model_version": model.artifact.get("model_version"),
        "observation_type": model.manifest.get("observation_type"),
        "mode": "trained_isolation_forest",
        "threshold": model.threshold,
        "raw_threshold": model.raw_threshold,
        "window_seconds": model.manifest.get("window_seconds"),
        "selected_features": model.selected_features,
        "training": model.artifact.get("training"),
        "error": None,
    }
