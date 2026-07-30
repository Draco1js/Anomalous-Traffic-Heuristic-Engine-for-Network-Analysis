from __future__ import annotations

import argparse
import json
import warnings
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest

from backend.app.schemas.network import HostWindowFeature
from ml.feature_engineering.selection import FeatureSelectionState, fit_transform_features, transform_features
from ml.inference.isolation_forest import DEFAULT_MANIFEST_NAME, OBSERVATION_TYPE

SCHEMA_VERSION = 1
DEFAULT_WINDOW_SECONDS = 60


def train_isolation_forest(
    features: list[HostWindowFeature],
    output_path: Path,
    contamination: float = 0.05,
    random_state: int = 42,
    manifest_path: Path | None = None,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
    train_all_runs: bool = False,
) -> None:
    if len(features) < 10:
        raise ValueError("At least 10 host-window feature rows are required to train an IsolationForest artifact")
    if not 0 < contamination < 0.5:
        raise ValueError("contamination must be greater than 0 and less than 0.5")

    frame = pd.DataFrame([feature.model_dump() for feature in features])
    training_frame, validation_frame = (frame.copy(), frame.iloc[0:0].copy()) if train_all_runs else _split_by_run(frame)
    training_matrix, selector_state = fit_transform_features(training_frame)
    if not selector_state.selected_features:
        raise ValueError("Feature selection removed every candidate model feature")
    if not validation_frame.empty:
        transform_features(validation_frame, selector_state)

    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=random_state,
        n_jobs=-1,
    )
    training_values = training_matrix[selector_state.selected_features].to_numpy()
    model.fit(training_values)

    raw_scores = sorted(float(-score) for score in model.score_samples(training_values))
    raw_threshold = _percentile(raw_scores, 100.0 * (1.0 - contamination))
    artifact = {
        "model_type": "isolation_forest",
        "model_version": 2,
        "observation_type": OBSERVATION_TYPE,
        "window_seconds": window_seconds,
        "selected_features": selector_state.selected_features,
        "raw_threshold": raw_threshold,
        "score_min": raw_scores[0],
        "score_max": raw_scores[-1],
        "feature_stats": _feature_stats(training_matrix[selector_state.selected_features]),
        "training": {
            "rows": len(features),
            "training_rows": len(training_frame),
            "validation_rows": len(validation_frame),
            "training_runs": _run_ids(training_frame),
            "validation_runs": _run_ids(validation_frame),
            "contamination": contamination,
            "random_state": random_state,
            "train_all_runs": train_all_runs,
        },
        "model": model,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_manifest_path = manifest_path or output_path.with_name(DEFAULT_MANIFEST_NAME)
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message="Setting the shape on a NumPy array has been deprecated.*",
            category=DeprecationWarning,
        )
        joblib.dump(artifact, output_path)
    write_feature_manifest(resolved_manifest_path, selector_state, window_seconds=window_seconds)


def write_feature_manifest(path: Path, selector_state: FeatureSelectionState, *, window_seconds: int) -> None:
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "observation_type": OBSERVATION_TYPE,
        "window_seconds": window_seconds,
        "selected_features": selector_state.selected_features,
        "dropped_missing": selector_state.dropped_missing,
        "dropped_constant": selector_state.dropped_constant,
        "dropped_correlated": selector_state.dropped_correlated,
        "fill_values": selector_state.fill_values,
        "log1p_features": selector_state.log1p_features,
        "missing_threshold": selector_state.missing_threshold,
        "correlation_threshold": selector_state.correlation_threshold,
        "feature_selection": selector_state.to_dict(),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")


def load_host_window_features(path: Path) -> list[HostWindowFeature]:
    if path.suffix.lower() == ".csv":
        frame = pd.read_csv(path)
        return [HostWindowFeature(**row.dropna().to_dict()) for _, row in frame.iterrows()]
    features: list[HostWindowFeature] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                features.append(HostWindowFeature(**json.loads(line)))
            except (TypeError, json.JSONDecodeError, ValueError) as exc:
                raise ValueError(f"Invalid HostWindowFeature row at line {line_number}") from exc
    return features


def load_features_jsonl(path: Path) -> list[HostWindowFeature]:
    return load_host_window_features(path)


def _split_by_run(frame: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    run_ids = _run_ids(frame)
    if len(run_ids) < 2:
        return frame.copy(), frame.iloc[0:0].copy()
    validation_run = run_ids[-1]
    training = frame[frame["run_id"].fillna("__default__") != validation_run].copy()
    validation = frame[frame["run_id"].fillna("__default__") == validation_run].copy()
    return training, validation


def _run_ids(frame: pd.DataFrame) -> list[str]:
    if frame.empty or "run_id" not in frame:
        return []
    return sorted(str(value) for value in frame["run_id"].fillna("__default__").unique())


def _feature_stats(matrix: pd.DataFrame) -> dict[str, dict[str, float]]:
    return {
        name: {
            "p95": _percentile(sorted(float(value) for value in matrix[name]), 95.0),
            "max": float(matrix[name].max()),
        }
        for name in matrix.columns
    }


def _percentile(sorted_values: list[float], percentile: float) -> float:
    if not sorted_values:
        raise ValueError("Cannot compute percentile for an empty list")
    position = (len(sorted_values) - 1) * percentile / 100.0
    lower = int(position)
    upper = min(lower + 1, len(sorted_values) - 1)
    weight = position - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def main() -> None:
    parser = argparse.ArgumentParser(description="Train an IsolationForest anomaly model from HostWindowFeature rows.")
    parser.add_argument("--input", type=Path, required=True, help="JSONL or CSV file with HostWindowFeature rows.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("ml/artifacts/isolation_forest.joblib"),
        help="Path where the trained model artifact should be written.",
    )
    parser.add_argument(
        "--manifest-output",
        type=Path,
        default=None,
        help=f"Path where the feature manifest should be written. Defaults to {DEFAULT_MANIFEST_NAME} beside the model.",
    )
    parser.add_argument("--window-seconds", type=int, default=DEFAULT_WINDOW_SECONDS)
    parser.add_argument("--contamination", type=float, default=0.05, help="Expected anomaly ratio in the training data.")
    parser.add_argument("--random-state", type=int, default=42, help="Deterministic training seed.")
    parser.add_argument(
        "--train-all-runs",
        action="store_true",
        help="Fit on every run instead of reserving the final run for transformation validation.",
    )
    args = parser.parse_args()

    train_isolation_forest(
        load_host_window_features(args.input),
        output_path=args.output,
        manifest_path=args.manifest_output,
        contamination=args.contamination,
        random_state=args.random_state,
        window_seconds=args.window_seconds,
        train_all_runs=args.train_all_runs,
    )


if __name__ == "__main__":
    main()
