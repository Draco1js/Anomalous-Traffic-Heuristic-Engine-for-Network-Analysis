from __future__ import annotations

import argparse
import json
import warnings
from pathlib import Path

import joblib
from sklearn.ensemble import IsolationForest

from backend.app.schemas.network import FlowFeature
from ml.inference.isolation_forest import FEATURE_NAMES, feature_vector


def train_isolation_forest(
    features: list[FlowFeature],
    output_path: Path,
    contamination: float = 0.05,
    random_state: int = 42,
) -> None:
    if len(features) < 10:
        raise ValueError("At least 10 flow feature rows are required to train an IsolationForest artifact")
    if not 0 < contamination < 0.5:
        raise ValueError("contamination must be greater than 0 and less than 0.5")

    matrix = [feature_vector(feature) for feature in features]
    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=random_state,
        n_jobs=-1,
    )
    model.fit(matrix)

    raw_scores = sorted(float(-score) for score in model.score_samples(matrix))
    raw_threshold = _percentile(raw_scores, 100.0 * (1.0 - contamination))
    artifact = {
        "model_type": "isolation_forest",
        "model_version": 1,
        "feature_names": FEATURE_NAMES,
        "raw_threshold": raw_threshold,
        "score_min": raw_scores[0],
        "score_max": raw_scores[-1],
        "feature_stats": _feature_stats(matrix),
        "training": {
            "rows": len(features),
            "contamination": contamination,
            "random_state": random_state,
        },
        "model": model,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message="Setting the shape on a NumPy array has been deprecated.*",
            category=DeprecationWarning,
        )
        joblib.dump(artifact, output_path)


def load_features_jsonl(path: Path) -> list[FlowFeature]:
    features: list[FlowFeature] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                features.append(FlowFeature(**json.loads(line)))
            except (TypeError, json.JSONDecodeError) as exc:
                raise ValueError(f"Invalid FlowFeature JSONL row at line {line_number}") from exc
    return features


def _feature_stats(matrix: list[list[float]]) -> dict[str, dict[str, float]]:
    columns = list(zip(*matrix, strict=True))
    return {
        name: {
            "p95": _percentile(sorted(float(value) for value in column), 95.0),
            "max": max(float(value) for value in column),
        }
        for name, column in zip(FEATURE_NAMES, columns, strict=True)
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
    parser = argparse.ArgumentParser(description="Train an IsolationForest anomaly model from FlowFeature JSONL.")
    parser.add_argument("--input", type=Path, required=True, help="JSONL file with one FlowFeature object per line.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("ml/artifacts/isolation_forest.joblib"),
        help="Path where the trained model artifact should be written.",
    )
    parser.add_argument("--contamination", type=float, default=0.05, help="Expected anomaly ratio in the training data.")
    parser.add_argument("--random-state", type=int, default=42, help="Deterministic training seed.")
    args = parser.parse_args()

    train_isolation_forest(
        load_features_jsonl(args.input),
        output_path=args.output,
        contamination=args.contamination,
        random_state=args.random_state,
    )


if __name__ == "__main__":
    main()
