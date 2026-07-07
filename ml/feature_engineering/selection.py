from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import numpy as np
import pandas as pd

from ml.feature_engineering.feature_schema import LOG1P_FEATURES, MODEL_FEATURES


@dataclass(frozen=True)
class FeatureSelectionState:
    selected_features: list[str]
    dropped_missing: list[str]
    dropped_constant: list[str]
    dropped_correlated: list[str]
    fill_values: dict[str, float]
    log1p_features: list[str]
    missing_threshold: float
    correlation_threshold: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "FeatureSelectionState":
        return cls(
            selected_features=list(payload["selected_features"]),
            dropped_missing=list(payload.get("dropped_missing", [])),
            dropped_constant=list(payload.get("dropped_constant", [])),
            dropped_correlated=list(payload.get("dropped_correlated", [])),
            fill_values={key: float(value) for key, value in payload.get("fill_values", {}).items()},
            log1p_features=list(payload.get("log1p_features", [])),
            missing_threshold=float(payload.get("missing_threshold", 0.4)),
            correlation_threshold=float(payload.get("correlation_threshold", 0.95)),
        )


def fit_transform_features(
    dataframe: pd.DataFrame,
    *,
    missing_threshold: float = 0.4,
    correlation_threshold: float = 0.95,
) -> tuple[pd.DataFrame, FeatureSelectionState]:
    prepared = _prepare_model_frame(dataframe)
    missing_ratios = prepared.isna().mean()
    dropped_missing = [feature for feature in MODEL_FEATURES if missing_ratios[feature] > missing_threshold]
    kept_after_missing = [feature for feature in MODEL_FEATURES if feature not in dropped_missing]

    fill_values = {
        feature: _finite_median(prepared[feature])
        for feature in kept_after_missing
    }
    transformed = _fill_and_log(prepared[kept_after_missing], fill_values, LOG1P_FEATURES)

    dropped_constant = [
        feature
        for feature in kept_after_missing
        if transformed[feature].nunique(dropna=False) <= 1
    ]
    kept_after_constant = [feature for feature in kept_after_missing if feature not in dropped_constant]

    dropped_correlated = _correlated_features(transformed[kept_after_constant], kept_after_constant, correlation_threshold)
    selected_features = [feature for feature in kept_after_constant if feature not in dropped_correlated]
    selected_log1p = [feature for feature in LOG1P_FEATURES if feature in selected_features]
    state = FeatureSelectionState(
        selected_features=selected_features,
        dropped_missing=dropped_missing,
        dropped_constant=dropped_constant,
        dropped_correlated=dropped_correlated,
        fill_values={feature: fill_values[feature] for feature in selected_features},
        log1p_features=selected_log1p,
        missing_threshold=missing_threshold,
        correlation_threshold=correlation_threshold,
    )
    return transformed[selected_features], state


def transform_features(dataframe: pd.DataFrame, state: FeatureSelectionState | dict[str, Any]) -> pd.DataFrame:
    selection_state = FeatureSelectionState.from_dict(state) if isinstance(state, dict) else state
    prepared = _prepare_model_frame(dataframe)
    expected = selection_state.selected_features
    fill_values = {feature: selection_state.fill_values.get(feature, 0.0) for feature in expected}
    transformed = _fill_and_log(prepared.reindex(columns=expected), fill_values, selection_state.log1p_features)
    return transformed[expected]


def _prepare_model_frame(dataframe: pd.DataFrame) -> pd.DataFrame:
    frame = dataframe.reindex(columns=MODEL_FEATURES).copy()
    for column in MODEL_FEATURES:
        frame[column] = pd.to_numeric(frame[column], errors="coerce")
    return frame.replace([np.inf, -np.inf], np.nan)


def _finite_median(series: pd.Series) -> float:
    median = series.median(skipna=True)
    if pd.isna(median) or not np.isfinite(float(median)):
        return 0.0
    return float(median)


def _fill_and_log(frame: pd.DataFrame, fill_values: dict[str, float], log1p_features: list[str]) -> pd.DataFrame:
    transformed = frame.copy()
    for feature, fill_value in fill_values.items():
        transformed[feature] = pd.to_numeric(transformed[feature], errors="coerce").fillna(fill_value)
        if feature in log1p_features:
            transformed[feature] = np.log1p(transformed[feature].clip(lower=0.0))
    return transformed


def _correlated_features(frame: pd.DataFrame, features: list[str], threshold: float) -> list[str]:
    if len(features) < 2:
        return []
    correlation = frame[features].corr(method="spearman").abs().fillna(0.0)
    dropped: list[str] = []
    for index, feature in enumerate(features):
        if feature in dropped:
            continue
        for later_feature in features[index + 1:]:
            if later_feature not in dropped and correlation.loc[feature, later_feature] > threshold:
                dropped.append(later_feature)
    return dropped
