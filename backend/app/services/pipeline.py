from __future__ import annotations

from pathlib import Path
from typing import Protocol

from backend.app.schemas.network import Alert, AnalysisReport, NetworkInput, ZeekRecord
from backend.app.services.input_sources import NetworkInputSource
from backend.app.services.zeek import ZeekRunner, parse_zeek_logs
from llm.explain import GeminiExplainer
from ml.feature_engineering.features import build_flow_features
from ml.inference.model_loader import AnomalyModel, load_anomaly_model


class LogRunner(Protocol):
    def run(self, network_input: NetworkInput) -> list[Path]:
        ...


class Explainer(Protocol):
    def explain(self, flow, anomaly):
        ...


def analyze_input(
    source: NetworkInputSource,
    runner: LogRunner | None = None,
    model: AnomalyModel | None = None,
    explainer: Explainer | None = None,
) -> AnalysisReport:
    network_input = source.describe()
    runner = runner or ZeekRunner(output_root=Path("data/zeek_logs"))
    model = model or load_anomaly_model()
    explainer = explainer or GeminiExplainer()

    log_paths = runner.run(network_input)
    records: list[ZeekRecord] = parse_zeek_logs(log_paths)
    features = build_flow_features(records)
    results = model.predict(features)

    feature_by_id = {feature.flow_id: feature for feature in features}
    alerts: list[Alert] = []
    for result in results:
        if not result.is_anomaly:
            continue
        flow = feature_by_id[result.flow_id]
        alerts.append(Alert(flow=flow, anomaly=result, explanation=explainer.explain(flow, result)))

    return AnalysisReport(
        input=network_input,
        total_records=len(records),
        total_flows=len(features),
        alerts=tuple(alerts),
    )
