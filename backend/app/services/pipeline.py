from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Callable, Protocol

from backend.app.schemas.network import (
    Alert,
    AlertExplanationContext,
    AnalysisReport,
    FlowFeature,
    HostWindowFeature,
    LlmExplanation,
    NetworkInput,
    ZeekRecord,
)
from backend.app.services.findings import extract_zeek_findings
from backend.app.services.input_sources import NetworkInputSource
from backend.app.services.zeek import ZeekRunner, parse_zeek_logs
from llm.context import build_alert_explanation_context
from llm.explain import OpenRouterExplainer
from ml.feature_engineering.features import build_flow_features, build_host_window_features
from ml.inference.behavioral import detect_behavioral_anomalies
from ml.inference.model_loader import AnomalyModel, load_anomaly_model


class LogRunner(Protocol):
    def run(self, network_input: NetworkInput) -> list[Path]:
        ...


class Explainer(Protocol):
    def explain(self, context: AlertExplanationContext):
        ...


ReportProgressCallback = Callable[[AnalysisReport], None]


def analyze_input(
    source: NetworkInputSource,
    runner: LogRunner | None = None,
    model: AnomalyModel | None = None,
    explainer: Explainer | None = None,
    progress_callback: ReportProgressCallback | None = None,
) -> AnalysisReport:
    network_input = source.describe()
    runner = runner or ZeekRunner(output_root=Path("data/zeek_logs"))
    model = model or load_anomaly_model()
    explainer = explainer or OpenRouterExplainer()
    explanation_cache: dict[str, tuple[str, LlmExplanation]] = {}

    run_with_progress = getattr(runner, "run_with_progress", None)
    if network_input.kind == "live_zeek" and progress_callback is not None and callable(run_with_progress):
        def emit_progress(paths: list[Path]) -> None:
            partial_report = _build_report(
                network_input,
                paths,
                model,
                allow_trailing_partial=True,
            )
            cached_report, _ = _attach_explanations(
                partial_report,
                model,
                explainer,
                explanation_cache,
                generate_missing=False,
            )
            progress_callback(cached_report)
            explained_report, generated = _attach_explanations(
                partial_report,
                model,
                explainer,
                explanation_cache,
                generate_missing=True,
            )
            if generated:
                progress_callback(explained_report)

        log_paths = run_with_progress(
            network_input,
            emit_progress,
        )
    else:
        log_paths = runner.run(network_input)

    final_report = _build_report(network_input, log_paths, model)
    return _attach_explanations(
        final_report,
        model,
        explainer,
        explanation_cache,
        generate_missing=True,
        force_refresh=True,
    )[0]


def _build_report(
    network_input: NetworkInput,
    log_paths: list[Path],
    model: AnomalyModel,
    *,
    allow_trailing_partial: bool = False,
) -> AnalysisReport:
    records: list[ZeekRecord] = parse_zeek_logs(log_paths, allow_trailing_partial=allow_trailing_partial)
    zeek_findings = extract_zeek_findings(records)
    flow_features = build_flow_features(records)
    host_window_features = build_host_window_features(records, run_id=network_input.display_name)
    if _uses_host_window_observations(model):
        results = model.predict(host_window_features)
    else:
        results = model.predict(flow_features)
    results = _merge_behavioral_results(
        results,
        detect_behavioral_anomalies(flow_features, run_id=network_input.display_name),
    )

    feature_by_id = {feature.flow_id: feature for feature in flow_features}
    alerts: list[Alert] = []
    for result in results:
        if not result.is_anomaly:
            continue
        flow = _flow_for_result(result, feature_by_id, flow_features, host_window_features)
        alerts.append(Alert(flow=flow, anomaly=result))

    return AnalysisReport(
        input=network_input,
        total_records=len(records),
        total_flows=len(flow_features),
        alerts=tuple(alerts),
        zeek_logs=tuple(str(path) for path in log_paths),
        zeek_records=tuple(records),
        zeek_findings=zeek_findings,
        flow_features=tuple(flow_features),
        host_window_features=tuple(host_window_features),
    )


def _attach_explanations(
    report: AnalysisReport,
    model: AnomalyModel,
    explainer: Explainer,
    cache: dict[str, tuple[str, LlmExplanation]],
    *,
    generate_missing: bool,
    force_refresh: bool = False,
) -> tuple[AnalysisReport, bool]:
    generated = False
    alerts: list[Alert] = []
    for alert in report.alerts:
        context = build_alert_explanation_context(
            alert.flow,
            alert.anomaly,
            flow_features=list(report.flow_features),
            host_window_features=list(report.host_window_features),
            zeek_findings=report.zeek_findings,
            model=model,
        )
        cache_key = _anomaly_cache_key(alert)
        fingerprint = _context_fingerprint(context)
        cached = cache.get(cache_key)
        explanation = cached[1] if cached else None
        should_generate = generate_missing and (
            explanation is None
            or force_refresh
            or cached is not None
            and cached[0] != fingerprint
        )
        if should_generate:
            explanation = explainer.explain(context)
            cache[cache_key] = (fingerprint, explanation)
            generated = True
        alerts.append(replace(alert, explanation=explanation))
    return replace(report, alerts=tuple(alerts)), generated


def _anomaly_cache_key(alert: Alert) -> str:
    anomaly = alert.anomaly
    return "|".join(
        [
            anomaly.flow_id,
            anomaly.source_ip or "",
            str(anomaly.window_start or ""),
            str(anomaly.window_end or ""),
        ]
    )


def _context_fingerprint(context: AlertExplanationContext) -> str:
    summary = context.context_summary
    material = {
        "category": context.assessment.category if context.assessment else "unknown",
        "severity": context.anomaly.severity,
        "connection_count_bucket": int(summary.get("connection_count") or 0) // 25,
        "http_event_count_bucket": int(summary.get("http_event_count") or 0) // 25,
        "failed_connection_count_bucket": int(summary.get("failed_connection_count") or 0) // 10,
        "source_count": summary.get("sources_targeting_dominant_endpoint"),
        "baseline_features": [item.feature for item in context.baseline_comparisons],
        "finding_names": [item.name for item in context.correlated_findings],
    }
    return json.dumps(material, sort_keys=True)


def _merge_behavioral_results(model_results, behavioral_results):
    behavioral_keys = {
        (result.source_ip, result.window_start, result.window_end)
        for result in behavioral_results
    }
    retained = [
        result
        for result in model_results
        if not result.is_anomaly
        or (result.source_ip, result.window_start, result.window_end) not in behavioral_keys
    ]
    return [*retained, *behavioral_results]


def _uses_host_window_observations(model: AnomalyModel) -> bool:
    return getattr(model, "observation_type", None) == "source_host_60s"


def _flow_for_result(
    result,
    feature_by_id: dict[str, FlowFeature],
    flow_features: list[FlowFeature],
    host_window_features: list[HostWindowFeature],
) -> FlowFeature:
    if result.flow_id in feature_by_id:
        return feature_by_id[result.flow_id]
    related = [
        feature
        for feature in flow_features
        if result.source_ip
        and feature.source_ip == result.source_ip
        and result.window_start is not None
        and result.window_end is not None
        and result.window_start <= feature.timestamp < result.window_end
    ]
    if related:
        return max(related, key=lambda feature: (feature.weird_event_count, feature.origin_bytes + feature.response_bytes))
    host_window = next(
        (
            feature
            for feature in host_window_features
            if feature.source_ip == result.source_ip
            and feature.window_start == result.window_start
            and feature.window_end == result.window_end
        ),
        None,
    )
    return _synthetic_flow_evidence(result, host_window)


def _synthetic_flow_evidence(result, host_window: HostWindowFeature | None) -> FlowFeature:
    return FlowFeature(
        flow_id=result.flow_id,
        timestamp=result.window_start or 0.0,
        source_ip=result.source_ip or "unknown",
        destination_ip="unknown",
        source_port=0,
        destination_port=0,
        protocol="unknown",
        service="unknown",
        connection_state="unknown",
        duration=0.0,
        origin_bytes=host_window.total_origin_bytes if host_window else 0.0,
        response_bytes=host_window.total_response_bytes if host_window else 0.0,
        total_bytes=host_window.total_bytes if host_window else 0.0,
        outbound_inbound_ratio=host_window.outbound_inbound_byte_ratio if host_window else 0.0,
        missed_bytes=0.0,
        origin_packets=0.0,
        response_packets=0.0,
        total_packets=0.0,
        dns_query_count=host_window.dns_query_count if host_window else 0,
        http_event_count=host_window.http_event_count if host_window else 0,
        weird_event_count=host_window.weird_event_count if host_window else 0,
    )
