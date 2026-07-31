import math
from types import SimpleNamespace

from backend.app.schemas.network import AnomalyResult, ZeekRecord
from llm.context import build_alert_explanation_context
from llm.explain import fallback_explanation
from ml.feature_engineering.features import build_flow_features, build_host_window_features


def test_http_burst_context_is_grounded_and_not_mislabeled_as_ddos() -> None:
    records: list[ZeekRecord] = []
    for index in range(60):
        uid = f"C{index}"
        timestamp = 10.0 + index * 0.05
        records.append(
            ZeekRecord(
                log_type="conn",
                fields={
                    "uid": uid,
                    "ts": timestamp,
                    "id.orig_h": "192.168.0.205",
                    "id.orig_p": 50_000 + index,
                    "id.resp_h": "192.168.0.250",
                    "id.resp_p": 8080,
                    "proto": "tcp",
                    "service": "http" if index >= 10 else "-",
                    "duration": 0.02,
                    "orig_bytes": 90 if index >= 10 else 0,
                    "resp_bytes": 1_005 if index >= 10 else 0,
                    "conn_state": "SF" if index >= 10 else "S0",
                },
            )
        )
        if index >= 10:
            records.append(
                ZeekRecord(
                    log_type="http",
                    fields={
                        "uid": uid,
                        "ts": timestamp + 0.005,
                        "id.orig_h": "192.168.0.205",
                        "id.resp_h": "192.168.0.250",
                    },
                )
            )

    flows = build_flow_features(records)
    windows = build_host_window_features(records, run_id="live:en0")
    anomaly = AnomalyResult(
        flow_id="192.168.0.205:0-60",
        score=0.466,
        threshold=0.4027,
        is_anomaly=True,
        severity="low",
        reasons=(
            "failed_connection_count exceeded trained host-window baseline",
            "http_event_count exceeded trained host-window baseline",
        ),
        run_id="live:en0",
        window_start=0,
        window_end=60,
        source_ip="192.168.0.205",
    )
    model = SimpleNamespace(
        feature_stats={
            "connection_count": {"p95": math.log1p(9)},
            "http_event_count": {"p95": math.log1p(5)},
        },
        selector_state=SimpleNamespace(log1p_features=["connection_count", "http_event_count"]),
    )

    context = build_alert_explanation_context(
        flows[-1],
        anomaly,
        flow_features=flows,
        host_window_features=windows,
        zeek_findings=(),
        model=model,
    )
    explanation = fallback_explanation(context)

    assert context.assessment is not None
    assert context.assessment.category == "possible single-source HTTP DoS"
    assert context.context_summary["connection_count"] == 60
    assert context.context_summary["http_event_count"] == 50
    assert context.context_summary["sources_targeting_dominant_endpoint"] == 1
    assert context.baseline_comparisons[0].observed > context.baseline_comparisons[0].baseline_p95
    assert any("does not establish DDoS" in item for item in explanation.limitations)
    assert explanation.context_summary["connections_per_second"] > 10
    assert "possible single-source HTTP DoS" in explanation.summary
