import json
from pathlib import Path

import pytest

from backend.app.schemas.network import FlowFeature, HostWindowFeature
from ml.inference.artifact_model import JsonRuleAnomalyModel
from ml.inference.baseline import BaselineAnomalyModel
from ml.inference.isolation_forest import IsolationForestAnomalyModel, IsolationForestArtifactError
from ml.inference.model_loader import anomaly_model_status, load_anomaly_model
from ml.training.train_baseline_rules import write_default_rule_artifact
from ml.training.train_isolation_forest import load_features_jsonl, train_isolation_forest


def _feature(**overrides):
    data = {
        "flow_id": "C1",
        "timestamp": 0.0,
        "source_ip": "10.0.0.5",
        "destination_ip": "203.0.113.10",
        "source_port": 12345,
        "destination_port": 443,
        "protocol": "tcp",
        "service": "unknown",
        "connection_state": "REJ",
        "duration": 800.0,
        "origin_bytes": 2_000_000.0,
        "response_bytes": 10.0,
        "total_bytes": 2_000_010.0,
        "outbound_inbound_ratio": 200_000.0,
        "missed_bytes": 5.0,
        "origin_packets": 10.0,
        "response_packets": 1.0,
        "total_packets": 11.0,
        "dns_query_count": 0,
        "http_event_count": 0,
        "weird_event_count": 3,
    }
    data.update(overrides)
    return FlowFeature(**data)


def test_json_rule_model_scores_suspicious_flow(tmp_path: Path) -> None:
    artifact_path = tmp_path / "model.json"
    artifact_path.write_text(
        json.dumps(
            {
                "threshold": 0.65,
                "rules": {
                    "unusual_connection_state": {"allowed_states": ["SF"], "weight": 0.2},
                    "zeek_weird_events": {"weight_per_event": 0.12, "max_weight": 0.35},
                    "missed_bytes": {"weight": 0.15},
                    "large_outbound_small_response": {
                        "origin_bytes_min": 1000000,
                        "response_bytes_max": 1000,
                        "weight": 0.2,
                    },
                    "unknown_service": {"weight": 0.1},
                    "long_lived_connection": {"duration_min": 600, "weight": 0.1},
                    "failed_http_no_response": {
                        "states": ["S0", "SH"],
                        "http_event_count_min": 1,
                        "response_bytes_max": 0,
                        "weight": 0.25,
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    result = JsonRuleAnomalyModel.from_path(artifact_path).predict_one(_feature())

    assert result.is_anomaly is True
    assert result.severity == "critical"
    assert "large outbound transfer with small response" in result.reasons


def test_json_rule_model_scores_failed_http_no_response() -> None:
    result = JsonRuleAnomalyModel.from_path(Path("ml/models/baseline_rules.json")).predict_one(
        _feature(
            service="http",
            connection_state="S0",
            response_bytes=0,
            http_event_count=2,
            weird_event_count=2,
        )
    )

    assert result.is_anomaly is True
    assert "HTTP session had client data but no server response" in result.reasons


def test_load_anomaly_model_falls_back_when_artifact_is_missing(tmp_path: Path) -> None:
    model = load_anomaly_model(tmp_path / "missing.json")

    assert isinstance(model, BaselineAnomalyModel)


def test_isolation_forest_artifact_scores_host_window_with_saved_manifest(tmp_path: Path) -> None:
    output = tmp_path / "isolation_forest.joblib"

    train_isolation_forest(_normal_training_features(), output, contamination=0.1, random_state=7)

    manifest_path = tmp_path / "feature_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    model = load_anomaly_model(output)
    result = model.predict([
        _host_window_feature(
            run_id="run-test",
            source_ip="10.0.0.99",
            connection_count=80,
            unique_destination_port_count=80,
            failed_connection_count=70,
            failed_connection_ratio=0.875,
            total_origin_bytes=50_000_000.0,
            total_bytes=50_000_000.0,
            weird_event_count=20,
        )
    ])[0]

    assert isinstance(model, IsolationForestAnomalyModel)
    assert manifest["observation_type"] == "source_host_60s"
    assert manifest["window_seconds"] == 60
    assert manifest["selected_features"] == model.selected_features
    assert 0.0 <= result.score <= 1.0
    assert result.threshold > 0.0
    assert result.source_ip == "10.0.0.99"
    assert any("trained host-window baseline" in reason or "trained baseline" in reason for reason in result.reasons)


def test_isolation_forest_reload_preserves_selected_feature_order(tmp_path: Path) -> None:
    output = tmp_path / "isolation_forest.joblib"
    train_isolation_forest(_normal_training_features(), output, contamination=0.1, random_state=7)

    first = IsolationForestAnomalyModel.from_path(output)
    second = IsolationForestAnomalyModel.from_path(output)
    scores = second.predict(_normal_training_features()[:3])

    assert second.selected_features == first.selected_features
    assert len(scores) == 3
    assert all(result.source_ip for result in scores)


def test_model_status_reports_trained_isolation_forest(tmp_path: Path) -> None:
    output = tmp_path / "isolation_forest.joblib"
    train_isolation_forest(_normal_training_features(), output, contamination=0.1, random_state=7)

    status = anomaly_model_status(output)

    assert status["healthy"] is True
    assert status["mode"] == "trained_isolation_forest"
    assert status["observation_type"] == "source_host_60s"
    assert status["window_seconds"] == 60
    assert status["selected_features"]
    assert status["training"]["training_rows"] > 0


def test_train_all_runs_fits_every_observation(tmp_path: Path) -> None:
    output = tmp_path / "isolation_forest.joblib"
    features = _normal_training_features()

    train_isolation_forest(
        features,
        output,
        contamination=0.1,
        random_state=7,
        train_all_runs=True,
    )

    training = anomaly_model_status(output)["training"]
    assert training["rows"] == len(features)
    assert training["training_rows"] == len(features)
    assert training["validation_rows"] == 0
    assert training["train_all_runs"] is True


def test_isolation_forest_requires_matching_feature_manifest(tmp_path: Path) -> None:
    output = tmp_path / "isolation_forest.joblib"
    train_isolation_forest(_normal_training_features(), output, contamination=0.1, random_state=7)
    (tmp_path / "feature_manifest.json").unlink()

    with pytest.raises(IsolationForestArtifactError, match="Missing feature manifest"):
        IsolationForestAnomalyModel.from_path(output)


def test_isolation_forest_rejects_incompatible_manifest(tmp_path: Path) -> None:
    output = tmp_path / "isolation_forest.joblib"
    train_isolation_forest(_normal_training_features(), output, contamination=0.1, random_state=7)
    manifest_path = tmp_path / "feature_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["observation_type"] = "flow"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(IsolationForestArtifactError, match="observation_type"):
        IsolationForestAnomalyModel.from_path(output)


def test_load_features_jsonl_reads_host_window_features(tmp_path: Path) -> None:
    path = tmp_path / "features.jsonl"
    path.write_text(json.dumps(_host_window_feature().model_dump()), encoding="utf-8")

    features = load_features_jsonl(path)

    assert len(features) == 1
    assert features[0].source_ip == "10.0.0.5"


def test_training_script_writes_default_rule_artifact(tmp_path: Path) -> None:
    output = tmp_path / "artifacts" / "baseline_rules.json"

    write_default_rule_artifact(output)

    artifact = json.loads(output.read_text(encoding="utf-8"))
    assert artifact["model_name"] == "json_rule_baseline"
    assert artifact["threshold"] == 0.65


def _normal_training_features() -> list[HostWindowFeature]:
    return [
        _host_window_feature(
            run_id="run-a" if index < 30 else "run-b",
            source_ip=f"10.0.0.{index % 5 + 1}",
            window_start=float(index * 60),
            window_end=float(index * 60 + 60),
            connection_count=2 + (index % 3),
            unique_destination_ip_count=1 + (index % 2),
            unique_destination_port_count=1 + (index % 3),
            total_origin_bytes=100.0 + index * 10,
            total_response_bytes=200.0 + index * 8,
            total_bytes=300.0 + index * 18,
            dns_query_count=1 if index % 2 else 0,
            http_event_count=0 if index % 2 else 1,
            weird_event_count=0,
        )
        for index in range(40)
    ]


def _host_window_feature(**overrides) -> HostWindowFeature:
    data = {
        "run_id": "run-a",
        "window_start": 0.0,
        "window_end": 60.0,
        "source_ip": "10.0.0.5",
        "connection_count": 2,
        "unique_destination_ip_count": 1,
        "unique_destination_port_count": 1,
        "unique_service_count": 1,
        "failed_connection_count": 0,
        "failed_connection_ratio": 0.0,
        "rejected_connection_ratio": 0.0,
        "short_connection_ratio": 0.5,
        "zero_response_ratio": 0.0,
        "total_origin_bytes": 100.0,
        "total_response_bytes": 200.0,
        "total_bytes": 300.0,
        "outbound_inbound_byte_ratio": 0.5,
        "mean_connection_duration": 1.0,
        "maximum_connection_duration": 2.0,
        "mean_interarrival_time": 5.0,
        "interarrival_coefficient_of_variation": 0.0,
        "dns_query_count": 1,
        "unique_dns_query_count": 1,
        "nxdomain_ratio": 0.0,
        "mean_dns_query_length": 11.0,
        "maximum_dns_query_length": 11,
        "mean_dns_query_entropy": 2.5,
        "maximum_dns_query_entropy": 2.5,
        "txt_query_ratio": 0.0,
        "dns_to_connection_ratio": 0.5,
        "http_event_count": 0,
        "weird_event_count": 0,
    }
    data.update(overrides)
    return HostWindowFeature(**data)
