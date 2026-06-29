import json
from pathlib import Path

from backend.app.schemas.network import FlowFeature
from ml.inference.artifact_model import JsonRuleAnomalyModel
from ml.inference.baseline import BaselineAnomalyModel
from ml.inference.model_loader import load_anomaly_model
from ml.training.train_baseline_rules import write_default_rule_artifact


def _feature(**overrides):
    data = {
        "flow_id": "C1",
        "source_ip": "10.0.0.5",
        "destination_ip": "203.0.113.10",
        "protocol": "tcp",
        "service": "unknown",
        "duration": 800.0,
        "origin_bytes": 2_000_000.0,
        "response_bytes": 10.0,
        "missed_bytes": 5.0,
        "dns_query_count": 0,
        "http_event_count": 0,
        "weird_event_count": 3,
        "unique_destination_ports": 1,
        "connection_state": "REJ",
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
                },
            }
        ),
        encoding="utf-8",
    )

    result = JsonRuleAnomalyModel.from_path(artifact_path).predict_one(_feature())

    assert result.is_anomaly is True
    assert result.severity == "critical"
    assert "large outbound transfer with small response" in result.reasons


def test_load_anomaly_model_falls_back_when_artifact_is_missing(tmp_path: Path) -> None:
    model = load_anomaly_model(tmp_path / "missing.json")

    assert isinstance(model, BaselineAnomalyModel)


def test_training_script_writes_default_rule_artifact(tmp_path: Path) -> None:
    output = tmp_path / "artifacts" / "baseline_rules.json"

    write_default_rule_artifact(output)

    artifact = json.loads(output.read_text(encoding="utf-8"))
    assert artifact["model_name"] == "json_rule_baseline"
    assert artifact["threshold"] == 0.65
