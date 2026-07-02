from pathlib import Path
from shutil import which

import pytest

from backend.app.schemas.network import NetworkInput
from backend.app.services.zeek import ZeekRunner, parse_zeek_logs
from ml.feature_engineering.features import build_flow_features


FIXTURE = Path("tests/fixtures/pcaps/dns_query.pcap")


@pytest.mark.skipif(which("zeek") is None, reason="Zeek CLI is required to validate the sample PCAP fixture")
def test_sample_pcap_fixture_produces_zeek_features(tmp_path: Path) -> None:
    runner = ZeekRunner(output_root=tmp_path / "zeek")

    log_paths = runner.run(NetworkInput(kind="pcap", location=FIXTURE, display_name=FIXTURE.name))
    records = parse_zeek_logs(log_paths)
    features = build_flow_features(records)

    assert {record.log_type for record in records} >= {"conn", "dns"}
    assert len(features) == 1
    assert features[0].source_ip == "10.0.0.5"
    assert features[0].destination_ip == "8.8.8.8"
    assert features[0].dns_query_count == 1
