from pathlib import Path
from shutil import which

import pytest

from backend.app.schemas.network import NetworkInput
from backend.app.services.zeek import ZeekRunner, parse_zeek_logs
from ml.feature_engineering.features import build_flow_features, build_host_window_features


FIXTURE = Path("tests/fixtures/pcaps/dns_query.pcap")
SUPPLIED_FIXTURES = (
    ("arppoison.pcapng", {"conn", "dns", "http", "weird"}),
    ("ip-bogus-header-len.pcap", {"weird"}),
    ("rat.pcap", {"conn", "dns", "http", "weird"}),
    ("sessionhijacking.pcapng", {"conn", "http", "weird"}),
)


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


@pytest.mark.parametrize(("filename", "expected_logs"), SUPPLIED_FIXTURES)
@pytest.mark.skipif(which("zeek") is None, reason="Zeek CLI is required to validate supplied PCAP fixtures")
def test_supplied_pcap_fixtures_produce_expected_zeek_records(
    filename: str,
    expected_logs: set[str],
    tmp_path: Path,
) -> None:
    fixture = FIXTURE.parent / filename
    runner = ZeekRunner(output_root=tmp_path / "zeek")

    log_paths = runner.run(NetworkInput(kind="pcap", location=fixture, display_name=fixture.name))
    records = parse_zeek_logs(log_paths)
    log_types = {record.log_type for record in records}

    assert expected_logs <= log_types
    assert records
    flow_features = build_flow_features(records)
    host_window_features = build_host_window_features(records, run_id=filename)
    if "conn" in expected_logs:
        assert flow_features
        assert host_window_features
    else:
        assert flow_features == []
        assert host_window_features == []
        assert records[0].fields["name"] == "ip_hdr_len_zero"
