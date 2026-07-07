from pathlib import Path

import pytest

from backend.app.services.input_sources import LiveZeekInputSource, PcapInputSource


def test_pcap_input_source_accepts_pcap(tmp_path: Path) -> None:
    pcap = tmp_path / "traffic.pcap"
    pcap.write_bytes(b"pcap")

    network_input = PcapInputSource(pcap).describe()

    assert network_input.kind == "pcap"
    assert network_input.location == pcap
    assert network_input.display_name == "traffic.pcap"


def test_pcap_input_source_rejects_non_pcap(tmp_path: Path) -> None:
    text_file = tmp_path / "traffic.txt"
    text_file.write_text("not a pcap", encoding="utf-8")

    with pytest.raises(ValueError, match="Only .pcap and .pcapng"):
        PcapInputSource(text_file).describe()


def test_live_zeek_input_source_describes_future_live_input() -> None:
    network_input = LiveZeekInputSource("eth0", duration_seconds=30).describe()

    assert network_input.kind == "live_zeek"
    assert network_input.location == "eth0"
    assert network_input.metadata == {"interface": "eth0", "duration_seconds": 30}


def test_live_zeek_input_source_rejects_invalid_duration() -> None:
    with pytest.raises(ValueError, match="duration"):
        LiveZeekInputSource("eth0", duration_seconds=0).describe()
