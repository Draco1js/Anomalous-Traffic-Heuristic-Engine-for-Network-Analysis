from pathlib import Path

from ml.evaluation.zeek_btest_corpus import classify_capture, discover_security_captures


def test_classifies_explicit_attacks_separately_from_adversarial_fixtures() -> None:
    assert classify_capture("ftp/bruteforce.pcap") == "explicit_attack"
    assert classify_capture("tls/heartbleed.pcap") == "explicit_attack"
    assert classify_capture("quic/vector-max-size-crash.pcap") == "adversarial_security"
    assert classify_capture("http/get.pcap") is None


def test_discovers_plain_and_compressed_security_captures(tmp_path: Path) -> None:
    (tmp_path / "ftp").mkdir()
    (tmp_path / "ftp" / "bruteforce.pcap").write_bytes(b"")
    (tmp_path / "trunc").mkdir()
    (tmp_path / "trunc" / "broken-truncated.pcapng.gz").write_bytes(b"")
    (tmp_path / "get.pcap").write_bytes(b"")

    captures = discover_security_captures(tmp_path)

    assert [(relative, category) for _, relative, category in captures] == [
        ("ftp/bruteforce.pcap", "explicit_attack"),
        ("trunc/broken-truncated.pcapng.gz", "adversarial_security"),
    ]
