from pathlib import Path

from backend.app.services.input_sources import PcapInputSource
from backend.app.services.pipeline import analyze_input


class FakeRunner:
    def __init__(self, log: Path) -> None:
        self.log = log

    def run(self, network_input):
        assert network_input.kind == "pcap"
        return [self.log]


class FakeExplainer:
    def explain(self, flow, anomaly):
        from llm.explain import fallback_explanation

        return fallback_explanation(flow, anomaly)


def test_analyze_input_returns_alerts_for_suspicious_flow(tmp_path: Path) -> None:
    pcap = tmp_path / "traffic.pcap"
    pcap.write_bytes(b"pcap")
    conn_log = tmp_path / "conn.log"
    conn_log.write_text(
        '{"uid":"C1","id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.10",'
        '"id.resp_p":4444,"proto":"tcp","service":"-","duration":800,'
        '"orig_bytes":2000000,"resp_bytes":10,"missed_bytes":5,"conn_state":"REJ"}\n',
        encoding="utf-8",
    )

    report = analyze_input(PcapInputSource(pcap), runner=FakeRunner(conn_log), explainer=FakeExplainer())

    assert report.total_records == 1
    assert report.total_flows == 1
    assert len(report.alerts) == 1
    assert report.alerts[0].anomaly.is_anomaly is True
    assert report.alerts[0].explanation is not None
