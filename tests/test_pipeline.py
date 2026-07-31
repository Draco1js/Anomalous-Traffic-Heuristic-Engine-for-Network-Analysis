from pathlib import Path

from backend.app.schemas.network import AnomalyResult, HostWindowFeature
from backend.app.services.input_sources import LiveZeekInputSource, PcapInputSource
from backend.app.services.pipeline import analyze_input
from ml.inference.model_loader import load_anomaly_model


class FakeRunner:
    def __init__(self, log: Path) -> None:
        self.log = log

    def run(self, network_input):
        assert network_input.kind == "pcap"
        return [self.log]


class FakeExplainer:
    def explain(self, context):
        from llm.explain import fallback_explanation

        return fallback_explanation(context)


class FakeLiveRunner:
    def __init__(self, log: Path) -> None:
        self.log = log

    def run(self, network_input):
        assert network_input.kind == "live_zeek"
        assert network_input.metadata["interface"] == "en0"
        return [self.log]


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


def test_analyze_input_passes_host_windows_to_behavioral_model(tmp_path: Path) -> None:
    pcap = tmp_path / "traffic.pcap"
    pcap.write_bytes(b"pcap")
    conn_log = tmp_path / "conn.log"
    conn_log.write_text(
        '{"uid":"C1","ts":10,"id.orig_h":"10.0.0.5","id.orig_p":53123,'
        '"id.resp_h":"203.0.113.10","id.resp_p":80,"proto":"tcp","service":"http",'
        '"duration":1,"orig_bytes":100,"resp_bytes":10,"conn_state":"SF"}\n'
        '{"uid":"C2","ts":20,"id.orig_h":"10.0.0.5","id.orig_p":53124,'
        '"id.resp_h":"203.0.113.11","id.resp_p":443,"proto":"tcp","service":"ssl",'
        '"duration":1,"orig_bytes":100,"resp_bytes":0,"conn_state":"REJ"}\n',
        encoding="utf-8",
    )
    model = FakeHostWindowModel()

    report = analyze_input(
        PcapInputSource(pcap),
        runner=FakeRunner(conn_log),
        model=model,
        explainer=FakeExplainer(),
    )

    assert len(model.seen) == 1
    assert isinstance(model.seen[0], HostWindowFeature)
    assert model.seen[0].unique_destination_port_count == 2
    assert report.total_flows == 2
    assert len(report.alerts) == 1
    assert report.alerts[0].flow.flow_id == "C1"
    assert report.alerts[0].anomaly.source_ip == "10.0.0.5"


def test_analyze_input_dns_only_pcap_does_not_crash(tmp_path: Path) -> None:
    pcap = tmp_path / "dns-only.pcap"
    pcap.write_bytes(b"pcap")
    dns_log = tmp_path / "dns.log"
    dns_log.write_text(
        '{"uid":"D1","ts":10,"id.orig_h":"10.0.0.5","query":"example.com",'
        '"qtype_name":"TXT","rcode_name":"NXDOMAIN"}\n',
        encoding="utf-8",
    )
    model = FakeHostWindowModel()

    report = analyze_input(
        PcapInputSource(pcap),
        runner=FakeRunner(dns_log),
        model=model,
        explainer=FakeExplainer(),
    )

    assert report.total_records == 1
    assert report.total_flows == 0
    assert len(model.seen) == 1
    assert len(report.alerts) == 1
    assert report.alerts[0].flow.source_ip == "10.0.0.5"
    assert report.alerts[0].flow.dns_query_count == 1


def test_analyze_input_flags_failed_http_session_pattern(tmp_path: Path) -> None:
    pcap = tmp_path / "session-hijack-like.pcap"
    pcap.write_bytes(b"pcap")
    conn_log = tmp_path / "conn.log"
    conn_log.write_text(
        '{"uid":"S1","ts":10,"id.orig_h":"172.16.16.164","id.orig_p":60432,'
        '"id.resp_h":"172.16.16.181","id.resp_p":80,"proto":"tcp","service":"http",'
        '"duration":0.077,"orig_bytes":1085,"resp_bytes":0,"conn_state":"S0"}\n',
        encoding="utf-8",
    )
    http_log = tmp_path / "http.log"
    http_log.write_text(
        '{"uid":"S1","ts":10.01,"id.orig_h":"172.16.16.164","method":"GET","host":"target"}\n'
        '{"uid":"S1","ts":10.02,"id.orig_h":"172.16.16.164","method":"GET","host":"target"}\n',
        encoding="utf-8",
    )
    weird_log = tmp_path / "weird.log"
    weird_log.write_text(
        '{"uid":"S1","ts":10.03,"id.orig_h":"172.16.16.164","name":"data_before_established","source":"TCP"}\n'
        '{"uid":"S1","ts":10.04,"id.orig_h":"172.16.16.164","name":"data_before_established","source":"TCP"}\n',
        encoding="utf-8",
    )

    class MultiLogRunner:
        def run(self, network_input):
            return [conn_log, http_log, weird_log]

    report = analyze_input(
        PcapInputSource(pcap),
        runner=MultiLogRunner(),
        model=load_anomaly_model(),
        explainer=FakeExplainer(),
    )

    assert len(report.alerts) == 1
    assert report.alerts[0].flow.flow_id == "S1"
    assert "HTTP session had client data but no server response" in report.alerts[0].anomaly.reasons
    assert [finding.name for finding in report.zeek_findings] == ["data_before_established", "data_before_established"]


def test_analyze_input_preserves_weird_only_packet_finding_without_fabricating_flow(tmp_path: Path) -> None:
    pcap = tmp_path / "bogus-header.pcap"
    pcap.write_bytes(b"pcap")
    weird_log = tmp_path / "weird.log"
    weird_log.write_text(
        '{"ts":1622130530.134967,"name":"ip_hdr_len_zero","source":"IP","notice":false}\n',
        encoding="utf-8",
    )
    model = FakeHostWindowModel()

    report = analyze_input(
        PcapInputSource(pcap),
        runner=FakeRunner(weird_log),
        model=model,
        explainer=FakeExplainer(),
    )

    assert report.total_records == 1
    assert report.total_flows == 0
    assert report.zeek_records[0].fields["name"] == "ip_hdr_len_zero"
    assert len(report.zeek_findings) == 1
    assert report.zeek_findings[0].name == "ip_hdr_len_zero"
    assert report.zeek_findings[0].severity == "informational"
    assert model.seen == []
    assert report.alerts == ()


def test_analyze_input_accepts_live_zeek_source_contract(tmp_path: Path) -> None:
    conn_log = tmp_path / "conn.log"
    conn_log.write_text(
        '{"uid":"L1","ts":10,"id.orig_h":"10.0.0.5","id.orig_p":53123,'
        '"id.resp_h":"203.0.113.10","id.resp_p":443,"proto":"tcp","service":"ssl",'
        '"duration":1,"orig_bytes":100,"resp_bytes":10,"conn_state":"SF"}\n',
        encoding="utf-8",
    )
    model = FakeHostWindowModel()

    report = analyze_input(
        LiveZeekInputSource("en0", duration_seconds=5),
        runner=FakeLiveRunner(conn_log),
        model=model,
        explainer=FakeExplainer(),
    )

    assert report.input.kind == "live_zeek"
    assert report.input.metadata["duration_seconds"] == 5
    assert len(model.seen) == 1
    assert report.total_flows == 1


def test_analyze_input_emits_model_results_while_live_capture_is_running(tmp_path: Path) -> None:
    conn_log = tmp_path / "conn.log"
    conn_log.write_text(
        '{"uid":"L1","ts":10,"id.orig_h":"10.0.0.5","id.orig_p":53123,'
        '"id.resp_h":"203.0.113.10","id.resp_p":443,"proto":"tcp","service":"ssl",'
        '"duration":1,"orig_bytes":100,"resp_bytes":10,"conn_state":"SF"}\n',
        encoding="utf-8",
    )

    class StreamingRunner:
        def run_with_progress(self, network_input, progress_callback):
            progress_callback([conn_log])
            with conn_log.open("a", encoding="utf-8") as handle:
                handle.write(
                    '{"uid":"L2","ts":11,"id.orig_h":"10.0.0.5","id.orig_p":53124,'
                    '"id.resp_h":"203.0.113.11","id.resp_p":80,"proto":"tcp","service":"http",'
                    '"duration":1,"orig_bytes":100,"resp_bytes":10,"conn_state":"SF"}\n'
                )
            return [conn_log]

    snapshots = []
    report = analyze_input(
        LiveZeekInputSource("en0", duration_seconds=5),
        runner=StreamingRunner(),
        model=FakeHostWindowModel(),
        explainer=FakeExplainer(),
        progress_callback=snapshots.append,
    )

    assert len(snapshots) == 2
    assert snapshots[0].total_records == 1
    assert snapshots[0].total_flows == 1
    assert len(snapshots[0].alerts) == 1
    assert snapshots[0].alerts[0].explanation is None
    assert snapshots[1].alerts[0].explanation is not None
    assert report.total_records == 2
    assert report.total_flows == 2
    assert report.alerts[0].explanation is not None


class FakeHostWindowModel:
    observation_type = "source_host_60s"

    def __init__(self) -> None:
        self.seen: list[HostWindowFeature] = []

    def predict(self, features: list[HostWindowFeature]) -> list[AnomalyResult]:
        self.seen = features
        return [
            AnomalyResult(
                flow_id=f"{feature.source_ip}:{feature.window_start}-{feature.window_end}",
                score=0.99,
                threshold=0.5,
                is_anomaly=True,
                severity="critical",
                reasons=("host-window anomaly",),
                run_id=feature.run_id,
                window_start=feature.window_start,
                window_end=feature.window_end,
                source_ip=feature.source_ip,
            )
            for feature in features
        ]
