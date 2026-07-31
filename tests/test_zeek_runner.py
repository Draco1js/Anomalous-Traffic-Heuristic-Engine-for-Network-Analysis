from pathlib import Path
import subprocess

import pytest

from backend.app.schemas.network import NetworkInput
from backend.app.services.zeek import ZeekRunner, list_capture_interfaces, parse_zeek_json_log


def test_capture_interfaces_are_filtered_and_loopback_is_last(monkeypatch) -> None:
    monkeypatch.setattr(
        "backend.app.services.zeek.socket.if_nameindex",
        lambda: [(1, "lo"), (2, "eth0"), (3, "bad interface"), (4, "zt0"), (5, "erspan0")],
    )

    assert list_capture_interfaces() == ["eth0", "erspan0", "zt0", "lo"]


def test_capture_interface_discovery_handles_os_errors(monkeypatch) -> None:
    def fail():
        raise OSError("interface discovery failed")

    monkeypatch.setattr("backend.app.services.zeek.socket.if_nameindex", fail)

    assert list_capture_interfaces() == []


def test_zeek_runner_runs_bounded_live_capture(monkeypatch, tmp_path: Path) -> None:
    started: dict[str, object] = {}

    class FakeProcess:
        returncode = 0

        def __init__(self, command, cwd, stdout, stderr, text) -> None:
            started["command"] = command
            started["cwd"] = cwd
            Path(cwd, "conn.log").write_text('{"uid":"C1","id.orig_h":"10.0.0.5"}\n', encoding="utf-8")

        def communicate(self, timeout=None):
            started["timeout"] = timeout
            return "", ""

    monkeypatch.setattr("backend.app.services.zeek.shutil.which", lambda name: "/usr/local/bin/zeek")
    monkeypatch.setattr("backend.app.services.zeek.subprocess.Popen", FakeProcess)

    log_paths = ZeekRunner(output_root=tmp_path / "zeek").run(
        NetworkInput(
            kind="live_zeek",
            location="en0",
            display_name="live:en0",
            metadata={"interface": "en0", "duration_seconds": 5},
        )
    )

    assert started["command"] == ["/usr/local/bin/zeek", "-i", "en0", "LogAscii::use_json=T"]
    assert started["timeout"] == 5
    assert len(log_paths) == 1
    assert log_paths[0].name == "conn.log"


def test_zeek_runner_emits_changed_logs_during_live_capture(monkeypatch, tmp_path: Path) -> None:
    snapshots: list[list[Path]] = []

    class FakeProcess:
        returncode = 0

        def __init__(self, command, cwd, stdout, stderr, text) -> None:
            self.cwd = Path(cwd)
            self.calls = 0

        def communicate(self, timeout=None):
            self.calls += 1
            if self.calls == 1:
                (self.cwd / "conn.log").write_text(
                    '{"uid":"C1","id.orig_h":"10.0.0.5"}\n',
                    encoding="utf-8",
                )
                raise subprocess.TimeoutExpired("zeek", timeout)
            return "", ""

    monkeypatch.setattr("backend.app.services.zeek.shutil.which", lambda name: "/usr/local/bin/zeek")
    monkeypatch.setattr("backend.app.services.zeek.subprocess.Popen", FakeProcess)

    log_paths = ZeekRunner(
        output_root=tmp_path / "zeek",
        progress_interval_seconds=0.01,
    ).run_with_progress(
        NetworkInput(
            kind="live_zeek",
            location="en0",
            display_name="live:en0",
            metadata={"interface": "en0", "duration_seconds": 5},
        ),
        snapshots.append,
    )

    assert len(snapshots) == 1
    assert snapshots[0][0].name == "conn.log"
    assert log_paths == snapshots[0]


def test_partial_live_log_ignores_only_an_incomplete_trailing_record(tmp_path: Path) -> None:
    conn_log = tmp_path / "conn.log"
    conn_log.write_text(
        '{"uid":"C1","id.orig_h":"10.0.0.5"}\n{"uid":"C2"',
        encoding="utf-8",
    )

    records = parse_zeek_json_log(conn_log, allow_trailing_partial=True)

    assert [record.fields["uid"] for record in records] == ["C1"]
    with pytest.raises(ValueError, match="Invalid JSON"):
        parse_zeek_json_log(conn_log)


def test_zeek_runner_rejects_unsafe_live_interface(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr("backend.app.services.zeek.shutil.which", lambda name: "/usr/local/bin/zeek")

    with pytest.raises(ValueError, match="interface"):
        ZeekRunner(output_root=tmp_path / "zeek").run(
            NetworkInput(
                kind="live_zeek",
                location="en0;rm -rf /",
                display_name="live:bad",
                metadata={"interface": "en0;rm -rf /", "duration_seconds": 5},
            )
        )


def test_zeek_runner_rejects_excessive_live_duration(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr("backend.app.services.zeek.shutil.which", lambda name: "/usr/local/bin/zeek")

    with pytest.raises(ValueError, match="duration"):
        ZeekRunner(output_root=tmp_path / "zeek").run(
            NetworkInput(
                kind="live_zeek",
                location="en0",
                display_name="live:en0",
                metadata={"interface": "en0", "duration_seconds": 3601},
            )
        )
