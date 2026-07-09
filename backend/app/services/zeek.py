from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from backend.app.schemas.network import NetworkInput, ZeekRecord


SUPPORTED_LOGS = ("conn", "dns", "http", "ssl", "weird")
DEFAULT_LIVE_CAPTURE_SECONDS = 60
MAX_LIVE_CAPTURE_SECONDS = 3600
SAFE_INTERFACE_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


class ZeekUnavailableError(RuntimeError):
    pass


def list_capture_interfaces() -> list[str]:
    try:
        interfaces = {name for _, name in socket.if_nameindex() if SAFE_INTERFACE_PATTERN.fullmatch(name)}
    except OSError:
        return []
    return sorted(interfaces, key=_interface_sort_key)


def _interface_sort_key(name: str) -> tuple[int, str]:
    if name in {"lo", "lo0"}:
        return 2, name
    if re.match(r"^(en|eth|wl)", name):
        return 0, name
    return 1, name


class ZeekRunner:
    def __init__(self, output_root: Path) -> None:
        self.output_root = output_root

    def run(self, network_input: NetworkInput) -> list[Path]:
        zeek = shutil.which("zeek")
        if zeek is None:
            raise ZeekUnavailableError("Zeek CLI was not found on PATH")
        if network_input.kind == "pcap":
            return self._run_pcap(zeek, network_input)
        if network_input.kind == "live_zeek":
            return self._run_live(zeek, network_input)
        raise ValueError(f"Unsupported network input kind: {network_input.kind}")

    def _run_pcap(self, zeek: str, network_input: NetworkInput) -> list[Path]:
        input_path = Path(network_input.location).resolve()
        output_dir = self.output_root / input_path.stem
        output_dir.mkdir(parents=True, exist_ok=True)

        subprocess.run(
            [zeek, "-r", str(input_path), "LogAscii::use_json=T"],
            cwd=output_dir,
            check=True,
            capture_output=True,
            text=True,
        )
        return _existing_logs(output_dir)

    def _run_live(self, zeek: str, network_input: NetworkInput) -> list[Path]:
        options = _live_options(network_input)
        output_dir = self.output_root / f"live_{options.safe_interface}_{uuid4().hex}"
        output_dir.mkdir(parents=True, exist_ok=True)
        process = subprocess.Popen(
            [zeek, "-i", options.interface, "LogAscii::use_json=T"],
            cwd=output_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            stdout, stderr = process.communicate(timeout=options.duration_seconds)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.communicate(timeout=10)
            except subprocess.TimeoutExpired as exc:
                process.kill()
                process.communicate()
                raise RuntimeError(f"Zeek live capture did not stop cleanly on {options.interface}") from exc
        else:
            if process.returncode not in (0, None):
                detail = (stderr or stdout or "").strip()
                message = f"Zeek live capture failed on interface {options.interface}"
                if detail:
                    message = f"{message}: {detail}"
                raise RuntimeError(
                    f"{message}. Verify the interface exists and that the backend has packet-capture permissions."
                )
        return _existing_logs(output_dir)


def parse_zeek_json_log(path: Path) -> list[ZeekRecord]:
    log_type = path.stem
    records: list[ZeekRecord] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            try:
                fields = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON in {path} line {line_number}: {exc}") from exc
            records.append(ZeekRecord(log_type=log_type, fields=fields))
    return records


def parse_zeek_logs(paths: list[Path]) -> list[ZeekRecord]:
    records: list[ZeekRecord] = []
    for path in paths:
        records.extend(parse_zeek_json_log(path))
    return records


@dataclass(frozen=True)
class _LiveOptions:
    interface: str
    safe_interface: str
    duration_seconds: int


def _live_options(network_input: NetworkInput) -> _LiveOptions:
    interface = str(network_input.metadata.get("interface") or network_input.location).strip()
    if not SAFE_INTERFACE_PATTERN.fullmatch(interface):
        raise ValueError("Live Zeek interface contains unsupported characters")
    duration = _duration_seconds(network_input.metadata.get("duration_seconds", DEFAULT_LIVE_CAPTURE_SECONDS))
    return _LiveOptions(interface=interface, safe_interface=interface.replace(":", "_"), duration_seconds=duration)


def _duration_seconds(value) -> int:
    try:
        duration = int(value)
    except (TypeError, ValueError):
        raise ValueError("Live Zeek duration must be an integer number of seconds") from None
    if duration <= 0 or duration > MAX_LIVE_CAPTURE_SECONDS:
        raise ValueError(f"Live Zeek duration must be between 1 and {MAX_LIVE_CAPTURE_SECONDS} seconds")
    return duration


def _existing_logs(output_dir: Path) -> list[Path]:
    return [output_dir / f"{name}.log" for name in SUPPORTED_LOGS if (output_dir / f"{name}.log").exists()]
