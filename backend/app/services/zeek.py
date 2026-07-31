from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from uuid import uuid4

from backend.app.schemas.network import NetworkInput, ZeekRecord


SUPPORTED_LOGS = ("conn", "dns", "http", "ssl", "weird")
DEFAULT_LIVE_CAPTURE_SECONDS = 60
MAX_LIVE_CAPTURE_SECONDS = 3600
DEFAULT_LIVE_PROGRESS_SECONDS = 2.0
SAFE_INTERFACE_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
LogProgressCallback = Callable[[list[Path]], None]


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
    def __init__(
        self,
        output_root: Path,
        *,
        progress_interval_seconds: float = DEFAULT_LIVE_PROGRESS_SECONDS,
    ) -> None:
        self.output_root = output_root
        if progress_interval_seconds <= 0:
            raise ValueError("Live progress interval must be greater than 0")
        self.progress_interval_seconds = progress_interval_seconds

    def run(self, network_input: NetworkInput) -> list[Path]:
        zeek = shutil.which("zeek")
        if zeek is None:
            raise ZeekUnavailableError("Zeek CLI was not found on PATH")
        if network_input.kind == "pcap":
            return self._run_pcap(zeek, network_input)
        if network_input.kind == "live_zeek":
            return self._run_live(zeek, network_input)
        raise ValueError(f"Unsupported network input kind: {network_input.kind}")

    def run_with_progress(
        self,
        network_input: NetworkInput,
        progress_callback: LogProgressCallback,
    ) -> list[Path]:
        zeek = shutil.which("zeek")
        if zeek is None:
            raise ZeekUnavailableError("Zeek CLI was not found on PATH")
        if network_input.kind != "live_zeek":
            return self.run(network_input)
        return self._run_live(zeek, network_input, progress_callback=progress_callback)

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

    def _run_live(
        self,
        zeek: str,
        network_input: NetworkInput,
        *,
        progress_callback: LogProgressCallback | None = None,
    ) -> list[Path]:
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
        if progress_callback is None:
            try:
                stdout, stderr = process.communicate(timeout=options.duration_seconds)
            except subprocess.TimeoutExpired:
                process.terminate()
                try:
                    stdout, stderr = process.communicate(timeout=10)
                except subprocess.TimeoutExpired as exc:
                    process.kill()
                    process.communicate()
                    raise RuntimeError(f"Zeek live capture did not stop cleanly on {options.interface}") from exc
            if process.returncode not in (0, None):
                _raise_live_capture_error(options.interface, stdout, stderr)
            return _existing_logs(output_dir)

        deadline = time.monotonic() + options.duration_seconds
        stdout = ""
        stderr = ""
        last_signature: tuple[tuple[str, int, int], ...] | None = None
        finished = False

        while not finished:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                stdout, stderr = process.communicate(timeout=min(self.progress_interval_seconds, remaining))
                finished = True
            except subprocess.TimeoutExpired:
                if progress_callback is not None:
                    log_paths = _existing_logs(output_dir)
                    signature = _log_signature(log_paths)
                    if signature and signature != last_signature:
                        progress_callback(log_paths)
                        last_signature = signature

        if not finished:
            process.terminate()
            try:
                stdout, stderr = process.communicate(timeout=10)
            except subprocess.TimeoutExpired as exc:
                process.kill()
                process.communicate()
                raise RuntimeError(f"Zeek live capture did not stop cleanly on {options.interface}") from exc

        if process.returncode not in (0, None):
            _raise_live_capture_error(options.interface, stdout, stderr)
        log_paths = _existing_logs(output_dir)
        final_signature = _log_signature(log_paths)
        if final_signature and final_signature != last_signature:
            progress_callback(log_paths)
        return log_paths


def parse_zeek_json_log(path: Path, *, allow_trailing_partial: bool = False) -> list[ZeekRecord]:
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
                if allow_trailing_partial and not line.endswith("\n"):
                    break
                raise ValueError(f"Invalid JSON in {path} line {line_number}: {exc}") from exc
            records.append(ZeekRecord(log_type=log_type, fields=fields))
    return records


def parse_zeek_logs(paths: list[Path], *, allow_trailing_partial: bool = False) -> list[ZeekRecord]:
    records: list[ZeekRecord] = []
    for path in paths:
        records.extend(parse_zeek_json_log(path, allow_trailing_partial=allow_trailing_partial))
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


def _log_signature(paths: list[Path]) -> tuple[tuple[str, int, int], ...]:
    return tuple(
        (str(path), stat.st_size, stat.st_mtime_ns)
        for path in paths
        if (stat := path.stat()).st_size > 0
    )


def _raise_live_capture_error(interface: str, stdout: str, stderr: str) -> None:
    detail = (stderr or stdout or "").strip()
    message = f"Zeek live capture failed on interface {interface}"
    if detail:
        message = f"{message}: {detail}"
    raise RuntimeError(
        f"{message}. Verify the interface exists and that the backend has packet-capture permissions."
    )
