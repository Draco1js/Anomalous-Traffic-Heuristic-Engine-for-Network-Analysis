from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from backend.app.schemas.network import NetworkInput, ZeekRecord


SUPPORTED_LOGS = ("conn", "dns", "http", "ssl", "weird")


class ZeekUnavailableError(RuntimeError):
    pass


class ZeekRunner:
    def __init__(self, output_root: Path) -> None:
        self.output_root = output_root

    def run(self, network_input: NetworkInput) -> list[Path]:
        if network_input.kind != "pcap":
            raise NotImplementedError("Live Zeek monitoring runner is planned but not implemented yet")

        zeek = shutil.which("zeek")
        if zeek is None:
            raise ZeekUnavailableError("Zeek CLI was not found on PATH")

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
        return [output_dir / f"{name}.log" for name in SUPPORTED_LOGS if (output_dir / f"{name}.log").exists()]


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
