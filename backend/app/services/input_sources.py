from __future__ import annotations

from pathlib import Path
from typing import Protocol

from backend.app.schemas.network import NetworkInput


class NetworkInputSource(Protocol):
    """Contract for anything that can provide network traffic for analysis."""

    def describe(self) -> NetworkInput:
        ...


class PcapInputSource:
    def __init__(self, path: Path) -> None:
        self.path = path

    def describe(self) -> NetworkInput:
        if not self.path.exists():
            raise FileNotFoundError(f"PCAP file does not exist: {self.path}")
        if self.path.suffix.lower() not in {".pcap", ".pcapng"}:
            raise ValueError("Only .pcap and .pcapng files are supported")
        return NetworkInput(kind="pcap", location=self.path, display_name=self.path.name)


class LiveZeekInputSource:
    """Placeholder source for the later live-monitoring adapter.

    The rest of the pipeline consumes NetworkInput and Zeek records, so adding
    live monitoring should only require implementing the runner side for this
    source instead of changing feature extraction or alerting.
    """

    def __init__(self, interface: str, *, duration_seconds: int = 60) -> None:
        self.interface = interface
        self.duration_seconds = duration_seconds

    def describe(self) -> NetworkInput:
        if not self.interface.strip():
            raise ValueError("Live Zeek interface cannot be empty")
        if self.duration_seconds <= 0:
            raise ValueError("Live Zeek duration must be greater than 0")
        return NetworkInput(
            kind="live_zeek",
            location=self.interface,
            display_name=f"live:{self.interface}",
            metadata={"interface": self.interface, "duration_seconds": self.duration_seconds},
        )
