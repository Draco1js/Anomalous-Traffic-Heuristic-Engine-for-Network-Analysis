from __future__ import annotations

from pathlib import Path
from typing import Callable

from backend.app.database.sqlite import SQLiteStore
from backend.app.schemas.network import AnalysisReport
from backend.app.services.input_sources import PcapInputSource
from backend.app.services.pipeline import analyze_input


AnalyzeFunc = Callable[[PcapInputSource], AnalysisReport]


class AnalysisJobService:
    def __init__(self, store: SQLiteStore, analyze_func: AnalyzeFunc | None = None) -> None:
        self.store = store
        self.analyze_func = analyze_func or analyze_input

    def start_pcap_analysis(self, pcap_id: str) -> dict:
        pcap = self.store.get_pcap(pcap_id)
        job = self.store.create_job(pcap_id)
        self.store.mark_job_running(job["id"])

        try:
            report = self.analyze_func(PcapInputSource(Path(pcap["path"])))
        except Exception as exc:
            return self.store.fail_job(job["id"], str(exc))

        return self.store.complete_job(job["id"], report)
