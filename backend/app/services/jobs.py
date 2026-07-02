from __future__ import annotations

from pathlib import Path
from typing import Callable, Protocol

from backend.app.schemas.network import AnalysisReport
from backend.app.services.input_sources import PcapInputSource
from backend.app.services.pipeline import analyze_input


AnalyzeFunc = Callable[[PcapInputSource], AnalysisReport]


class JobStore(Protocol):
    def get_pcap(self, pcap_id: str) -> dict:
        ...

    def create_job(self, pcap_id: str) -> dict:
        ...

    def get_job(self, job_id: str) -> dict:
        ...

    def mark_job_running(self, job_id: str) -> None:
        ...

    def complete_job(self, job_id: str, report: AnalysisReport) -> dict:
        ...

    def fail_job(self, job_id: str, error: str) -> dict:
        ...


class QueueClient(Protocol):
    def enqueue(self, job_id: str) -> str:
        ...


class AnalysisJobService:
    def __init__(
        self,
        store: JobStore,
        analyze_func: AnalyzeFunc | None = None,
        queue: QueueClient | None = None,
    ) -> None:
        self.store = store
        self.analyze_func = analyze_func or analyze_input
        self.queue = queue

    def start_pcap_analysis(self, pcap_id: str) -> dict:
        self.store.get_pcap(pcap_id)
        job = self.store.create_job(pcap_id)
        if self.queue is not None:
            queue_job_id = self.queue.enqueue(job["id"])
            job["queue_job_id"] = queue_job_id
            return job
        return self.execute_job(job["id"])

    def execute_job(self, job_id: str) -> dict:
        job = self.store.get_job(job_id)
        pcap = self.store.get_pcap(job["pcap_id"])
        self.store.mark_job_running(job["id"])

        try:
            report = self.analyze_func(PcapInputSource(Path(pcap["path"])))
        except Exception as exc:
            return self.store.fail_job(job["id"], str(exc))

        return self.store.complete_job(job["id"], report)
