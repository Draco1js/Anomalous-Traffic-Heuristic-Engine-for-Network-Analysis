from __future__ import annotations

from pathlib import Path
from typing import Callable, Protocol

from backend.app.schemas.network import AnalysisReport
from backend.app.services.input_sources import LiveZeekInputSource, NetworkInputSource, PcapInputSource
from backend.app.services.pipeline import analyze_input


AnalyzeFunc = Callable[[NetworkInputSource], AnalysisReport]


class JobStore(Protocol):
    def get_pcap(self, pcap_id: str) -> dict:
        ...

    def create_job(self, pcap_id: str) -> dict:
        ...

    def create_live_job(self, interface: str, duration_seconds: int, monitor_session_id: str | None = None) -> dict:
        ...

    def get_job(self, job_id: str) -> dict:
        ...

    def mark_job_running(self, job_id: str) -> None:
        ...

    def complete_job(self, job_id: str, report: AnalysisReport) -> dict:
        ...

    def update_job_progress(self, job_id: str, report: AnalysisReport) -> dict:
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
        self.analyze_func = analyze_func
        self.queue = queue

    def start_pcap_analysis(self, pcap_id: str, *, run_inline: bool = True) -> dict:
        self.store.get_pcap(pcap_id)
        job = self.store.create_job(pcap_id)
        if self.queue is not None:
            queue_job_id = self.queue.enqueue(job["id"])
            job["queue_job_id"] = queue_job_id
            return job
        if not run_inline:
            return job
        return self.execute_job(job["id"])

    def start_live_analysis(
        self,
        interface: str,
        duration_seconds: int = 60,
        *,
        run_inline: bool = True,
        monitor_session_id: str | None = None,
    ) -> dict:
        # Validate before creating a durable job row.
        LiveZeekInputSource(interface, duration_seconds=duration_seconds).describe()
        job = self.store.create_live_job(interface, duration_seconds, monitor_session_id=monitor_session_id)
        if self.queue is not None:
            queue_job_id = self.queue.enqueue(job["id"])
            job["queue_job_id"] = queue_job_id
            return job
        if not run_inline:
            return job
        return self.execute_job(job["id"])

    def execute_job(self, job_id: str) -> dict:
        job = self.store.get_job(job_id)
        self.store.mark_job_running(job["id"])

        try:
            source = self._source_for_job(job)
            if self.analyze_func is None:
                progress_callback = lambda partial_report: self.store.update_job_progress(job["id"], partial_report)
                report = analyze_input(
                    source,
                    progress_callback=progress_callback if job.get("input_kind") == "live_zeek" else None,
                )
            else:
                report = self.analyze_func(source)
        except Exception as exc:
            return self.store.fail_job(job["id"], str(exc))

        return self.store.complete_job(job["id"], report)

    def _source_for_job(self, job: dict) -> NetworkInputSource:
        if job.get("input_kind") == "live_zeek":
            metadata = job.get("input_metadata") or {}
            return LiveZeekInputSource(
                str(metadata.get("interface") or job["input_location"]),
                duration_seconds=int(metadata.get("duration_seconds", 60)),
            )
        pcap = self.store.get_pcap(job["pcap_id"])
        return PcapInputSource(Path(pcap["path"]))
