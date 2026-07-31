from __future__ import annotations

import time
from typing import Callable, Protocol

from backend.app.services.input_sources import LiveZeekInputSource


class LiveMonitorStore(Protocol):
    def create_live_monitor(self, interface: str, segment_seconds: int, max_segments: int | None = None) -> dict:
        ...

    def list_live_monitors(self, limit: int = 50, offset: int = 0) -> list[dict]:
        ...

    def get_live_monitor(self, monitor_id: str) -> dict:
        ...

    def request_stop_live_monitor(self, monitor_id: str) -> dict:
        ...

    def mark_live_monitor_stopped(self, monitor_id: str) -> dict:
        ...

    def mark_active_live_monitors_stopped(self) -> int:
        ...

    def fail_live_monitor(self, monitor_id: str, error: str) -> dict:
        ...


class LiveMonitorJobService(Protocol):
    def start_live_analysis(
        self,
        interface: str,
        duration_seconds: int = 60,
        *,
        run_inline: bool = True,
        monitor_session_id: str | None = None,
    ) -> dict:
        ...


class LiveMonitorService:
    def __init__(
        self,
        store: LiveMonitorStore,
        job_service: LiveMonitorJobService,
        *,
        sleep_func: Callable[[float], None] = time.sleep,
    ) -> None:
        self.store = store
        self.job_service = job_service
        self.sleep = sleep_func

    def start_monitor(self, interface: str, *, segment_seconds: int = 60, max_segments: int | None = None) -> dict:
        LiveZeekInputSource(interface, duration_seconds=segment_seconds).describe()
        if max_segments is not None and max_segments <= 0:
            raise ValueError("Live monitor max_segments must be greater than 0")
        return self.store.create_live_monitor(interface, segment_seconds, max_segments)

    def stop_monitor(self, monitor_id: str) -> dict:
        return self.store.request_stop_live_monitor(monitor_id)

    def run_monitor(self, monitor_id: str) -> dict:
        try:
            while True:
                monitor = self.store.get_live_monitor(monitor_id)
                if monitor["status"] != "running":
                    return self.store.mark_live_monitor_stopped(monitor_id)
                if monitor.get("max_segments") is not None and int(monitor["jobs_started"]) >= int(monitor["max_segments"]):
                    return self.store.mark_live_monitor_stopped(monitor_id)

                job = self.job_service.start_live_analysis(
                    monitor["interface"],
                    duration_seconds=int(monitor["segment_seconds"]),
                    run_inline=True,
                    monitor_session_id=monitor_id,
                )
                if job.get("status") == "failed":
                    return self.store.fail_live_monitor(monitor_id, job.get("error") or "Live monitor segment failed")

                if self._job_service_is_queued():
                    self.sleep(float(monitor["segment_seconds"]))
        except Exception as exc:
            return self.store.fail_live_monitor(monitor_id, str(exc))

    def _job_service_is_queued(self) -> bool:
        return getattr(self.job_service, "queue", None) is not None
