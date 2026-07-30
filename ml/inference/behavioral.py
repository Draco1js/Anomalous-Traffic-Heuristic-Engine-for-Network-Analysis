from __future__ import annotations

import math
from collections import defaultdict

from backend.app.schemas.network import AnomalyResult, FlowFeature


AUTHENTICATION_PORTS = frozenset({21, 22, 23, 25, 110, 143, 445, 3389, 5900})
MIN_REPEATED_AUTH_ATTEMPTS = 10
MAX_MEAN_AUTH_DURATION_SECONDS = 10.0
MAX_MEAN_AUTH_BYTES = 2_000.0
WINDOW_SECONDS = 60


def detect_behavioral_anomalies(features: list[FlowFeature], *, run_id: str | None = None) -> list[AnomalyResult]:
    """Detect high-confidence behaviors that an unsupervised baseline can miss.

    Authentication failures are not always represented by a failed TCP state.
    Repeated short, low-volume connections to one authentication endpoint are
    therefore evaluated from the flow sequence rather than from Zeek conn_state.
    """

    groups: dict[tuple[str, str, int, float], list[FlowFeature]] = defaultdict(list)
    for feature in features:
        window_start = float(math.floor(feature.timestamp / WINDOW_SECONDS) * WINDOW_SECONDS)
        groups[(feature.source_ip, feature.destination_ip, feature.destination_port, window_start)].append(feature)

    results: list[AnomalyResult] = []
    for (source_ip, _destination_ip, destination_port, window_start), flows in sorted(groups.items()):
        if destination_port not in AUTHENTICATION_PORTS or len(flows) < MIN_REPEATED_AUTH_ATTEMPTS:
            continue
        mean_duration = sum(flow.duration for flow in flows) / len(flows)
        mean_bytes = sum(flow.total_bytes for flow in flows) / len(flows)
        if mean_duration > MAX_MEAN_AUTH_DURATION_SECONDS or mean_bytes > MAX_MEAN_AUTH_BYTES:
            continue
        results.append(
            AnomalyResult(
                flow_id=f"{source_ip}:{window_start:.0f}-{window_start + WINDOW_SECONDS:.0f}",
                score=0.95,
                threshold=0.5,
                is_anomaly=True,
                severity="critical",
                reasons=(
                    f"repeated authentication-service attempts: {len(flows)} connections "
                    f"to destination port {destination_port} within {WINDOW_SECONDS} seconds",
                    "behavioral detector identified a possible brute-force or credential-guessing burst",
                ),
                run_id=run_id,
                window_start=window_start,
                window_end=window_start + WINDOW_SECONDS,
                source_ip=source_ip,
            )
        )
    return results
