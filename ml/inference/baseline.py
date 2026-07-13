from __future__ import annotations

from backend.app.schemas.network import AnomalyResult, FlowFeature, Severity


class BaselineAnomalyModel:
    """Deterministic first model used until trained artifacts are available."""

    threshold = 0.65

    def predict_one(self, feature: FlowFeature) -> AnomalyResult:
        score = 0.0
        reasons: list[str] = []

        if feature.connection_state not in {"SF", "S1", "S2", "S3"}:
            score += 0.2
            reasons.append(f"unusual connection state {feature.connection_state}")
        if feature.weird_event_count:
            score += min(0.35, 0.12 * feature.weird_event_count)
            reasons.append(f"{feature.weird_event_count} Zeek weird event(s)")
        if feature.missed_bytes > 0:
            score += 0.15
            reasons.append("missed bytes were observed")
        if feature.origin_bytes > 1_000_000 and feature.response_bytes < 1_000:
            score += 0.2
            reasons.append("large outbound transfer with small response")
        if feature.service == "unknown":
            score += 0.1
            reasons.append("unknown service")
        if feature.duration > 600:
            score += 0.1
            reasons.append("long-lived connection")
        if feature.connection_state in {"S0", "SH"} and feature.http_event_count >= 1 and feature.response_bytes <= 0:
            score += 0.25
            reasons.append("HTTP session had client data but no server response")

        score = min(score, 1.0)
        is_anomaly = score >= self.threshold
        return AnomalyResult(
            flow_id=feature.flow_id,
            score=round(score, 4),
            threshold=self.threshold,
            is_anomaly=is_anomaly,
            severity=_severity(score),
            reasons=tuple(reasons or ["flow stayed within baseline thresholds"]),
        )

    def predict(self, features: list[FlowFeature]) -> list[AnomalyResult]:
        return [self.predict_one(feature) for feature in features]


def _severity(score: float) -> Severity:
    if score >= 0.9:
        return "critical"
    if score >= 0.75:
        return "high"
    if score >= 0.5:
        return "medium"
    return "low"
