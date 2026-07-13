from __future__ import annotations

import math
from typing import Any

from backend.app.schemas.network import FindingSeverity, ZeekFinding, ZeekRecord


def extract_zeek_findings(records: list[ZeekRecord] | tuple[ZeekRecord, ...]) -> tuple[ZeekFinding, ...]:
    """Promote Zeek weird records into first-class evidence records.

    These are not ML alerts. They are packet/log findings surfaced by Zeek and
    kept separately so the UI can show them without inflating model results.
    """

    findings: list[ZeekFinding] = []
    for record in records:
        if record.log_type != "weird":
            continue
        fields = record.fields
        name = _text(fields.get("name"), default="unnamed_weird_event")
        notice = fields.get("notice") is True
        findings.append(
            ZeekFinding(
                log_type=record.log_type,
                name=name,
                source=_text(fields.get("source"), default="unknown"),
                timestamp=_finite_timestamp(fields.get("ts")),
                uid=_optional_text(fields.get("uid")),
                notice=notice,
                severity=_finding_severity(notice),
                record=record,
            )
        )
    return tuple(findings)


def _finding_severity(notice: bool) -> FindingSeverity:
    return "warning" if notice else "informational"


def _text(value: Any, *, default: str) -> str:
    if value is None:
        return default
    text = str(value).strip()
    return text or default


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _finite_timestamp(value: Any) -> float | None:
    try:
        timestamp = float(value)
    except (TypeError, ValueError):
        return None
    return timestamp if math.isfinite(timestamp) else None
