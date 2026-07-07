from __future__ import annotations

import json
import os
import re
from typing import Any

from backend.app.schemas.network import AnomalyResult, FlowFeature, LlmExplanation


def fallback_explanation(flow: FlowFeature, anomaly: AnomalyResult) -> LlmExplanation:
    evidence = tuple(str(reason) for reason in anomaly.reasons)
    category = _classify_anomaly(flow, anomaly)
    recommended_actions = (
        "Review the related Zeek flow evidence for this source and time window.",
        "Validate whether the source host, destination, service, and connection volume are expected.",
        "Inspect adjacent flows before escalating; this score is anomalous behavior evidence, not proof of compromise.",
    )
    summary = (
        f"{anomaly.severity.title()} {category} anomaly involving {flow.source_ip} -> {flow.destination_ip} "
        f"({flow.protocol}/{flow.service})."
    )
    return LlmExplanation(
        provider="local",
        model="template",
        text=_render_text(summary, evidence, recommended_actions),
        used_fallback=True,
        category=category,
        summary=summary,
        evidence=evidence,
        recommended_actions=recommended_actions,
        protocol_context=_protocol_context(flow),
    )


class GeminiExplainer:
    def __init__(self, api_key: str | None = None, model: str | None = None, enabled: bool | None = None) -> None:
        self.api_key = api_key or os.getenv("GEMINI_API_KEY")
        self.model = model or os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
        self.enabled = enabled if enabled is not None else os.getenv("LLM_ENABLED", "true").lower() == "true"

    def explain(self, flow: FlowFeature, anomaly: AnomalyResult) -> LlmExplanation:
        if not self.enabled or not self.api_key:
            return fallback_explanation(flow, anomaly)

        prompt = self._build_prompt(flow, anomaly)
        try:
            text = self._generate_text(prompt)
            return _parse_structured_explanation(
                text,
                provider="gemini",
                model=self.model,
                protocol_context=_protocol_context(flow),
            )
        except Exception:
            return fallback_explanation(flow, anomaly)

    def _build_prompt(self, flow: FlowFeature, anomaly: AnomalyResult) -> dict[str, Any]:
        return {
            "task": "Explain this network anomaly to a SOC analyst.",
            "output_contract": {
                "format": "Return one JSON object only. Do not include markdown fences or prose outside JSON.",
                "schema": {
                    "category": "short anomaly category, not a definitive attack label",
                    "summary": "one concise sentence",
                    "evidence": ["2-5 evidence strings grounded only in supplied fields"],
                    "recommended_actions": ["2-4 concrete analyst next steps"],
                },
            },
            "requirements": [
                "Use concise language.",
                "Name the likely anomaly category without claiming confirmed compromise.",
                "List evidence from the supplied fields only.",
                "Recommend the next analyst action.",
                "Do not invent packet details that are not present.",
                "Do not call the anomaly score a malicious probability or confidence.",
            ],
            "protocol_context": _protocol_context(flow),
            "flow": flow.__dict__,
            "anomaly": anomaly.__dict__,
        }

    def _generate_text(self, prompt: dict[str, Any]) -> str:
        from google import genai  # type: ignore

        client = genai.Client(api_key=self.api_key)
        response = client.models.generate_content(model=self.model, contents=json.dumps(prompt, sort_keys=True))
        return getattr(response, "text", "") or ""


def _parse_structured_explanation(
    raw_text: str,
    *,
    provider: str,
    model: str,
    protocol_context: tuple[str, ...],
) -> LlmExplanation:
    payload = _extract_json_object(raw_text)
    category = _clean_text(payload.get("category"), limit=80) or "unknown"
    summary = _clean_text(payload.get("summary"), limit=280)
    evidence = _clean_string_list(payload.get("evidence"), limit=5, item_limit=220)
    recommended_actions = _clean_string_list(payload.get("recommended_actions"), limit=4, item_limit=220)
    if not summary or not evidence or not recommended_actions:
        raise ValueError("Structured explanation response is missing required fields")
    return LlmExplanation(
        provider=provider,
        model=model,
        text=_render_text(summary, evidence, recommended_actions),
        used_fallback=False,
        category=category,
        summary=summary,
        evidence=tuple(evidence),
        recommended_actions=tuple(recommended_actions),
        protocol_context=protocol_context,
    )


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError("Structured explanation response must be a JSON object")
    return payload


def _clean_string_list(value: Any, *, limit: int, item_limit: int) -> list[str]:
    if not isinstance(value, list):
        return []
    cleaned: list[str] = []
    for item in value:
        text = _clean_text(item, limit=item_limit)
        if text:
            cleaned.append(text)
        if len(cleaned) >= limit:
            break
    return cleaned


def _clean_text(value: Any, *, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    text = " ".join(value.split())
    return text[:limit]


def _render_text(summary: str, evidence: tuple[str, ...] | list[str], actions: tuple[str, ...] | list[str]) -> str:
    evidence_text = "; ".join(evidence)
    action_text = "; ".join(actions)
    return f"{summary} Evidence: {evidence_text}. Recommended action: {action_text}"


def _classify_anomaly(flow: FlowFeature, anomaly: AnomalyResult) -> str:
    joined_reasons = " ".join(anomaly.reasons).lower()
    if flow.dns_query_count > 0 or "dns" in joined_reasons:
        return "dns behavior"
    if flow.outbound_inbound_ratio > 10 and flow.origin_bytes > 1_000_000:
        return "large outbound transfer"
    if flow.connection_state in {"REJ", "S0", "RSTO", "RSTR", "RSTOS0"}:
        return "connection failure pattern"
    if flow.weird_event_count:
        return "protocol irregularity"
    return "behavioral outlier"


def _protocol_context(flow: FlowFeature) -> tuple[str, ...]:
    context: list[str] = []
    protocol = flow.protocol.lower()
    service = flow.service.lower()
    state = flow.connection_state.upper()
    if protocol == "tcp":
        context.append("TCP is connection-oriented; repeated failed states can indicate unreachable services or scanning.")
    elif protocol == "udp":
        context.append("UDP is connectionless; low response volume can be normal for some services and needs context.")
    elif protocol == "icmp":
        context.append("ICMP is often used for diagnostics and host discovery.")
    if service in {"dns", "domain"} or flow.dns_query_count:
        context.append("DNS evidence should be treated as behavioral context, not a definitive malicious label.")
    elif service in {"http", "ssl", "https"}:
        context.append("HTTP/TLS service labels describe application traffic observed by Zeek when identifiable.")
    elif service == "unknown":
        context.append("Unknown service means Zeek did not identify an application protocol from the available evidence.")
    if state == "REJ":
        context.append("REJ means the connection attempt was rejected.")
    elif state == "S0":
        context.append("S0 means Zeek saw a connection attempt without an established reply.")
    elif state == "SF":
        context.append("SF means Zeek observed a normally established and finished connection.")
    return tuple(context)
