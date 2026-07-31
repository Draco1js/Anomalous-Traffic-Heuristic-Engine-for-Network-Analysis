from __future__ import annotations

import json
import os
import re
from dataclasses import asdict
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from backend.app.schemas.network import (
    AlertExplanationContext,
    AnomalyResult,
    FlowFeature,
    LlmExplanation,
)
from llm.context import minimal_alert_explanation_context


def fallback_explanation(
    context_or_flow: AlertExplanationContext | FlowFeature,
    anomaly: AnomalyResult | None = None,
    *,
    failure_reason: str | None = None,
) -> LlmExplanation:
    context = _coerce_context(context_or_flow, anomaly)
    flow = context.flow
    assessment = context.assessment
    evidence = _grounded_evidence(context)
    category = assessment.category if assessment else _classify_anomaly(flow, context.anomaly)
    recommended_actions = _recommended_actions(category, flow)
    benign_alternatives = assessment.benign_alternatives if assessment else ()
    limitations = assessment.limitations if assessment else (
        "The anomaly score measures distance from the trained baseline; it is not a malicious probability.",
    )
    summary = (
        f"{context.anomaly.severity.title()} {category} involving {flow.source_ip} -> "
        f"{context.context_summary.get('dominant_destination_ip', flow.destination_ip)}"
        f":{context.context_summary.get('dominant_destination_port', flow.destination_port)}. "
        f"{assessment.summary if assessment else 'The traffic crossed the trained anomaly threshold.'}"
    )
    return LlmExplanation(
        provider="local",
        model="template",
        text=_render_text(summary, evidence, recommended_actions, benign_alternatives, limitations),
        used_fallback=True,
        category=category,
        summary=summary,
        evidence=evidence,
        recommended_actions=recommended_actions,
        protocol_context=_protocol_context(flow),
        benign_alternatives=benign_alternatives,
        limitations=limitations,
        context_summary=context.context_summary,
        failure_reason=_clean_failure_reason(failure_reason),
    )


class OpenRouterExplainer:
    endpoint = "https://openrouter.ai/api/v1/chat/completions"

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        enabled: bool | None = None,
        timeout_seconds: float | None = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("OPENROUTER_API_KEY")
        self.model = model if model is not None else os.getenv("OPENROUTER_MODEL", "openrouter/free")
        self.enabled = enabled if enabled is not None else os.getenv("LLM_ENABLED", "true").lower() == "true"
        self.timeout_seconds = (
            timeout_seconds
            if timeout_seconds is not None
            else float(os.getenv("OPENROUTER_TIMEOUT_SECONDS", "45"))
        )

    def explain(
        self,
        context_or_flow: AlertExplanationContext | FlowFeature,
        anomaly: AnomalyResult | None = None,
    ) -> LlmExplanation:
        context = _coerce_context(context_or_flow, anomaly)
        if not self.enabled:
            return fallback_explanation(context, failure_reason="LLM explanation is disabled")
        if not self.api_key:
            return fallback_explanation(context, failure_reason="OPENROUTER_API_KEY is not configured")

        prompt = self._build_prompt(context)
        try:
            text = self._generate_text(prompt)
            return _parse_structured_explanation(
                text,
                provider="openrouter",
                model=self.model,
                context=context,
            )
        except Exception as exc:
            return fallback_explanation(
                context,
                failure_reason=f"OpenRouter explanation failed: {type(exc).__name__}: {exc}",
            )

    def _build_prompt(
        self,
        context_or_flow: AlertExplanationContext | FlowFeature,
        anomaly: AnomalyResult | None = None,
    ) -> dict[str, Any]:
        context = _coerce_context(context_or_flow, anomaly)
        assessment = asdict(context.assessment) if context.assessment else None
        return {
            "task": "Explain this network anomaly to a SOC analyst.",
            "output_contract": {
                "format": "Return one JSON object only. Do not include markdown fences or prose outside JSON.",
                "schema": {
                    "category": "short anomaly category, not a definitive attack label",
                    "summary": "one concise sentence",
                    "evidence": ["2-5 evidence strings grounded only in supplied context"],
                    "benign_alternatives": ["1-3 plausible non-malicious explanations"],
                    "limitations": ["1-3 statements describing what the evidence does not establish"],
                    "recommended_actions": ["2-4 concrete analyst next steps"],
                },
            },
            "requirements": [
                "Use concise language.",
                "Use the supplied deterministic assessment as the likely category; do not invent a different attack label.",
                "Do not claim confirmed compromise or confirmed denial of service.",
                "List evidence from the supplied fields only and preserve supplied numeric values.",
                "Distinguish single-source DoS-like behavior from DDoS, which requires multiple observed sources.",
                "State at least one plausible benign alternative and one evidence limitation.",
                "Recommend concrete next actions appropriate to the category.",
                "Do not invent packet details that are not present.",
                "Do not call the anomaly score a malicious probability or confidence.",
            ],
            "protocol_context": _protocol_context(context.flow),
            "deterministic_assessment": assessment,
            "context_summary": context.context_summary,
            "baseline_comparisons": [asdict(item) for item in context.baseline_comparisons],
            "representative_flow": asdict(context.flow),
            "related_flow_sample": [asdict(item) for item in context.related_flow_sample],
            "correlated_zeek_findings": [
                {
                    "name": finding.name,
                    "source": finding.source,
                    "timestamp": finding.timestamp,
                    "uid": finding.uid,
                    "notice": finding.notice,
                    "severity": finding.severity,
                    "fields": finding.record.fields,
                }
                for finding in context.correlated_findings
            ],
            "host_window": context.host_window.model_dump() if context.host_window else None,
            "anomaly": asdict(context.anomaly),
        }

    def _generate_text(self, prompt: dict[str, Any]) -> str:
        request_payload = {
            "model": self.model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You explain supplied network-security evidence to a SOC analyst. "
                        "Return only JSON matching the requested schema."
                    ),
                },
                {"role": "user", "content": json.dumps(prompt, sort_keys=True)},
            ],
            "temperature": 0.2,
            "max_tokens": 1200,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "network_alert_explanation",
                    "strict": True,
                    "schema": _OPENROUTER_EXPLANATION_SCHEMA,
                },
            },
            "provider": {"require_parameters": True},
        }
        request = Request(
            self.endpoint,
            data=json.dumps(request_payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
                "X-OpenRouter-Title": "A.T.H.E.N.A.",
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            error_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(_openrouter_error_message(error_body, exc.code)) from exc

        if not isinstance(payload, dict):
            raise ValueError("OpenRouter returned a non-object response")
        if payload.get("error"):
            raise RuntimeError(_openrouter_error_message(json.dumps(payload), None))
        choices = payload.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ValueError("OpenRouter response did not include a completion choice")
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise ValueError("OpenRouter response did not include text content")
        return content


_OPENROUTER_EXPLANATION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "category": {"type": "string"},
        "summary": {"type": "string"},
        "evidence": {"type": "array", "items": {"type": "string"}},
        "benign_alternatives": {"type": "array", "items": {"type": "string"}},
        "limitations": {"type": "array", "items": {"type": "string"}},
        "recommended_actions": {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "category",
        "summary",
        "evidence",
        "benign_alternatives",
        "limitations",
        "recommended_actions",
    ],
    "additionalProperties": False,
}


def _openrouter_error_message(raw_body: str, status_code: int | None) -> str:
    message = ""
    try:
        payload = json.loads(raw_body)
        error = payload.get("error") if isinstance(payload, dict) else None
        if isinstance(error, dict):
            message = _clean_text(error.get("message"), limit=180)
    except json.JSONDecodeError:
        message = ""
    if not message:
        message = "request failed"
    prefix = f"HTTP {status_code}: " if status_code is not None else ""
    return f"{prefix}{message}"


def _parse_structured_explanation(
    raw_text: str,
    *,
    provider: str,
    model: str,
    context: AlertExplanationContext,
) -> LlmExplanation:
    payload = _extract_json_object(raw_text)
    category = (
        context.assessment.category
        if context.assessment
        else _clean_text(payload.get("category"), limit=80) or "unknown"
    )
    summary = _clean_text(payload.get("summary"), limit=280)
    model_evidence = _clean_string_list(payload.get("evidence"), limit=5, item_limit=220)
    evidence = list(_grounded_evidence(context)) or model_evidence
    recommended_actions = _clean_string_list(payload.get("recommended_actions"), limit=4, item_limit=220)
    benign_alternatives = _clean_string_list(payload.get("benign_alternatives"), limit=3, item_limit=220)
    limitations = _clean_string_list(payload.get("limitations"), limit=3, item_limit=220)
    if context.assessment:
        benign_alternatives = benign_alternatives or list(context.assessment.benign_alternatives)
        limitations = limitations or list(context.assessment.limitations)
    if not summary or not evidence or not recommended_actions:
        raise ValueError("Structured explanation response is missing required fields")
    return LlmExplanation(
        provider=provider,
        model=model,
        text=_render_text(summary, evidence, recommended_actions, benign_alternatives, limitations),
        used_fallback=False,
        category=category,
        summary=summary,
        evidence=tuple(evidence),
        recommended_actions=tuple(recommended_actions),
        protocol_context=_protocol_context(context.flow),
        benign_alternatives=tuple(benign_alternatives),
        limitations=tuple(limitations),
        context_summary=context.context_summary,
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


def _render_text(
    summary: str,
    evidence: tuple[str, ...] | list[str],
    actions: tuple[str, ...] | list[str],
    benign_alternatives: tuple[str, ...] | list[str] = (),
    limitations: tuple[str, ...] | list[str] = (),
) -> str:
    evidence_text = "; ".join(evidence)
    action_text = "; ".join(actions)
    sections = [summary, f"Evidence: {evidence_text}.", f"Recommended action: {action_text}."]
    if benign_alternatives:
        sections.append(f"Benign alternatives: {'; '.join(benign_alternatives)}.")
    if limitations:
        sections.append(f"Limitations: {'; '.join(limitations)}.")
    return " ".join(sections)


def _coerce_context(
    context_or_flow: AlertExplanationContext | FlowFeature,
    anomaly: AnomalyResult | None,
) -> AlertExplanationContext:
    if isinstance(context_or_flow, AlertExplanationContext):
        return context_or_flow
    if anomaly is None:
        raise TypeError("anomaly is required when explaining a FlowFeature")
    return minimal_alert_explanation_context(context_or_flow, anomaly)


def _grounded_evidence(context: AlertExplanationContext) -> tuple[str, ...]:
    evidence: list[str] = []
    if context.assessment:
        evidence.extend(context.assessment.supporting_evidence)
    for comparison in context.baseline_comparisons:
        if comparison.multiple is None:
            evidence.append(
                f"{comparison.feature} was {comparison.observed:g}; trained p95 was {comparison.baseline_p95:g}."
            )
        else:
            evidence.append(
                f"{comparison.feature} was {comparison.observed:g} versus trained p95 "
                f"{comparison.baseline_p95:g} ({comparison.multiple:g}x)."
            )
    for finding in context.correlated_findings:
        evidence.append(f"Zeek recorded {finding.name} in the same source-host window.")
    if not evidence:
        evidence.extend(str(reason) for reason in context.anomaly.reasons)
    return tuple(dict.fromkeys(evidence))[:8]


def _recommended_actions(category: str, flow: FlowFeature) -> tuple[str, ...]:
    lowered = category.lower()
    if "http dos" in lowered:
        return (
            f"Confirm whether {flow.source_ip} is an authorized load-testing client.",
            "Review server request rate, latency, error rate, and resource utilization for the anomaly window.",
            "Apply a temporary per-source rate limit or block only if the traffic is unauthorized and ongoing.",
            "Check adjacent windows and additional source IPs before describing the event as distributed.",
        )
    if "port scan" in lowered:
        return (
            f"Confirm whether {flow.source_ip} is an authorized scanner.",
            "Review the destination ports and any successful connections during the same window.",
            "Check adjacent windows for broader host discovery or follow-on access.",
        )
    if "credential" in lowered:
        return (
            "Review authentication logs for failed logins and affected accounts in the same time window.",
            f"Confirm whether {flow.source_ip} belongs to an authorized testing system.",
            "Rate-limit or block repeated authentication attempts if they are unauthorized and ongoing.",
        )
    if "dns" in lowered:
        return (
            "Determine whether the traffic is multicast discovery, an expected resolver, or ordinary retry behavior.",
            "Review queried names, response codes, and adjacent DNS windows for repetition or unusual entropy.",
            f"Validate whether {flow.source_ip} is expected to generate this DNS pattern.",
        )
    return (
        "Review the related Zeek flow evidence for this source and time window.",
        "Validate whether the source, destination, service, and observed volume are expected.",
        "Inspect adjacent windows and host telemetry before escalating.",
    )


def _clean_failure_reason(value: str | None) -> str | None:
    if not value:
        return None
    return " ".join(str(value).split())[:280]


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
