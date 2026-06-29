from __future__ import annotations

import os
from typing import Any

from backend.app.schemas.network import AnomalyResult, FlowFeature, LlmExplanation


def fallback_explanation(flow: FlowFeature, anomaly: AnomalyResult) -> LlmExplanation:
    evidence = "; ".join(anomaly.reasons)
    text = (
        f"{anomaly.severity.title()} anomaly on {flow.source_ip} -> {flow.destination_ip} "
        f"({flow.protocol}/{flow.service}). Score {anomaly.score:.2f} crossed threshold "
        f"{anomaly.threshold:.2f}. Evidence: {evidence}. Recommended action: review the "
        "Zeek evidence, validate whether this source is expected, and inspect related flows."
    )
    return LlmExplanation(provider="local", model="template", text=text, used_fallback=True)


class GeminiExplainer:
    def __init__(self, api_key: str | None = None, model: str | None = None, enabled: bool | None = None) -> None:
        self.api_key = api_key or os.getenv("GEMINI_API_KEY")
        self.model = model or os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
        self.enabled = enabled if enabled is not None else os.getenv("LLM_ENABLED", "true").lower() == "true"

    def explain(self, flow: FlowFeature, anomaly: AnomalyResult) -> LlmExplanation:
        if not self.enabled or not self.api_key:
            return fallback_explanation(flow, anomaly)

        try:
            from google import genai  # type: ignore
        except Exception:
            return fallback_explanation(flow, anomaly)

        prompt = self._build_prompt(flow, anomaly)
        try:
            client = genai.Client(api_key=self.api_key)
            response = client.models.generate_content(model=self.model, contents=prompt)
            text = getattr(response, "text", "") or fallback_explanation(flow, anomaly).text
            return LlmExplanation(provider="gemini", model=self.model, text=text, used_fallback=False)
        except Exception:
            return fallback_explanation(flow, anomaly)

    def _build_prompt(self, flow: FlowFeature, anomaly: AnomalyResult) -> dict[str, Any]:
        return {
            "task": "Explain this network anomaly to a SOC analyst.",
            "requirements": [
                "Use concise language.",
                "Name the likely anomaly category.",
                "List evidence from the supplied fields only.",
                "Recommend the next analyst action.",
                "Do not invent packet details that are not present.",
            ],
            "flow": flow.__dict__,
            "anomaly": anomaly.__dict__,
        }
