from backend.app.schemas.network import AnomalyResult, FlowFeature
from llm.explain import GeminiExplainer, fallback_explanation


def _flow() -> FlowFeature:
    return FlowFeature(
        flow_id="C1",
        timestamp=0.0,
        source_ip="10.0.0.5",
        destination_ip="203.0.113.10",
        source_port=12345,
        destination_port=443,
        protocol="tcp",
        service="unknown",
        connection_state="REJ",
        duration=700.0,
        origin_bytes=2_000_000.0,
        response_bytes=10.0,
        total_bytes=2_000_010.0,
        outbound_inbound_ratio=200_000.0,
        missed_bytes=1.0,
        origin_packets=10.0,
        response_packets=1.0,
        total_packets=11.0,
        dns_query_count=0,
        http_event_count=0,
        weird_event_count=2,
    )


def _anomaly() -> AnomalyResult:
    return AnomalyResult(
        flow_id="C1",
        score=0.9,
        threshold=0.65,
        is_anomaly=True,
        severity="critical",
        reasons=("unusual connection state REJ", "2 Zeek weird event(s)"),
    )


def test_fallback_explanation_contains_actionable_context() -> None:
    explanation = fallback_explanation(_flow(), _anomaly())

    assert explanation.used_fallback is True
    assert explanation.category == "large outbound transfer"
    assert explanation.summary
    assert explanation.evidence == _anomaly().reasons
    assert explanation.recommended_actions
    assert explanation.protocol_context
    assert "10.0.0.5" in explanation.text
    assert "Recommended action" in explanation.text


def test_gemini_explainer_falls_back_without_api_key() -> None:
    explanation = GeminiExplainer(api_key="", enabled=True).explain(_flow(), _anomaly())

    assert explanation.provider == "local"
    assert explanation.used_fallback is True


def test_gemini_prompt_requires_structured_json() -> None:
    prompt = GeminiExplainer(api_key="key", enabled=True)._build_prompt(_flow(), _anomaly())

    assert prompt["output_contract"]["format"].startswith("Return one JSON object only")
    assert "protocol_context" in prompt
    assert any("malicious probability" in requirement for requirement in prompt["requirements"])


def test_gemini_explainer_accepts_strict_json_response() -> None:
    explanation = StaticGeminiExplainer(
        '{"category":"connection failure pattern",'
        '"summary":"Repeated rejected connections need review.",'
        '"evidence":["connection state REJ","score crossed threshold"],'
        '"recommended_actions":["Review Zeek conn.log","Check whether the destination service is expected"]}'
    ).explain(_flow(), _anomaly())

    assert explanation.provider == "gemini"
    assert explanation.used_fallback is False
    assert explanation.category == "connection failure pattern"
    assert explanation.evidence == ("connection state REJ", "score crossed threshold")
    assert "Repeated rejected connections need review" in explanation.text


def test_gemini_explainer_falls_back_on_invalid_json_response() -> None:
    explanation = StaticGeminiExplainer("not json").explain(_flow(), _anomaly())

    assert explanation.provider == "local"
    assert explanation.used_fallback is True


class StaticGeminiExplainer(GeminiExplainer):
    def __init__(self, response_text: str) -> None:
        super().__init__(api_key="key", enabled=True)
        self.response_text = response_text

    def _generate_text(self, prompt):
        return self.response_text
