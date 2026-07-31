import json

from backend.app.schemas.network import AnomalyResult, FlowFeature
from llm.explain import OpenRouterExplainer, fallback_explanation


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


def test_openrouter_explainer_falls_back_without_api_key() -> None:
    explanation = OpenRouterExplainer(api_key="", enabled=True).explain(_flow(), _anomaly())

    assert explanation.provider == "local"
    assert explanation.used_fallback is True
    assert explanation.failure_reason == "OPENROUTER_API_KEY is not configured"


def test_openrouter_prompt_requires_structured_json() -> None:
    prompt = OpenRouterExplainer(api_key="key", enabled=True)._build_prompt(_flow(), _anomaly())

    assert prompt["output_contract"]["format"].startswith("Return one JSON object only")
    assert "protocol_context" in prompt
    assert "context_summary" in prompt
    assert "deterministic_assessment" in prompt
    assert "related_flow_sample" in prompt
    assert "baseline_comparisons" in prompt
    assert any("malicious probability" in requirement for requirement in prompt["requirements"])


def test_openrouter_explainer_accepts_strict_json_response() -> None:
    explanation = StaticOpenRouterExplainer(
        '{"category":"connection failure pattern",'
        '"summary":"Repeated rejected connections need review.",'
        '"evidence":["connection state REJ","score crossed threshold"],'
        '"benign_alternatives":["Expected load test"],'
        '"limitations":["This does not prove compromise"],'
        '"recommended_actions":["Review Zeek conn.log","Check whether the destination service is expected"]}'
    ).explain(_flow(), _anomaly())

    assert explanation.provider == "openrouter"
    assert explanation.used_fallback is False
    assert explanation.category == "large outbound transfer"
    assert explanation.evidence == _anomaly().reasons
    assert "Repeated rejected connections need review" in explanation.text


def test_openrouter_explainer_falls_back_on_invalid_json_response() -> None:
    explanation = StaticOpenRouterExplainer("not json").explain(_flow(), _anomaly())

    assert explanation.provider == "local"
    assert explanation.used_fallback is True


def test_openrouter_request_uses_free_router_and_structured_output(monkeypatch) -> None:
    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self):
            return json.dumps(
                {
                    "choices": [
                        {
                            "message": {
                                "content": (
                                    '{"category":"large outbound transfer",'
                                    '"summary":"Review the transfer.",'
                                    '"evidence":["large transfer"],'
                                    '"benign_alternatives":["backup"],'
                                    '"limitations":["not proof"],'
                                    '"recommended_actions":["review logs"]}'
                                )
                            }
                        }
                    ]
                }
            ).encode()

    def fake_urlopen(request, timeout):
        captured["request"] = request
        captured["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr("llm.explain.urlopen", fake_urlopen)
    explanation = OpenRouterExplainer(api_key="key", enabled=True, timeout_seconds=12).explain(
        _flow(), _anomaly()
    )

    request = captured["request"]
    payload = json.loads(request.data)
    assert request.full_url == "https://openrouter.ai/api/v1/chat/completions"
    assert request.headers["Authorization"] == "Bearer key"
    assert payload["model"] == "openrouter/free"
    assert payload["response_format"]["type"] == "json_schema"
    assert payload["provider"]["require_parameters"] is True
    assert captured["timeout"] == 12
    assert explanation.provider == "openrouter"


class StaticOpenRouterExplainer(OpenRouterExplainer):
    def __init__(self, response_text: str) -> None:
        super().__init__(api_key="key", enabled=True)
        self.response_text = response_text

    def _generate_text(self, prompt):
        return self.response_text
