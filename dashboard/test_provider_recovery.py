import asyncio
import json

import httpx
import pytest

import ai_agent as agent


@pytest.mark.parametrize("provider", ["groq", "ollama"])
@pytest.mark.parametrize("scenario", ["timeout", "busy", "empty", "text", "json"])
def test_provider_response_handling(monkeypatch, provider, scenario):
    monkeypatch.setenv("LLM_PROVIDER", provider)
    monkeypatch.setenv(agent.GROQ_API_KEY_ENV, "fixture-key")
    monkeypatch.setenv("LLM_MODEL", "qa-model")
    def respond(request):
        assert request.method == "POST" and json.loads(request.content)["model"] == "qa-model"
        if scenario == "timeout":
            raise httpx.ReadTimeout("fixture deadline")
        if scenario == "busy":
            return httpx.Response(503)
        if scenario == "empty":
            return httpx.Response(200, json={"choices":[]})
        reply = "x"*800 if scenario == "text" else '{"answer":"fixture answer","suggestions":[]}'
        return httpx.Response(200, json={"choices":[{"message":{"content":reply}}]})
    client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **opts: client(transport=httpx.MockTransport(respond), **opts))
    result = agent._call_llm([{"role":"user","content":"Summarize the fixture"}])
    if scenario == "text":
        assert result == {"answer":"x"*500, "suggestions":[]}
    elif scenario == "json":
        assert result == {"answer":"fixture answer", "suggestions":[]}
    else:
        assert result is None


@pytest.mark.parametrize("provider,body,reachable", [
    ("groq", {"data":[{"id":"fixture"}]}, True),
    ("groq", {"data":[{"id":"other"}]}, False),
    ("ollama", {"models":[{"name":"fixture:latest"}]}, True),
    ("ollama", {"models":[{"name":"other"}]}, False),
])
def test_configured_model_health(monkeypatch, provider, body, reachable):
    monkeypatch.setenv("LLM_PROVIDER", provider)
    monkeypatch.setenv("LLM_MODEL", "fixture")
    monkeypatch.setenv(agent.GROQ_API_KEY_ENV, "fixture-key")
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=body))
    client = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **opts: client(transport=transport, **opts))
    result = asyncio.run(agent.check_llm_health())
    assert result["reachable"] is reachable and result["provider"] == provider
