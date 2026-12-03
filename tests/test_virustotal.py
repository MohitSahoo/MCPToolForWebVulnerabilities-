import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from pentest_mcp import virustotal


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "ai_summary,groups,expected",
    [(False, [[1, 2]], None), (True, [[1, 2]], "completed"), (True, [[1, 3]], "unavailable")],
)
async def test_mcp_file_report_ai_correlation(monkeypatch, ai_summary, groups, expected):
    from pentest_mcp import llm_providers, mcp_server

    sha256 = "a" * 64
    mappings = [
        {"sandbox": sandbox, "tactic": "Discovery", "technique": technique,
         "technique_id": technique, "mitre_reference": f"https://attack.mitre.org/techniques/{technique}/",
         "signatures": ["provider-only detail"]}
        for sandbox, technique in [("First", "T1082"), ("Second", "T1082"), ("Third", "T1083")]
    ]

    async def lookup(file_hash, api_key):
        assert file_hash == sha256
        return {
            "sha256": sha256, "lookup_timestamp": "2026-12-02T00:00:00+00:00", "status": "found",
            "file_reference": "https://www.virustotal.com/gui/file/example/behavior",
            "source_reference": "https://www.virustotal.com/api/v3/files/example/behaviour_mitre_trees",
            "mappings": mappings,
        }

    calls = []

    def complete(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(
            content=json.dumps({"groups": groups})
        ))])

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=complete)))
    client.with_options = lambda **kwargs: client
    monkeypatch.setattr(virustotal, "lookup_file_attack", lookup)
    monkeypatch.setattr(llm_providers, "GroqProvider", lambda: SimpleNamespace(client=client, model="test-model"))
    result = await mcp_server.call_tool("get_threat_intel_report", {
        "sha256": sha256, "consent": True, "ai_summary": ai_summary,
    })
    data = result.structuredContent
    assert not result.isError
    assert data["mappings"] == mappings
    assert "## ATT&CK tactic coverage" in data["report_markdown"]
    assert "| Discovery | VT-1, VT-2, VT-3 |" in data["report_markdown"]
    assert "do not establish a timeline or causal sequence" in data["report_markdown"]
    if expected is None:
        assert "ai_analysis" not in data
        assert not calls
    else:
        assert data["ai_analysis"]["status"] == expected
        prompt = calls[0]["messages"][1]["content"]
        assert "not a timeline" in calls[0]["messages"][0]["content"]
        assert sha256 not in prompt and "provider-only detail" not in prompt and "First" not in prompt
        assert ("2 distinct sandboxes in the cited rows (VT-1, VT-2)" in data["report_markdown"]) == (
            expected == "completed"
        )


@pytest.mark.parametrize("status,expected", [(200, "found"), (404, "not_found"), (429, "threat_intel_rate_limited")])
def test_file_attack_report(monkeypatch, status, expected):
    sha256 = "a" * 64
    data = {"Sandbox | test": {"tactics": [{
        "name": "Discovery",
        "techniques": [{
            "name": "Example technique", "id": "T1082",
            "link": "https://invalid.example/",
            "signatures": [{"description": "Reads system information"}],
        }],
    }]}}

    def respond(request):
        assert request.method == "GET"
        assert request.url.path == f"/api/v3/files/{sha256}/behaviour_mitre_trees"
        assert request.headers["x-apikey"] == "fixture-key"
        return httpx.Response(status, json={"data": data})

    original_client = httpx.AsyncClient
    monkeypatch.setattr(virustotal.httpx, "AsyncClient", lambda **kwargs: original_client(
        transport=httpx.MockTransport(respond), **kwargs
    ))
    if status == 429:
        with pytest.raises(virustotal.VirusTotalError) as exc:
            asyncio.run(virustotal.lookup_file_attack(sha256, "fixture-key"))
        assert exc.value.code == expected
        return
    result = asyncio.run(virustotal.lookup_file_attack(sha256, "fixture-key"))
    report = virustotal.render_file_attack_report(result)
    assert result["status"] == expected
    assert sha256 in report
    assert "fixture-key" not in report
    if status == 200:
        assert "https://attack.mitre.org/techniques/T1082/" in report
        assert "Reads system information" in report
        assert "invalid.example" not in report
    else:
        assert "HTTP 404" in report
        assert result["mappings"] == []


class _Response:
    status_code = 200

    def json(self):
        return {"data": {"id": "8.8.8.8", "type": "ip_address", "attributes": {
            "reputation": 3, "last_analysis_stats": {"malicious": 0}
        }}}


class _Client:
    def __init__(self, *args, **kwargs):
        self.calls = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def get(self, path, headers):
        self.calls.append((path, headers))
        return _Response()


def test_virustotal_lookup_uses_real_api_shape(monkeypatch):
    client = _Client()
    monkeypatch.setattr(virustotal.httpx, "AsyncClient", lambda *a, **kw: client)
    results = asyncio.run(virustotal.lookup(["8.8.8.8"], "test-key"))
    assert results[0]["source"] == "virustotal"
    assert results[0]["record"]["reputation"] == 3
    assert client.calls[0][0] == "ip_addresses/8.8.8.8"
    assert client.calls[0][1]["x-apikey"] == "test-key"
    assert "x-apikey" not in json.dumps(results)


def test_reputation_batch_preserves_prior_results(monkeypatch):
    responses = iter([
        httpx.Response(200, json={"data": {
            "id": "a.test", "type": "domain", "attributes": {"last_analysis_date": 123}
        }}),
        httpx.Response(200, json={}),
        httpx.Response(429),
    ])
    client = httpx.AsyncClient
    monkeypatch.setattr(virustotal.httpx, "AsyncClient", lambda **kwargs: client(
        transport=httpx.MockTransport(lambda request: next(responses)), **kwargs
    ))
    results = asyncio.run(virustotal.lookup(["a.test", "b.test", "c.test", "d.test"], "fixture-key"))
    assert [result["status"] for result in results] == ["found", "invalid_response", "rate_limited", "not_attempted"]
    assert results[0]["record"]["last_analysis_date"] == 123
    assert sum(result["matched"] for result in results) == 1


def test_private_url_fields_are_rejected_before_lookup():
    with pytest.raises(virustotal.VirusTotalError) as error:
        asyncio.run(virustotal.lookup(["https://example.test/?token=sentinel"], "fixture-key"))
    assert error.value.code == "invalid_indicator"
    assert "sentinel" not in str(error.value)


def test_reputation_rejects_a_record_for_a_different_indicator(monkeypatch):
    def respond(request):
        return httpx.Response(200, json={"data": {
            "id": "other.test", "type": "domain", "attributes": {"reputation": 1}
        }})

    client = httpx.AsyncClient
    monkeypatch.setattr(virustotal.httpx, "AsyncClient", lambda **kwargs: client(
        transport=httpx.MockTransport(respond), **kwargs
    ))

    result, = asyncio.run(virustotal.lookup(["example.test"], "fixture-key"))
    assert result["status"] == "invalid_response"
    assert result["matched"] is False
    assert "record" not in result
