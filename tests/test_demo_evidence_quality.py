import asyncio
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from pentest_mcp import attack_timeline, forensic_briefing, forensics, mcp_server
from pentest_mcp.session import SessionManager


def test_header_review_reports_coverage_without_following_redirects(tmp_path, monkeypatch):
    manager = SessionManager(tmp_path)
    session_id = manager.create_session("http://127.0.0.1:3001")
    monkeypatch.setattr(mcp_server, "session_mgr", manager)
    scope = tmp_path / "SCOPE"
    scope.write_text("127.0.0.1\n")
    monkeypatch.setenv("SCOPE_FILE", os.fspath(scope))

    original_client = httpx.AsyncClient
    requests = []

    def respond(request):
        requests.append(request)
        return httpx.Response(302, headers={
            "Location": "http://outside.example/",
            "Set-Cookie": "secret=never-returned",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
            "X-Frame-Options": "DENY",
        })

    monkeypatch.setattr(mcp_server.httpx, "AsyncClient", lambda **kwargs: original_client(
        transport=httpx.MockTransport(respond), **kwargs
    ))
    result = asyncio.run(mcp_server.call_tool("inspect_response_headers", {"session_id": session_id, "consent": True}))
    assert not result.isError
    data = result.structuredContent
    assert data["status_code"] == 302 and len(requests) == 1
    assert data["security_header_coverage"]["strict-transport-security"] == "not_assessed_on_http"
    assert data["security_header_coverage"]["x-frame-options"] == "present"
    assert data["security_header_coverage"]["content-security-policy"] == "absent"
    assert "credentialed reads" in data["observations"][0]
    assert "never-returned" not in json.dumps(data)


def test_timeline_redacts_legacy_urls_and_rejects_cross_session_paths(tmp_path, monkeypatch):
    monkeypatch.setattr(attack_timeline.settings, "session_dir", tmp_path)
    scope = tmp_path / "SCOPE"
    scope.write_text("127.0.0.1\n")
    monkeypatch.setenv("SCOPE_FILE", str(scope))
    url = "http://user:legacy-secret@127.0.0.1:3001/path?token=legacy-secret#legacy-secret"
    event = attack_timeline.AttackTimelineEvent(
        session_id="11111111", tool_id="fixture", test_run_id="RUN-1", duration_ms=1,
        target="http://127.0.0.1:3001", method="GET", url=url, endpoint="/path?token=legacy-secret",
    )
    attack_timeline.append_event(event)
    assert attack_timeline.get_event("22222222", f"../11111111/attack_timeline/{event.evidence_id}") is None
    listed, = attack_timeline.list_events("11111111")
    assert listed["url"] == "http://127.0.0.1:3001/path"
    assert "legacy-secret" not in json.dumps(attack_timeline.get_event("11111111", event.evidence_id))


def test_faculty_briefing_retries_invalid_citations(tmp_path, monkeypatch):
    folder = tmp_path / "REPORT-000000000001"
    folder.mkdir()
    bundle = folder / "evidence-report.json"
    bundle.write_text(json.dumps({
        "source": {"path": "/demo/invoice.svg", "sha256": "a" * 64, "size_bytes": 1},
        "comparisons": {}, "unavailable": {}, "observations": {},
    }))
    citations = iter(["E99", "E1"])
    calls = []

    def complete(**kwargs):
        calls.append(kwargs)
        data = {"sections": [{"heading": "Summary", "text": "One fixture was reviewed.", "citations": [next(citations)]}]}
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(data)))])

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=complete)))
    client.with_options = lambda **kwargs: client
    monkeypatch.setattr(forensic_briefing, "GroqProvider", lambda: SimpleNamespace(client=client, model="fixture-model"))
    result = asyncio.run(forensic_briefing.build_faculty_briefing(tmp_path, [folder.name]))
    assert len(calls) == 2
    assert "Evidence: E1" in result["markdown"]
    assert "E99" not in result["markdown"]
    assert result["sources"]["E1"]["path"] == str(bundle)


def test_offline_demo_uses_native_tools_over_mcp(tmp_path, monkeypatch):
    required = ("qpdf", "capinfos", "tshark", "zeek")
    missing = [binary for binary in required if not forensics._find_executable(binary)]
    if missing:
        pytest.skip("Required demo executables are missing: " + ", ".join(missing))
    root = Path(__file__).resolve().parents[1]
    evidence = root / "evidence"
    missing_fixtures = [name for name in (
        "SYNTHETIC_analyzer_test.pcap", "suspicious-demo/invoice-with-attachment.pdf",
        "suspicious-demo/invoice.exe", "demo-file-forensics.plist",
    ) if not (evidence / name).is_file()]
    if missing_fixtures:
        pytest.skip("Missing demo files: " + ", ".join(missing_fixtures))
    scope = tmp_path / "SCOPE"
    scope.write_text("localhost\n")
    monkeypatch.delenv("PENTEST_MCP_DATA_DIR", raising=False)
    params = StdioServerParameters(command=sys.executable, args=["-m", "pentest_mcp.mcp_server"], cwd=str(root), env={
        "PENTEST_MCP_EVIDENCE_DIR": str(evidence),
        "PENTEST_MCP_SESSION_DIR": str(tmp_path / "sessions"),
        "PENTEST_MCP_REPORTS_DIR": str(tmp_path / "reports"),
        "SCOPE_FILE": str(scope),
    })

    async def exercise():
        async with stdio_client(params) as (reader, writer):
            async with ClientSession(reader, writer) as client:
                await client.initialize()
                init = await client.call_tool("init_session", {"target": "localhost"})
                assert not init.isError
                session_id = init.content[0].text.splitlines()[0].removeprefix("Session initialized: ")
                context = {"session_id": session_id, "consent": True}
                inventory = await client.call_tool("list_local_demo_evidence", context)
                assert not inventory.isError
                assert "SYNTHETIC_analyzer_test.pcap" in {
                    item["evidence_path"] for item in inventory.structuredContent["files"]
                }
                report = await client.call_tool("build_forensic_evidence_report", {
                    **context, "kind": "capture", "evidence_path": "SYNTHETIC_analyzer_test.pcap",
                })
                assert not report.isError
                capture = report.structuredContent["result"]
                assert not capture["unavailable"]
                assert capture["observations"]["packet_analysis"]["analyzer"] == "tshark_zeek"
                assert Path(capture["markdown_path"]).is_file()
                query = {
                    **context, "pdf_path": "suspicious-demo/invoice-with-attachment.pdf",
                    "attachment_key": "invoice.exe",
                }
                for candidate, expected in [
                    ("suspicious-demo/invoice.exe", True),
                    ("demo-file-forensics.plist", False),
                ]:
                    compared = await client.call_tool("compare_pdf_attachment_hash", {**query, "comparison_path": candidate})
                    assert not compared.isError
                    assert compared.structuredContent["result"]["match"] is expected
                    assert Path(compared.structuredContent["result"]["artifact_path"]).is_file()

    asyncio.run(exercise())
