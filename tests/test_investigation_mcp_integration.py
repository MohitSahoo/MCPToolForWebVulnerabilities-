"""Regression checks for report generation from recorded findings."""

from unittest.mock import AsyncMock

import pytest
from structlog.testing import CapturingLogger

from pentest_mcp import mcp_server, report_engine
from pentest_mcp.config import settings
from pentest_mcp.models import Finding, Severity
from pentest_mcp.session import SessionManager


@pytest.mark.asyncio
async def test_get_report_does_not_start_investigation(tmp_path, monkeypatch):
    manager = SessionManager(tmp_path / "sessions")
    session_id = manager.create_session("http://localhost")
    await manager.init_db(session_id)
    await manager.save_finding(session_id, Finding(
        id="observed-header",
        tool="headers",
        severity=Severity.INFO,
        title="Observed response header",
        description="Recorded observation",
    ))
    monkeypatch.setattr(mcp_server, "session_mgr", manager)
    monkeypatch.setattr(settings, "reports_dir", tmp_path / "reports")
    investigation = AsyncMock(side_effect=AssertionError("Report must never start investigation"))
    monkeypatch.setattr(mcp_server.default_investigation_agent, "investigate", investigation)
    render = AsyncMock(return_value="# Recorded observations")
    monkeypatch.setattr(report_engine, "generate_report", render)

    result = await mcp_server.call_tool("get_report", {"session_id": session_id})

    assert "Recorded observations" in result[0].text
    assert render.await_args.args[0].findings
    investigation.assert_not_awaited()
    assert manager.get_threat_assessment(session_id) is None


@pytest.mark.asyncio
async def test_website_briefing_uses_recorded_findings(tmp_path, monkeypatch):
    manager = SessionManager(tmp_path / "sessions")
    session_id = manager.create_session("http://localhost")
    await manager.init_db(session_id)
    await manager.save_finding(session_id, Finding(
        id="header-1", tool="headers", severity=Severity.MEDIUM,
        title="Missing CSP header", description="Header missing",
        evidence={"raw": "private-evidence-marker"},
    ))
    monkeypatch.setattr(mcp_server, "session_mgr", manager)
    args = {"session_id": session_id, "consent": False}
    denied = await mcp_server.call_tool("get_website_threat_briefing", args)
    assert denied.isError
    args["consent"] = True
    result = await mcp_server.call_tool("get_website_threat_briefing", args)
    assert not result.isError
    markdown = result.structuredContent["report_markdown"]
    assert "header-1 (headers)" in markdown
    assert "Content Security Policy in report-only mode" in markdown
    assert "## Conditional risk scenarios" in markdown
    assert "Missing CSP header (header-1)" in markdown
    assert "A separate flaw lets untrusted script run in the page." in markdown
    assert "possible effects remain unverified" in markdown
    assert "private-evidence-marker" not in markdown
    assert "**Sequence:** Unverified" in markdown and "**APT group:** Unattributed" in markdown


@pytest.mark.asyncio
async def test_rejected_lookup_keeps_sensitive_arguments_out_of_logs(monkeypatch):
    logger = CapturingLogger()
    monkeypatch.setattr(mcp_server, "logger", logger)
    sensitive_value = "regression-secret-token"

    result = await mcp_server.call_tool("get_threat_intel", {
        "indicators": [f"https://example.test/?token={sensitive_value}"],
        "consent": True,
    })

    assert result.isError
    assert result.structuredContent["error"]["code"] == "invalid_indicator"
    assert sensitive_value not in repr(result)
    assert len(logger.calls) == 1
    event = logger.calls[0]
    assert event.method_name == "info"
    assert event.args == ("tool_called",)
    assert event.kwargs == {"tool": "get_threat_intel"}

