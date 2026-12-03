import asyncio
import pytest
from datetime import datetime, timezone
from pathlib import Path

import pentest_mcp.tools.analysis as analysis_module
import pentest_mcp.mcp_server as mcp_server
from pentest_mcp.config import settings
from pentest_mcp.llm_providers import GeminiProvider
from pentest_mcp.models import Finding, Phase, ScanSession, Severity
from pentest_mcp.report_engine import generate_report
from pentest_mcp.session import SessionManager


def test_report_engine_uses_groq_by_default(monkeypatch):
    async def _run():
        monkeypatch.setattr(settings, "llm_provider", "groq", raising=False)

        called = {}

        class FakeGroqProvider:
            async def generate_report(self, target, findings, scan_metadata):
                called["target"] = target
                called["findings"] = findings
                called["scan_metadata"] = scan_metadata
                return "# Groq Threat Investigation Report"

        monkeypatch.setattr("pentest_mcp.llm_providers.GroqProvider", FakeGroqProvider)

        session = ScanSession(
            session_id="test-session",
            target="http://example.test",
            mode="quick",
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            findings=[],
            threat_assessment={
                "suspected_attack": "Web Injection Attack Path",
                "confidence_score": 85.0,
                "stride_category": "Tampering",
            },
        )

        report = await generate_report(session)

        assert called["target"] == "http://example.test"
        assert "threat_assessment" not in called["scan_metadata"]
        assert report.startswith("<!-- generated-by: groq -->")
        assert "# Groq Threat Investigation Report" in report
        assert "<!-- generated-by: basic-formatter -->" not in report

    asyncio.run(_run())


def test_groq_provider_prompt_includes_threat_intel_and_guardrails(monkeypatch):
    class FakeChoice:
        message = type("Msg", (), {"content": "# Combined Threat Investigation Report\n"})()

    class FakeCompletions:
        def __init__(self):
            self.captured_messages = []

        def create(self, **kwargs):
            self.captured_messages = kwargs.get("messages", [])
            return type("Resp", (), {"choices": [FakeChoice()]})()

    class FakeGroqClient:
        def __init__(self):
            self.chat = type("Chat", (), {"completions": FakeCompletions()})()

    fake_client = FakeGroqClient()
    from pentest_mcp.llm_providers import GroqProvider
    monkeypatch.setattr(GroqProvider, "client", property(lambda self: fake_client))

    async def _run():
        provider = GroqProvider()
        target = "http://localhost:3001"
        findings = [
            {"tool": "whatweb", "severity": "info", "title": "PHP 8.1", "description": "PHP runtime detected"}
        ]
        scan_metadata = {
            "mode": "quick",
            "threat_assessment": {
                "suspected_attack": "Remote Code Execution via Exposed Component",
                "stride_category": "Tampering",
                "confidence_score": 80.0,
                "mitre_attack": [{"technique_id": "T1190", "technique_name": "Exploit Public-Facing Application"}],
                "intrusive_actions_pending_approval": [{"tool": "commix", "reason": "Command injection validation"}],
                "steps_executed": [{"step_number": 1, "tool_selected": "whatweb", "requires_approval": False}],
            }
        }

        report = await provider.generate_report(target, findings, scan_metadata)
        assert "# Combined Threat Investigation Report" in report

        messages = fake_client.chat.completions.captured_messages
        assert len(messages) == 2
        system_content = messages[0]["content"]
        user_content = messages[1]["content"]

        # 1. Grounding and safety guardrails in system prompt
        assert "UNTRUSTED" in system_content or "untrusted" in system_content.lower()
        assert "EVIDENCE-ONLY REPORTING" in system_content
        assert "BLOCKED or PENDING APPROVAL" in system_content

        # 2. Complete data in user prompt
        assert "PHP 8.1" in user_content
        assert "Remote Code Execution via Exposed Component" in user_content
        assert "T1190" in user_content
        assert "commix" in user_content

    asyncio.run(_run())


def test_groq_failure_raises_or_falls_back_to_basic_report(monkeypatch):
    async def _run():
        class FailingGroqProvider:
            async def generate_report(self, target, findings, scan_metadata):
                raise ConnectionError("Groq API unreachable")

        monkeypatch.setattr("pentest_mcp.llm_providers.GroqProvider", FailingGroqProvider)

        session = ScanSession(
            session_id="test-fail-session",
            target="http://example.test",
            mode="quick",
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            findings=[{"tool": "nmap", "severity": "high", "title": "Open Port 22"}],
            threat_assessment={
                "suspected_attack": "SSH Credential Stuffing",
                "stride_category": "Elevation of Privilege",
                "confidence_score": 75.0,
                "intrusive_actions_pending_approval": [{"tool": "hydra", "reason": "Password guessing"}],
            },
        )

        # 1. When fallback is disabled, raises clear RuntimeError
        monkeypatch.setattr(settings, "allow_basic_report_fallback", False)
        with pytest.raises(RuntimeError) as exc_info:
            await generate_report(session)
        assert "report generation failed" in str(exc_info.value).lower()

        # 2. The fallback must also omit unverified intelligence.
        monkeypatch.setattr(settings, "allow_basic_report_fallback", True)
        fallback_report = await generate_report(session)
        assert fallback_report.startswith("<!-- generated-by: basic-formatter -->")
        assert "SSH Credential Stuffing" not in fallback_report
        assert "Elevation of Privilege" not in fallback_report
        assert "Open Port 22" in fallback_report

    asyncio.run(_run())


def test_mcp_get_report_with_threat_intelligence(monkeypatch, tmp_path):
    async def _run():
        monkeypatch.setattr(settings, "session_dir", tmp_path / "sessions", raising=False)
        monkeypatch.setattr(settings, "reports_dir", tmp_path / "reports", raising=False)
        settings.session_dir.mkdir(parents=True, exist_ok=True)
        settings.reports_dir.mkdir(parents=True, exist_ok=True)

        session_mgr = SessionManager()
        session_id = session_mgr.create_session("http://localhost:3001")
        await session_mgr.init_db(session_id)
        monkeypatch.setattr(mcp_server, "session_mgr", session_mgr)

        # Save threat assessment to session
        session_mgr.save_threat_assessment(session_id, {
            "target": "http://localhost:3001",
            "suspected_attack": "SQL Injection on Auth Endpoint",
            "confidence_score": 90.0,
            "stride_category": "Tampering",
            "recommended_mitigations": ["Use prepared statements"],
        })

        # Mock GroqProvider
        class MockGroqProvider:
            async def generate_report(self, target, findings, scan_metadata):
                intel = scan_metadata.get("threat_assessment", {})
                return f"# Security Assessment & Threat Investigation Report — {target}\n\nThreat: {intel.get('suspected_attack')}"

        monkeypatch.setattr("pentest_mcp.llm_providers.GroqProvider", MockGroqProvider)

        result = await mcp_server.call_tool("get_report", {"session_id": session_id})
        assert len(result) == 1
        text = result[0].text
        assert "<!-- generated-by: groq -->" in text
        assert "SQL Injection on Auth Endpoint" not in text

        # Verify saved report accessible via summary
        summary = session_mgr.read_summary(session_id)
        assert summary.report_path
        report_file = Path(summary.report_path)
        assert report_file.exists()
        assert "SQL Injection on Auth Endpoint" not in report_file.read_text(encoding="utf-8")

        # Verify session local copy
        local_copy = session_mgr.get_session_path(session_id) / "report.md"
        assert local_copy.exists()

    asyncio.run(_run())


def test_analysis_generate_report_saves_shared_and_session_copy(monkeypatch, tmp_path):
    async def _run():
        monkeypatch.setattr(settings, "session_dir", tmp_path / "sessions", raising=False)
        monkeypatch.setattr(settings, "reports_dir", tmp_path / "reports", raising=False)
        settings.session_dir.mkdir(parents=True, exist_ok=True)
        settings.reports_dir.mkdir(parents=True, exist_ok=True)

        session_mgr = SessionManager()
        session_id = session_mgr.create_session("http://example.test")
        await session_mgr.init_db(session_id)

        finding = Finding(
            id="finding-1",
            tool="demo-tool",
            severity=Severity.HIGH,
            title="Demo finding",
            description="A test finding for the report pipeline.",
            evidence={"proof": "demo"},
        )
        await session_mgr.save_finding(session_id, finding)

        summary = session_mgr.read_summary(session_id)
        summary.current_phase = Phase.ANALYSIS_COMPLETE
        summary.scan_mode = "quick"
        summary.scan_start_time = datetime.now(timezone.utc)
        summary.scan_end_time = datetime.now(timezone.utc)
        session_mgr._write_summary(session_id, summary)

        async def fake_render_report(session):
            return "# Report\n\nRendered by Gemini."

        monkeypatch.setattr(analysis_module, "render_report", fake_render_report)

        result = await analysis_module.generate_report(session_id)

        shared_report_path = Path(result["report_path"])
        legacy_report_path = Path(result["legacy_report_path"])

        assert shared_report_path.exists()
        assert legacy_report_path.exists()
        assert shared_report_path.parent == settings.reports_dir
        assert legacy_report_path.parent == session_mgr.get_session_path(session_id)
        assert shared_report_path.read_text(encoding="utf-8") == legacy_report_path.read_text(encoding="utf-8")

        updated_summary = session_mgr.read_summary(session_id)
        assert updated_summary.report_path == str(shared_report_path)

    asyncio.run(_run())


def test_get_report_rejects_empty_session(monkeypatch, tmp_path):
    async def _run():
        monkeypatch.setattr(settings, "session_dir", tmp_path / "sessions", raising=False)
        monkeypatch.setattr(settings, "reports_dir", tmp_path / "reports", raising=False)
        settings.session_dir.mkdir(parents=True, exist_ok=True)
        settings.reports_dir.mkdir(parents=True, exist_ok=True)

        session_mgr = SessionManager()
        session_id = session_mgr.create_session("http://example.test")
        await session_mgr.init_db(session_id)
        monkeypatch.setattr(mcp_server, "session_mgr", session_mgr)

        result = await mcp_server.call_tool("get_report", {"session_id": session_id})
        assert result
        assert "No findings were recorded for session" in result[0].text

    asyncio.run(_run())


def test_gemini_report_prompt_includes_target(monkeypatch):
    class FakeResponse:
        text = "# Report\n"

    captured = {}

    class FakeModels:
        async def generate_content(self, **kwargs):
            captured.update(kwargs)
            return FakeResponse()

    class FakeClient:
        def __init__(self):
            self.aio = type("AIO", (), {"models": FakeModels()})()

    monkeypatch.setattr(GeminiProvider, "client", property(lambda self: FakeClient()))

    async def _run():
        provider = GeminiProvider()
        await provider.generate_report(
            "http://localhost:3001",
            [{"tool": "demo", "severity": "low", "title": "Test", "description": "Demo"}],
            {"mode": "quick"},
        )

    asyncio.run(_run())
    assert "http://localhost:3001" in captured["contents"]


def test_report_engine_replaces_placeholder_target():
    from pentest_mcp.report_engine import _finalize_report

    report = """# Security Assessment Report — [Target System Name]

Target: [Target System Name]
"""

    cleaned = _finalize_report(report, "http://localhost:3001")

    assert "[Target System Name]" not in cleaned
    assert "http://localhost:3001" in cleaned


def test_report_engine_collapses_duplicate_target_in_title():
    from pentest_mcp.report_engine import _finalize_report

    report = """# Security Assessment Report — http://localhost:3001 — http://localhost:3001

## Executive Summary
"""

    cleaned = _finalize_report(report, "http://localhost:3001")

    assert cleaned.startswith("# Security Assessment Report — http://localhost:3001")
    assert cleaned.splitlines()[0] == "# Security Assessment Report — http://localhost:3001"
