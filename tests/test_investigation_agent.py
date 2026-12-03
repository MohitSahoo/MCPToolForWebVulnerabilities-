"""Unit tests for AI-driven Threat Investigation Agent."""

import pytest
from pentest_mcp.investigation_agent import (
    ThreatInvestigationAgent,
    InvestigationHypothesis,
    InvestigationStep,
    AgentThreatAssessment,
)
from pentest_mcp.mcp_server import list_tools, call_tool


class TestThreatInvestigationAgent:
    """Test suite for ThreatInvestigationAgent."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("consent", [False, True])
    async def test_automatic_investigation_is_disabled(self, consent):
        agent = ThreatInvestigationAgent()
        with pytest.raises(RuntimeError, match="Automatic investigation is disabled"):
            await agent.investigate(target="localhost", consent=consent)

    @pytest.mark.asyncio
    async def test_plan_investigation_step_offline(self):
        """Verify planning a single next step without executing it."""
        agent = ThreatInvestigationAgent()
        agent._groq_client = None
        findings = [{"title": "Exposed .env file", "description": "JWT Secret key exposed in repo"}]
        
        hypothesis, tool_name, tool_args, reasoning = await agent._reason_next_step(
            target="localhost",
            findings=findings,
            history=[],
            focus_query="Analyze secrets exposure",
        )

        assert isinstance(hypothesis, InvestigationHypothesis)
        assert hypothesis.stride_category in ["Information Disclosure", "Tampering", "Elevation of Privilege"]
        assert hypothesis.mitre_technique_id.startswith("T")
        assert tool_name in ["whatweb", "ffuf", "wafw00f", "arjun", "nuclei", "conclude"]
        assert reasoning


@pytest.mark.asyncio
class TestMCPInvestigationTools:
    """Test MCP tool registration and invocation for agentic investigation."""

    async def test_tools_registered(self):
        tools = await list_tools()
        names = {t.name for t in tools}
        assert "investigate_threat" in names
        assert "plan_investigation_step" in names

    async def test_call_plan_investigation_step(self, monkeypatch):
        from pentest_mcp.investigation_agent import default_investigation_agent
        monkeypatch.setattr(default_investigation_agent, "_groq_client", None)
        res = await call_tool("plan_investigation_step", {
            "target": "localhost",
            "findings": [{"title": "Suspected SQL Injection", "description": "Unfiltered input on /login"}]
        })
        assert len(res) == 1
        assert "hypothesis" in res[0].text
        assert "recommended_tool" in res[0].text
        assert "scope_status" in res[0].text

    async def test_call_investigate_threat(self):
        res = await call_tool("investigate_threat", {
            "target": "localhost",
            "findings": [{"title": "Technology banner disclosure", "description": "Apache 2.4.49"}],
            "max_iterations": 1,
            "consent": False
        })
        assert res.isError
        assert res.structuredContent["error"]["code"] == "automatic_investigation_disabled"
