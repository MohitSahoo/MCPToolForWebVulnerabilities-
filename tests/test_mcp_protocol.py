"""Protocol-level smoke tests for the stdio MCP server.

These tests intentionally use an MCP client instead of importing call_tool(), so
they exercise initialization, tool discovery, JSON schema validation, and result
serialization over the configured transport.
"""

import asyncio
import json
import os
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


def test_stdio_mcp_discovery_and_safe_call(tmp_path: Path) -> None:
    async def exercise() -> None:
        environment = os.environ.copy()
        environment["PENTEST_MCP_DATA_DIR"] = str(tmp_path / "data")
        environment["PYTHONPATH"] = str(Path.cwd())
        environment["VIRUSTOTAL_API_KEY"] = "offline-fixture-key"
        server = StdioServerParameters(
            command="python3",
            args=["-m", "pentest_mcp.mcp_server"],
            cwd=str(Path.cwd()),
            env=environment,
        )
        async with stdio_client(server) as streams:
            async with ClientSession(*streams) as client:
                initialized = await client.initialize()
                assert initialized.serverInfo.name == "pentest-mcp"

                tools = await client.list_tools()
                by_name = {tool.name: tool for tool in tools.tools}
                assert {"ping", "start_packet_capture", "analyze_pcap", "get_forensics_snapshot", "get_attack_timeline", "get_recent_web_activity", "get_evidence_event", "link_evidence_to_finding"} <= set(by_name)
                assert "consent" in by_name["nmap"].inputSchema["properties"]
                assert "consent" in by_name["nmap"].inputSchema["required"]
                assert "session_id" in by_name["stop_packet_capture"].inputSchema["required"]

                ping = await client.call_tool("ping", {})
                assert not ping.isError
                assert json.loads(ping.content[0].text)["status"] == "ok"

                assert "get_threat_intel_report" in by_name
                assert "get_website_threat_briefing" in by_name
                report_denied = await client.call_tool(
                    "get_threat_intel_report", {"sha256": "a" * 64, "consent": False}
                )
                assert report_denied.isError
                assert report_denied.structuredContent["error"]["code"] == "consent_required"
                lookup_denied = await client.call_tool("get_threat_intel", {"indicators": ["example.test"]})
                assert lookup_denied.isError
                assert lookup_denied.structuredContent["error"]["code"] == "consent_required"
                retired = await client.call_tool("investigate_threat", {"target": "localhost", "consent": True})
                assert retired.isError
                assert retired.structuredContent["error"]["code"] == "automatic_investigation_disabled"

                # This reaches the real MCP dispatcher but must be rejected before
                # any security binary or network operation can run.
                denied = await client.call_tool(
                    "nmap", {"host": "localhost", "session_id": "invalid", "consent": False}
                )
                assert denied.isError
                assert json.loads(denied.content[0].text)["error"]["code"] == "consent_required"

    asyncio.run(exercise())
