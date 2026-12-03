"""MCP-level real tcpdump -> tshark/Zeek lifecycle test.

The test is skipped when the host denies BPF capture access (common in CI and
restricted desktop sandboxes); it never substitutes a synthetic PCAP.
"""

import asyncio
import json
import os
import socket
from pathlib import Path

import pytest

from pentest_mcp.mcp_server import call_tool


@pytest.mark.skipif(
    os.getenv("PENTEST_MCP_TEST_LIVE_CAPTURE") != "1",
    reason="Set PENTEST_MCP_TEST_LIVE_CAPTURE=1 to run the macOS capture integration.",
)
def test_real_tcpdump_capture_and_tshark_zeek_analysis() -> None:
    async def exercise() -> None:
        init = await call_tool("init_session", {"target": "http://localhost"})
        session_id = init[0].text.split("Session initialized: ", 1)[1].splitlines()[0]

        started = await call_tool(
            "start_packet_capture",
            {
                "session_id": session_id,
                "interface": "lo0",
                "backend": "tcpdump",
                "duration_seconds": 3,
                "packet_limit": 20,
                "consent": True,
            },
        )
        if getattr(started, "isError", False):
            pytest.skip(started.content[0].text)
        started_text = started.content[0].text if hasattr(started, "content") else started[0].text
        capture = json.loads(started_text)
        capture_id = capture["capture_id"]

        # Generate one local flow while tcpdump is bounded and running.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.2)
        try:
            sock.connect(("127.0.0.1", 1))
        except OSError:
            pass
        finally:
            sock.close()

        stopped = await call_tool(
            "stop_packet_capture",
                {"capture_id": capture_id, "session_id": session_id, "consent": True},
        )
        stopped_text = stopped.content[0].text if hasattr(stopped, "content") else stopped[0].text
        stopped_data = json.loads(stopped_text)
        if stopped_data.get("status") != "completed":
            pytest.skip(stopped_data.get("error", "tcpdump could not produce a completed PCAP"))
        assert stopped_data["backend"] == "tcpdump"
        assert Path(stopped_data["pcap_path"]).is_file()
        assert stopped_data["pcap_sha256"]

        analyzed = await call_tool(
            "analyze_pcap",
            {
                "session_id": session_id,
                "capture_id": capture_id,
                "analyzer": "tshark_zeek",
                "consent": True,
            },
        )
        analyzed_text = analyzed.content[0].text if hasattr(analyzed, "content") else analyzed[0].text
        assert not getattr(analyzed, "isError", False), analyzed_text
        result = json.loads(analyzed_text)
        assert result["analyzer"] == "tshark_zeek"
        assert Path(result["evidence_metadata"]["storage_reference"]).is_file()
        assert all(Path(artifact["storage_reference"]).exists() for artifact in result["derived_artifacts"])
        assert any("tshark" in artifact["source"].lower() for artifact in result["derived_artifacts"])
        assert any("zeek" in artifact["source"].lower() for artifact in result["derived_artifacts"])

    asyncio.run(exercise())
