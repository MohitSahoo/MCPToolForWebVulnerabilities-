"""Three focused end-to-end forensics contract checks.

The happy case uses normalized records as the input to the read-only snapshot
layer; real tshark/Zeek/Suricata integration remains covered separately by the
real-tool test module. No mocked record is presented as a real capture here.
"""

import asyncio
import json
from pathlib import Path

from pentest_mcp.forensics import EvidenceMetadata, NetworkAnalysisResult, NetworkEvent, build_forensic_snapshot
from pentest_mcp.mcp_server import call_tool


def _analysis() -> NetworkAnalysisResult:
    return NetworkAnalysisResult(
        session_id="three-case-session",
        evidence_sha256="0" * 64,
        evidence_metadata=EvidenceMetadata(
            evidence_id="E-1", session_id="three-case-session", source="fixture-analysis",
            storage_reference="/tmp/fixture-analysis.pcap", sha256="0" * 64,
            size_bytes=1, media_type="application/vnd.tcpdump.pcap",
        ),
        analyzer="tshark_zeek",
        events=[
            NetworkEvent(protocol="DNS", src_ip="192.0.2.10", dst_ip="8.8.8.8", dns_query="example.test"),
            NetworkEvent(protocol="HTTP", src_ip="192.0.2.10", dst_ip="192.0.2.20", dst_port=443,
                         http_method="GET", http_host="example.test", http_uri="/"),
        ],
    )


def test_forensics_happy_case_snapshot_contains_observed_facts():
    snapshot = build_forensic_snapshot([_analysis()])
    assert snapshot["event_count"] == 2
    assert snapshot["observed"]["dns_queries"] == ["example.test"]
    assert snapshot["observed"]["http_request_count"] == 1
    assert "no compromise" in snapshot["interpretation"]


def test_forensics_edge_case_rejects_unbounded_snapshot_limit():
    try:
        build_forensic_snapshot([_analysis()], limit=5001)
    except ValueError as exc:
        assert "between 1 and 5000" in str(exc)
    else:
        raise AssertionError("unbounded snapshot limit was accepted")


def test_forensics_failure_case_returns_structured_missing_artifact_error(tmp_path, monkeypatch):
    async def run():
        from pentest_mcp import mcp_server
        monkeypatch.setattr(mcp_server.settings, "evidence_dir", tmp_path / "evidence")
        monkeypatch.setattr(mcp_server.settings, "session_dir", tmp_path / "sessions")
        mcp_server.settings.evidence_dir.mkdir(parents=True, exist_ok=True)
        mcp_server.settings.session_dir.mkdir(parents=True, exist_ok=True)
        init = await call_tool("init_session", {"target": "http://127.0.0.1"})
        session_id = init[0].text.split("Session initialized: ", 1)[1].splitlines()[0]
        result = await call_tool("analyze_pcap", {
            "session_id": session_id, "pcap_path": str(tmp_path / "evidence" / "missing.pcap"), "consent": True,
        })
        text = result.content[0].text if hasattr(result, "content") else result[0].text
        payload = json.loads(text)
        assert payload["status"] == "file_not_found"
        assert "missing.pcap" in payload["error"]

    asyncio.run(run())
