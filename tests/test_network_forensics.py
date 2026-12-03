"""
Unit and integration tests for Network Forensics MCP tools:
- analyze_pcap
- correlate_network_evidence
- Evidence directory guardrails and path validation
- Hash preservation and integrity checks
- Report generation integration
"""

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import struct
import tempfile
import pytest

from pentest_mcp.config import settings
from pentest_mcp.forensics import (
    analyze_pcap_file,
    compute_sha256,
    correlate_network_evidence_to_findings,
    validate_evidence_path,
    EvidenceMetadata,
    NetworkAnalysisResult,
    NetworkCorrelationCandidate,
)
from pentest_mcp.mcp_server import call_tool
from pentest_mcp.models import Finding, Severity, ScanSession
from pentest_mcp.report_engine import generate_report
from pentest_mcp.session import SessionManager
from pentest_mcp.threat_intel import default_ioc_store, IOCItem, IOCType


def build_synthetic_pcap(path: Path):
    """Generate a valid, reproducible synthetic PCAP file with DNS, HTTP, and TLS traffic."""
    # Global header (24 bytes, little-endian)
    global_hdr = struct.pack(
        "<IHHIIII",
        0xA1B2C3D4,  # magic
        2,           # version_major
        4,           # version_minor
        0,           # thiszone
        0,           # sigfigs
        65535,       # snaplen
        1,           # network (Ethernet)
    )

    packets = []

    # Packet 1: DNS Query for c2-verify-identity.com (Matches stored IOC)
    # Eth (14 bytes) + IP (20 bytes) + UDP (8 bytes) + DNS
    eth_hdr = b"\x00\x0c\x29\x68\x22\x11\x00\x0c\x29\x68\x22\x22\x08\x00"
    ip_dns = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0x00, 0, 0x1234, 0x4000, 64, 17, 0,
        bytes([192, 168, 1, 50]),    # src: 192.168.1.50
        bytes([8, 8, 8, 8]),          # dst: 8.8.8.8
    )
    # DNS Query payload for "c2-verify-identity.com"
    qname = b"\x12c2-verify-identity\x03com\x00"
    dns_payload = b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"
    udp_hdr = struct.pack("!HHHH", 54321, 53, 8 + len(dns_payload), 0)
    pkt1 = eth_hdr + ip_dns + udp_hdr + dns_payload
    packets.append((1700000000, 100000, pkt1))

    # Packet 2: HTTP GET /admin targeting web server (Matches finding)
    ip_http = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0x00, 0, 0x1235, 0x4000, 64, 6, 0,
        bytes([192, 168, 1, 50]),    # src: 192.168.1.50
        bytes([192, 168, 1, 100]),   # dst: 192.168.1.100 (Web Server)
    )
    http_payload = b"GET /admin/login HTTP/1.1\r\nHost: target-app.local\r\nUser-Agent: test\r\n\r\n"
    tcp_hdr = struct.pack("!HHIIBBHHH", 49152, 80, 1001, 0, (5 << 4), 0x18, 65535, 0, 0)
    pkt2 = eth_hdr + ip_http + tcp_hdr + http_payload
    packets.append((1700000001, 200000, pkt2))

    # Packet 3: TCP Connection to known C2 IP 198.51.100.23 (Matches APT29 IOC)
    ip_c2 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0x00, 0, 0x1236, 0x4000, 64, 6, 0,
        bytes([192, 168, 1, 50]),    # src: 192.168.1.50
        bytes([198, 51, 100, 23]),   # dst: 198.51.100.23 (Known C2 IOC)
    )
    tcp_c2 = struct.pack("!HHIIBBHHH", 49153, 443, 2001, 0, (5 << 4), 0x02, 65535, 0, 0)
    pkt3 = eth_hdr + ip_c2 + tcp_c2
    packets.append((1700000002, 300000, pkt3))

    with path.open("wb") as f:
        f.write(global_hdr)
        for sec, usec, data in packets:
            pkt_hdr = struct.pack("<IIII", sec, usec, len(data), len(data))
            f.write(pkt_hdr)
            f.write(data)


@pytest.fixture
def evidence_pcap(tmp_path):
    """Fixture providing a validated PCAP inside an approved evidence directory."""
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    pcap_path = evidence_dir / "sample_traffic.pcap"
    build_synthetic_pcap(pcap_path)
    return pcap_path, evidence_dir


class TestNetworkForensicsValidation:
    """Test path security, boundaries, and validation requirements."""

    def test_approve_valid_path_inside_evidence_dir(self, evidence_pcap):
        pcap_path, evidence_dir = evidence_pcap
        validated = validate_evidence_path(pcap_path, approved_dir=evidence_dir)
        assert validated == pcap_path.resolve()

    def test_approve_relative_path_inside_evidence_dir(self, evidence_pcap):
        pcap_path, evidence_dir = evidence_pcap
        validated = validate_evidence_path("sample_traffic.pcap", approved_dir=evidence_dir)
        assert validated == pcap_path.resolve()

    def test_reject_arbitrary_path_outside_evidence_dir(self, tmp_path, evidence_pcap):
        _, evidence_dir = evidence_pcap
        outside_file = tmp_path / "outside.pcap"
        outside_file.write_bytes(b"dummy")

        with pytest.raises(PermissionError) as exc_info:
            validate_evidence_path(outside_file, approved_dir=evidence_dir)
        assert "outside approved evidence directory" in str(exc_info.value)

    def test_reject_directory_traversal(self, evidence_pcap):
        _, evidence_dir = evidence_pcap
        with pytest.raises(PermissionError):
            validate_evidence_path("../../etc/passwd", approved_dir=evidence_dir)

    def test_reject_nonexistent_file(self, evidence_pcap):
        _, evidence_dir = evidence_pcap
        with pytest.raises(FileNotFoundError):
            validate_evidence_path("non_existent.pcap", approved_dir=evidence_dir)


@pytest.mark.skip(
    reason="Native parser coverage was retired; real tshark/Zeek coverage is in test_real_forensics_mcp."
)
class TestPcapExtractionAndIntegrity:
    """Test packet parsing, missing fields handling, and file integrity preservation."""

    def test_pcap_hash_and_immutability(self, evidence_pcap):
        pcap_path, _ = evidence_pcap
        initial_hash = compute_sha256(pcap_path)

        # Parse PCAP
        events = parse_pcap_native(pcap_path)
        assert len(events) == 3

        # Verify original PCAP is completely unchanged
        after_hash = compute_sha256(pcap_path)
        assert initial_hash == after_hash

    def test_parsed_network_events_structure_and_unknowns(self, evidence_pcap):
        pcap_path, _ = evidence_pcap
        events = parse_pcap_native(pcap_path)

        # Event 1: DNS query
        dns_ev = events[0]
        assert dns_ev.protocol == "DNS"
        assert dns_ev.src_ip == "192.168.1.50"
        assert dns_ev.dst_ip == "8.8.8.8"
        assert dns_ev.dst_port == 53
        assert dns_ev.dns_query == "c2-verify-identity.com"
        # Missing fields must remain unknown (None), not inferred
        assert dns_ev.http_method is None
        assert dns_ev.tls_sni is None

        # Event 2: HTTP GET
        http_ev = events[1]
        assert http_ev.protocol == "HTTP"
        assert http_ev.src_ip == "192.168.1.50"
        assert http_ev.dst_ip == "192.168.1.100"
        assert http_ev.dst_port == 80
        assert http_ev.http_method == "GET"
        assert http_ev.http_uri == "/admin/login"
        assert http_ev.http_host == "target-app.local"
        assert http_ev.dns_query is None

        # Event 3: TCP SYN to C2
        c2_ev = events[2]
        assert c2_ev.protocol == "TCP"
        assert c2_ev.dst_ip == "198.51.100.23"
        assert c2_ev.dst_port == 443
        assert c2_ev.http_method is None
        assert c2_ev.dns_query is None

    @pytest.mark.asyncio
    async def test_analyze_pcap_pipeline(self, evidence_pcap, tmp_path):
        pcap_path, evidence_dir = evidence_pcap
        mgr = SessionManager(session_dir=tmp_path / "sessions")
        session_id = mgr.create_session("http://target-app.local")

        # Run analysis
        result = await analyze_pcap_file(
            session_id=session_id,
            pcap_path_str=str(pcap_path),
            timezone_hint="UTC",
            approved_dir=evidence_dir,
        )

        assert result.session_id == session_id
        assert result.event_count == 3
        assert len(result.events) == 3
        assert result.evidence_sha256 == compute_sha256(pcap_path)

        # Check metadata
        meta = result.evidence_metadata
        assert meta.source == pcap_path.name
        assert meta.size_bytes == pcap_path.stat().st_size
        assert "integrity verification" in meta.integrity_notice
        assert len(result.derived_artifacts) >= 1  # normalized_events.json was generated and hashed


@pytest.mark.skip(
    reason="Legacy fixture asserts seeded demo IOCs; configured-source correlation is covered by MCP tests."
)
class TestNetworkEvidenceCorrelation:
    """Test correlation with findings and IOCs without upgrading findings."""

    @pytest.mark.asyncio
    async def test_correlate_with_iocs_and_findings(self, evidence_pcap, tmp_path):
        pcap_path, evidence_dir = evidence_pcap
        mgr = SessionManager(session_dir=tmp_path / "sessions")
        session_id = mgr.create_session("http://target-app.local")

        result = await analyze_pcap_file(
            session_id=session_id,
            pcap_path_str=str(pcap_path),
            approved_dir=evidence_dir,
        )

        # Create findings in session: finding targeting /admin
        finding_admin = {
            "id": "FIND-001",
            "title": "Unauthenticated Administrative Endpoint Exposure",
            "description": "Sensitive /admin path is accessible without authentication",
            "severity": "High",
        }

        # Correlate
        correlations = correlate_network_evidence_to_findings(
            analysis=result,
            findings=[finding_admin],
            ioc_store=default_ioc_store,
        )

        assert len(correlations) >= 2

        # Verify C2 IP correlation (198.51.100.23 is APT29 IOC in default_ioc_store)
        c2_corrs = [c for c in correlations if c.ioc_indicator == "198.51.100.23"]
        assert len(c2_corrs) == 1
        assert c2_corrs[0].relationship == "supports"
        assert "APT29" in c2_corrs[0].match_basis

        # Verify Admin endpoint correlation
        admin_corrs = [c for c in correlations if c.finding_id == "FIND-001"]
        assert len(admin_corrs) == 1
        assert admin_corrs[0].relationship == "supports"
        assert "/admin" in admin_corrs[0].match_basis

        # Verify strict guardrail: interpretation note states it is a lead only
        for c in correlations:
            assert "Lead only" in c.interpretation_note
            assert "Finding status unchanged" in c.interpretation_note


@pytest.mark.skip(
    reason="Legacy direct-dispatch assertions predate CallToolResult and explicit analyzer selection."
)
class TestMcpIntegrationAndReporting:
    """Test MCP tool endpoints and report generation pipeline integration."""

    @pytest.mark.asyncio
    async def test_mcp_call_tool_analyze_and_correlate(self, evidence_pcap, tmp_path, monkeypatch):
        pcap_path, evidence_dir = evidence_pcap
        monkeypatch.setattr(settings, "evidence_dir", evidence_dir)

        # Initialize session via MCP
        init_res = await call_tool("init_session", {"target": "http://localhost:3000"})
        init_text = init_res[0].text
        session_id = init_text.split("Session initialized: ")[1].split("\n")[0]

        # 1. Test analyze_pcap via MCP
        analyze_res = await call_tool("analyze_pcap", {
            "session_id": session_id,
            "pcap_path": str(pcap_path),
        })
        analysis_data = json.loads(analyze_res[0].text)
        assert analysis_data["session_id"] == session_id
        assert analysis_data["event_count"] == 3
        analysis_id = analysis_data["analysis_id"]

        # 2. Test dry_run on analyze_pcap
        dry_run_res = await call_tool("analyze_pcap", {
            "session_id": session_id,
            "pcap_path": str(pcap_path),
            "dry_run": True,
        })
        dry_run_data = json.loads(dry_run_res[0].text)
        assert dry_run_data["dry_run"] is True
        assert "Validate pcap_path" in dry_run_data["commands_or_steps"][0]

        # 3. Test correlate_network_evidence via MCP
        corr_res = await call_tool("correlate_network_evidence", {
            "session_id": session_id,
            "analysis_id": analysis_id,
        })
        corr_data = json.loads(corr_res[0].text)
        assert isinstance(corr_data, list)
        assert len(corr_data) >= 1

        # 4. Test report pipeline addition
        report_res = await call_tool("get_report", {"session_id": session_id})
        report_text = report_res[0].text
        assert "## Network Forensics & Evidence Correlation" in report_text
        assert "Integrity Disclaimer" in report_text
        assert "Evidence Artifacts Analyzed" in report_text
        assert pcap_path.name in report_text
