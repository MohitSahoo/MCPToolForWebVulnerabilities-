"""Unit tests for Threat Modeling, IOC Management, and Threat Assessment."""

import pytest
from pentest_mcp.threat_intel import (
    StrideCategory,
    ThreatModelItem,
    build_conditional_attack_context,
    generate_stride_threat_model,
    IOCType,
    IOCItem,
    IOCStore,
    SecurityEvent,
    CorrelatedThreatAssessment,
    correlate_and_assess_threats,
)
from pentest_mcp.mcp_server import list_tools, call_tool


class TestThreatModeling:
    """Tests for STRIDE Threat Modeling with MITRE ATT&CK mapping."""

    def test_default_stride_threat_model(self):
        threats = generate_stride_threat_model(target="https://example.com")
        assert threats == []

    def test_threat_model_from_findings(self):
        findings = [
            {
                "id": "header-csp",
                "title": "Missing CSP header",
                "description": "Header was absent",
            },
            {
                "id": "path-admin",
                "title": "Observed response: /admin (HTTP 403)",
                "description": "Request was denied",
            },
            {
                "id": "path-dump",
                "title": "Observed response: /dump.sql (HTTP 403)",
                "description": "Request was denied",
            }
        ]
        threats = generate_stride_threat_model(target="shop.example.com", findings=findings)
        assert len(threats) == 2
        assert all(not threat.mitre_attack for threat in threats)
        assert threats[0].evidence_status == "conditional"
        assert threats[0].required_conditions == ["A separate script-injection path must exist."]
        denied = threats[1]
        assert denied.evidence_status == "unverified"
        assert denied.evidence_references == ["path-admin", "path-dump"]
        assert "does not prove" in denied.description

        context = build_conditional_attack_context(threats)
        assert [item["technique_id"] for item in context] == ["T1189", "T1190", "T1059.007"]
        assert all("source_url" in item for item in context)
        assert {group["id"] for item in context for group in item["documented_groups"]} >= {
            "G0007", "G0016", "G0050", "G0096"
        }


class TestIOCManagement:
    """Tests for IOC classification, storage, lookup, and matching."""

    def test_ioc_auto_classification(self):
        store = IOCStore()
        # IP
        assert store.classify_indicator("192.168.1.100") == IOCType.IP
        assert store.classify_indicator("2001:db8::1") == IOCType.IP
        # Hash
        assert store.classify_indicator("d41d8cd98f00b204e9800998ecf8427e") == IOCType.FILE_HASH
        assert store.classify_indicator("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == IOCType.FILE_HASH
        # URL
        assert store.classify_indicator("https://malicious-drop.com/payload.exe") == IOCType.URL
        # Domain
        assert store.classify_indicator("malware-c2.net") == IOCType.DOMAIN

    def test_ioc_store_crud(self):
        store = IOCStore()
        # Add IOC
        item = store.add_ioc(
            indicator="103.20.15.44",
            description="Active brute force node",
            confidence=0.9,
            tags=["scanner", "ssh"]
        )
        assert item.ioc_type == IOCType.IP
        assert item.confidence == 0.9

        # Exact lookup
        lookup_item = store.lookup("103.20.15.44")
        assert lookup_item is not None
        assert lookup_item.indicator == "103.20.15.44"

        # List filtered
        ips = store.list_iocs(ioc_type="ip")
        assert any(i.indicator == "103.20.15.44" for i in ips)

        # Free text match
        matches = store.match_text("Alert: connection established from 103.20.15.44 to internal host")
        assert any(m.indicator == "103.20.15.44" for m in matches)


class TestThreatAssessmentAndCorrelation:
    """Tests for event-IOC correlation and threat assessment."""

    def test_exact_match_returns_only_observation(self):
        store = IOCStore()
        store.add_ioc(indicator="198.51.100.99", confidence=0.95)
        matches = correlate_and_assess_threats(
            [{"event_id": "E1", "source_ip": "198.51.100.99", "destination": "198.51.100.99"}],
            ioc_store=store,
        )
        assert len(matches) == 1
        assert matches[0].correlated_events_count == 1
        assert matches[0].evidence_event_ids == ["E1"]
        assert matches[0].confidence_score is None
        assert not matches[0].mitre_techniques

    def test_static_http_denials_and_substrings_are_not_threat_evidence(self):
        store = IOCStore()
        store.add_ioc(indicator="example.test")
        events = [{"destination": "not-example.test", "action": "GET /static.css", "status_code": 403}] * 3
        assert correlate_and_assess_threats(events, ioc_store=store) == []


@pytest.mark.asyncio
class TestMCPToolIntegration:
    """Test MCP tool registration and invocation."""

    async def test_tools_registered(self):
        tools = await list_tools()
        names = {t.name for t in tools}
        assert "threat_model" in names
        assert "manage_iocs" in names
        assert "assess_threat" in names

    async def test_call_threat_model_tool(self):
        res = await call_tool("threat_model", {"target": "https://myapp.com"})
        assert not res.isError
        assert "No session findings were supplied" in res.content[0].text
        assert "No adversary behavior was preserved" in res.content[0].text
        assert res.structuredContent["scenario_count"] == 0
        assert res.structuredContent["attack_technique_count"] == 0
        assert res.structuredContent["conditional_technique_count"] == 0

    async def test_call_manage_iocs_tool(self):
        res = await call_tool("manage_iocs", {"action": "list"})
        assert len(res) == 1
        assert res[0].text == "[]"

    async def test_call_assess_threat_tool(self):
        events = [{"source_ip": "198.51.100.23", "action": "GET /secret", "status_code": 200}]
        res = await call_tool("assess_threat", {"events": events})
        assert len(res) == 1
        assert res[0].text == "[]"
