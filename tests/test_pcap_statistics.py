"""Contract tests for real-tool PCAP statistics orchestration.

Subprocesses are mocked here only to verify command construction and failures;
mock output is never represented as real forensic evidence.
"""

from pathlib import Path

import pytest

from pentest_mcp import forensics, mcp_server


class _Process:
    def __init__(self, stdout: bytes, stderr: bytes = b"", returncode: int = 0):
        self._stdout = stdout
        self._stderr = stderr
        self.returncode = returncode

    async def communicate(self):
        return self._stdout, self._stderr


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("statistic", "conversation_type", "expected_arg"),
    [
        ("metadata", "ip", "-H"),
        ("protocol_hierarchy", "ip", "io,phs"),
        ("conversations", "tcp", "conv,tcp"),
    ],
)
async def test_pcap_statistics_use_selected_real_command_and_hash_artifact(
    tmp_path, monkeypatch, statistic, conversation_type, expected_arg
):
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    pcap = evidence_dir / "sample.pcap"
    pcap.write_bytes(b"pcap-boundary-fixture")
    monkeypatch.setattr(forensics.settings, "session_dir", tmp_path / "sessions")
    monkeypatch.setattr(forensics, "_find_executable", lambda name, *paths: f"/real/{name}")
    calls = []

    async def create(*args, **kwargs):
        calls.append(args)
        if "--version" in args:
            return _Process(b"Real Tool 1.0\n")
        return _Process(b"real-tool-output\n")

    monkeypatch.setattr(forensics.asyncio, "create_subprocess_exec", create)
    result = await forensics.run_pcap_statistic(
        "session-1", str(pcap), statistic, conversation_type, approved_dir=evidence_dir
    )

    assert expected_arg in calls[0]
    assert result.output == "real-tool-output\n"
    assert Path(result.artifact_path).read_text() == result.output
    assert result.artifact_sha256 == forensics.compute_sha256(Path(result.artifact_path))
    assert result.pcap_sha256 == forensics.compute_sha256(pcap)


@pytest.mark.asyncio
async def test_pcap_statistics_missing_binary_is_explicit(tmp_path, monkeypatch):
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    pcap = evidence_dir / "sample.pcap"
    pcap.write_bytes(b"pcap-boundary-fixture")
    monkeypatch.setattr(forensics, "_find_executable", lambda name, *paths: None)

    with pytest.raises(RuntimeError, match="capinfos.*not installed"):
        await forensics.run_pcap_statistic(
            "session-1", str(pcap), "metadata", approved_dir=evidence_dir
        )


@pytest.mark.asyncio
async def test_new_forensic_tools_are_discoverable():
    tools = {tool.name: tool for tool in await mcp_server.list_tools()}
    assert {"inspect_pcap_metadata", "get_pcap_protocols", "get_pcap_conversations"} <= tools.keys()
    assert tools["get_pcap_conversations"].inputSchema["properties"]["conversation_type"]["enum"] == [
        "ip", "ipv6", "tcp", "udp"
    ]
