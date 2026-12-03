import asyncio
import json

from pentest_mcp import mcp_server
from pentest_mcp.attack_timeline import AttackTimelineEvent, append_event
from pentest_mcp.session import SessionManager


def test_recent_web_activity_returns_cursor_and_enforces_consent(tmp_path, monkeypatch):
    async def run():
        session_dir = tmp_path / "sessions"
        monkeypatch.setattr(mcp_server.settings, "session_dir", session_dir)
        monkeypatch.setattr(mcp_server, "session_mgr", SessionManager(session_dir))
        session_id = mcp_server.session_mgr.create_session("http://127.0.0.1:3001")

        for second in (1, 2):
            append_event(AttackTimelineEvent(
                session_id=session_id,
                test_run_id="RUN-1",
                tool_id="fixture-tool",
                target="http://127.0.0.1:3001",
                method="GET",
                url=f"http://127.0.0.1:3001/path/{second}",
                endpoint=f"/path/{second}",
                duration_ms=1.0,
                timestamp=f"2026-12-02T00:00:0{second}+00:00",
            ))

        denied = await mcp_server.call_tool("get_recent_web_activity", {
            "session_id": session_id, "consent": False,
        })
        assert denied.isError
        assert denied.structuredContent["error"]["code"] == "consent_required"

        first_page = await mcp_server.call_tool("get_recent_web_activity", {
            "session_id": session_id, "consent": True, "limit": 1,
        })
        first = first_page.structuredContent
        assert len(first["events"]) == 1
        assert first["events"][0]["endpoint"] == "/path/1"
        assert first["has_more"] is True

        second_page = await mcp_server.call_tool("get_recent_web_activity", {
            "session_id": session_id, "consent": True,
            "since": first["next_since"],
        })
        second = json.loads(second_page.content[0].text)
        assert [event["endpoint"] for event in second["events"]] == ["/path/2"]
        assert second["has_more"] is False

        malformed = await mcp_server.call_tool("get_recent_web_activity", {
            "session_id": session_id, "consent": True, "since": "not-a-date",
        })
        assert malformed.isError
        assert malformed.structuredContent["error"]["code"] == "invalid_timestamp"

    asyncio.run(run())
