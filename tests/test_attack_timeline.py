import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from pentest_mcp.attack_timeline import InstrumentedAsyncClient, set_http_context
from pentest_mcp.models import Finding, Severity
from pentest_mcp.session import SessionManager
from pentest_mcp import mcp_server


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Set-Cookie", "secret=must-not-be-stored")
        self.end_headers()
        self.wfile.write(b"authorized local fixture")

    def log_message(self, *_args):
        return


def test_mcp_timeline_local_http_redaction_filters_and_linking(tmp_path, monkeypatch):
    async def run():
        monkeypatch.setattr(mcp_server.settings, "session_dir", tmp_path / "sessions")
        mcp_server.settings.session_dir.mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(mcp_server, "session_mgr", SessionManager(tmp_path / "sessions"))

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            session_id = mcp_server.session_mgr.create_session(f"http://127.0.0.1:{server.server_port}")
            await mcp_server.session_mgr.init_db(session_id)
            set_http_context(session_id=session_id, tool_id="local_http_fixture", test_run_id="RUN-1")
            async with InstrumentedAsyncClient() as client:
                response = await client.get(
                    f"http://127.0.0.1:{server.server_port}/login",
                    headers={"Authorization": "Bearer secret", "Cookie": "session=secret"},
                )
            assert response.status_code == 200

            denied = await mcp_server.call_tool("get_attack_timeline", {"session_id": session_id, "consent": False})
            assert denied.isError

            timeline = await mcp_server.call_tool("get_attack_timeline", {
                "session_id": session_id, "consent": True, "status_class": "2xx", "tool_id": "local_http_fixture"
            })
            data = json.loads(timeline.content[0].text)
            assert len(data["events"]) == 1
            event = data["events"][0]
            assert event["endpoint"] == "/login"
            assert "authorization" in event["request_header_names"]
            assert "cookie" in event["request_header_names"]
            assert "secret" not in json.dumps(event).lower()
            assert event["response_body_sha256"] is None

            recent = await mcp_server.call_tool("get_recent_web_activity", {
                "session_id": session_id, "consent": True, "limit": 10,
            })
            recent_data = json.loads(recent.content[0].text)
            assert [item["evidence_id"] for item in recent_data["events"]] == [event["evidence_id"]]
            assert recent_data["source"] == "authorized MCP HTTP activity timeline"
            assert "does not capture unrelated" in recent_data["capture_note"]
            polled = await mcp_server.call_tool("get_recent_web_activity", {
                "session_id": session_id, "consent": True, "since": recent_data["next_since"],
            })
            assert json.loads(polled.content[0].text)["events"] == []

            finding = Finding(id="F-1", tool="local_http_fixture", severity=Severity.INFO, title="Observed response", description="Fixture observation")
            await mcp_server.session_mgr.save_finding(session_id, finding)
            linked = await mcp_server.call_tool("link_evidence_to_finding", {
                "session_id": session_id, "evidence_id": event["evidence_id"], "finding_id": "F-1",
                "rationale": "The recorded 200 response is the observed evidence for this fixture finding.", "consent": True,
            })
            assert not linked.isError

            filtered = await mcp_server.call_tool("get_attack_timeline", {
                "session_id": session_id, "finding_id": "F-1", "consent": True,
            })
            assert len(json.loads(filtered.content[0].text)["events"]) == 1
        finally:
            server.shutdown()
            thread.join(timeout=2)

    asyncio.run(run())
