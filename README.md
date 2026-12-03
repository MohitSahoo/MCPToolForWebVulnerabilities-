# 🛡️ PenTest MCP

**AI-Powered Security Scanning via Model Context Protocol (MCP)**

PenTest MCP is a specialized MCP server that exposes 25+ professional security tools to AI agents like Claude Desktop. It enables security researchers and developers to orchestrate penetration testing through natural language, automating complex tool chains and generating professional reports.

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue?logo=python&logoColor=white)](https://www.python.org/)
[![MCP](https://img.shields.io/badge/MCP-1.0+-purple)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

---

## 🚀 Quick Start (Claude Desktop)

1. **Install dependencies:**
   ```bash
   pip install -e .
   ```

2. **Configure Claude Desktop:**
   Add the following to your `claude_desktop_config.json`:
   ```json
   {
     "mcpServers": {
       "pentest": {
         "command": "python3",
         "args": [
           "-m",
           "pentest_mcp.mcp_server"
         ],
         "cwd": "/absolute/path/to/pentest-mcp"
       }
     }
   }
   ```

3. **Restart Claude Desktop** and start scanning:
   - "Initialize a security assessment for http://localhost:3001"
   - "Run a quick scan on http://localhost:3001 with consent"
   - "Check if the site has a WAF"
   - "Generate the final security report"

---

- **Claude Desktop Integration** - Full orchestration via the Model Context Protocol.
- **25+ Security Tools** - Including `nmap`, `sqlmap`, `nuclei`, `ffuf`, `nikto`, `testssl`, and more.
- **Natural Language Orchestration** - Ask security questions, Claude picks the right tools.
- **Preset Scan Modes** - Quick Triage and Extensive Assessment modes.
- **AI-Generated Reports** - Professional markdown reports powered by Gemini AI.
- **CVE Enrichment** - Findings are automatically cross-referenced with CVE data.

---

## 🛠️ Supported Tools (25)

| Category | Tools |
|----------|-------|
| **Reconnaissance** | `subfinder`, `wafw00f`, `nmap`, `whatweb`, `amass`, `dnsrecon`, `theharvester` |
| **Vulnerability Scanning** | `nuclei`, `sqlmap`, `dalfox`, `nikto`, `retire`, `commix`, `corscanner`, `graphql_cop` |
| **Web Fuzzing** | `ffuf`, `gobuster`, `wfuzz`, `arjun` |
| **TLS/SSL** | `sslyze`, `testssl` |
| **Advanced/OSINT** | `masscan`, `trufflehog`, `git_dumper`, `jwt_tool` |

---

## 🔧 Installation & Setup

### Prerequisites
- Python 3.11+
- [Gemini API Key](https://aistudio.google.com/apikey) (for reports and analysis)
- (Recommended) External tools installed: `nmap`, `sqlmap`, `ffuf`, `nuclei`, etc.

### Configuration
Create a `.env` file in the project root:
```bash
GEMINI_API_KEY=your_api_key_here
GEMINI_MODEL=gemini-flash-lite-latest
```

### MCP security and forensics configuration

Keep `SCOPE` as an explicit non-empty allow-list of domains, hosts, or CIDRs. Active tools require `consent: true`, a valid session, and an in-scope target. Packet capture requires Wireshark's `dumpcap`; PCAP analysis requires both `tshark` and Zeek. Groq-backed forensic correlation and summarization require `GROQ_API_KEY` and fail explicitly when it is unavailable.

Threat-intelligence lookups use the real VirusTotal API when `VIRUSTOTAL_API_KEY` is set (the key is read from the environment and never stored in the repository). `get_threat_intel` accepts IPs, domains, URLs, and file hashes and returns VirusTotal's recorded reputation and analysis statistics. A missing/invalid key or provider failure is reported explicitly; the server never invents matches or silently substitutes another analyzer. An explicitly configured `THREAT_INTEL_FEED_PATH` remains available for an attributed offline feed when VirusTotal is not configured.

Use `get_threat_intel_report` with a file's 64-character `sha256` and `consent: true` to retrieve a cited Markdown report and structured data. This sends the hash to VirusTotal and reads its [sandbox ATT&CK records](https://docs.virustotal.com/reference/get-a-summary-of-all-mitre-attck-techniques-observed-in-a-file). Each mapping cites the corresponding MITRE technique and includes the reporting sandbox and its signature descriptions when supplied. Access failures are reported explicitly. These are observations from the provider's sandbox; local execution and compromise require separate evidence. For domain, IP, or URL reputation, use `get_threat_intel`.

The server accepts `VIRUSTOTAL_API_KEY` or `VIRUSTOTAL_KEY` from the environment or repository-root `.env`. Live reputation lookup requires `consent: true`. It accepts up to 10 indicators, and URLs must omit credentials, query strings, and fragments. Read each result's status separately, and use `last_analysis_date` when present to assess freshness. Offline feed records require an `indicator` and a `source_record_reference`.

Set `ai_summary: true` on `get_threat_intel_report` to authorize Groq-assisted highlights with `GROQ_API_KEY`. Groq receives ATT&CK technique IDs and anonymous sandbox and row numbers. The server verifies that each selected group refers to the same technique across distinct sandboxes before rendering citations to the original VirusTotal rows. The source report remains available if AI analysis is unavailable, with a status explaining the outcome.

`assess_threat` reports exact matches to caller-managed indicators as observations. Automatic investigation is retired. `get_report` uses recorded session results.

After an assessment, call `get_website_threat_briefing` with its `session_id` and `consent: true`. It reads an in-scope session and produces a classroom-ready briefing with recorded severity, finding references, and defensive fixes. Conditional risk scenarios explain what additional weakness would have to exist for a missing browser control to matter. The ATT&CK, kill-chain, and attribution sections explain the limits of the session evidence.

Forensics also provides `get_forensics_snapshot`, which summarizes only facts already emitted by the selected real analyzer: observed protocols, hosts, ports, DNS queries, HTTP requests, TLS names, event records, and source hashes. It does not infer compromise, attribution, endpoint existence, or vulnerability severity. Use it after `analyze_pcap` with `consent: true`; filter by `analysis_id`, protocol, or host when needed.

Network forensics supports explicit capture backends (`dumpcap` or macOS's existing `tcpdump`) and explicit analyzers (`tshark_zeek` or `suricata`). The server never substitutes one selected backend or analyzer for another. `install_tools.sh` checks for the system `tcpdump` binary but does not install it; it installs optional Homebrew analyzers and reports anything still missing.

Target-bounded network tools are available as `start_network_capture`, `stop_network_capture`, `analyze_network_capture`, `get_network_context`, and `link_network_evidence_to_finding`. A live capture requires an existing in-scope session, `consent: true`, target, test-run ID, bounded duration or packet limit, and explicit backend/analyzer selection. The capture filter is bound to the target's resolved addresses and is recorded with the evidence. `get_network_context` retrieves DNS, TLS, and connection records emitted by the selected real analyzer and labels supplied-PCAP versus live-capture provenance.

Network forensics is real-tool-only: Python validates authorization and orchestrates `tcpdump`/`dumpcap`, `tshark` + Zeek, or Suricata. It never parses PCAPs, fabricates packets, substitutes analyzers, or generates fallback evidence. Missing binaries, permissions, or artifacts are structured failures. macOS BPF permission errors cannot be bypassed by the server.

For live monitoring, `start_packet_capture` accepts `realtime_alerts: true`. This starts the selected native capture backend and the installed Suricata binary on the same approved interface. Suricata writes its real EVE JSON alert log under that session. Check it during or after capture with `get_live_capture_status` using the session and capture IDs. This requires Suricata, interface capture permission, and any required macOS BPF access. It reports Suricata's alert records and does not claim that an empty alert list proves traffic is safe.

Three small evidence-inspection tools are also independently available:

- `inspect_pcap_metadata` runs Wireshark `capinfos` and returns capture format, interfaces, packet count, size, duration, first/last timestamps, chronological status, and hashes.
- `get_pcap_protocols` runs `tshark -z io,phs` to return the protocol hierarchy observed in the PCAP.
- `get_pcap_conversations` runs the selected `tshark` conversation statistic for `ip`, `ipv6`, `tcp`, or `udp`.

All three require `session_id`, `pcap_path`, and `consent: true`. The PCAP must be inside the configured evidence directory. Raw native-tool output is saved under the session's `forensics/STAT-*` directory and returned with hashes for the source PCAP and result artifact. Example natural-language request: “For session `SESSION_ID`, inspect `evidence/captures/example.pcap`, show its metadata, protocol breakdown, and TCP conversations. Use the three separate MCP tools and do not infer attacks.”

### Demo offline network forensics on macOS

Use the [faculty demo guide](FORENSICS_DEMO.md) for a short case presentation,
expected observations, and discussion questions.

For a demo without attachment transfer, use the existing files in `evidence/`.
Create a fresh session for `localhost` and ask Claude to analyze the PCAP, PNG,
SVG, and TAR by filename using `build_forensic_evidence_report`. The Mac server
reads these files directly. For the two Mac file checks, use
`inspect_evidence_plist` on `demo-file-forensics.plist` and
`list_evidence_extended_attributes` on any local fixture. Attribute names
describe the local evidence copy and may differ from the original.

For document forensics, use the synthetic `demo-document-forensics.pdf`.
`inspect_pdf_evidence` reports document properties with Poppler,
`check_pdf_structure` records qpdf's structural diagnostics and exit code,
and `list_pdf_attachments` lists embedded filenames without extracting them.
`build_forensic_evidence_report` with `kind: "pdf"` collects all three.
Install the native dependencies on Apple Silicon with
`brew install qpdf poppler`. A clean structural check does not establish
authenticity, safety, or the validity of a digital signature.

Place a real capture you are authorized to analyze in `evidence/`. Use a scoped MCP session for the investigation, either a fresh session for forensics or your existing assessment session. The offline tools read saved files and need no access to a capture interface.

1. Run `verify_capture_integrity` with `session_id`, `pcap_path`, and `consent: true`. Save the returned SHA-256. If the evidence provider supplied a trusted hash, pass it as `expected_sha256`; a mismatch means you should resolve the discrepancy before relying on the file.
2. Run `inspect_pcap_metadata`, `get_pcap_protocols`, and `get_pcap_conversations` to establish capture coverage and show what the native tools observed. Run `analyze_pcap` with `analyzer: "tshark_zeek"` to extract records, or explicitly select `suricata` for EVE output. Install the selected tools before the demo.
3. Cite the saved tool outputs and their evidence identifiers. In an assessment session, use `link_network_evidence_to_finding` only when an observed record supports an existing finding. Keep threat intelligence context and attribution separate from packet observations.
4. Repeat the integrity check with the initial SHA-256. Matching hashes establish byte equality between checks. They cannot establish where the capture came from or who collected it.

Example prompt: “For session SESSION_ID, I authorize analysis of FILE.pcap. Record its fingerprint, describe the capture coverage, and use tshark and Zeek to show what happened in order. Cite the saved evidence for each observation and tell me what the capture leaves uncertain.”

### Web attack timeline

The MCP tools `get_attack_timeline`, `get_evidence_event`, and `link_evidence_to_finding` provide a chronological, session-owned record of HTTP exchanges made by instrumented MCP security tools. Events contain request method/URL/endpoint, status, duration, byte counts, header names, stable evidence IDs, and provenance. Header values, cookies, credentials, tokens, and bodies are never stored; body hashing is disabled by default. Timeline access and finding links require `consent: true`, a valid in-scope session, and are independent operations. The timeline records observed request/response facts only and does not claim exploitation.

If macOS does not allow packet capture, `get_recent_web_activity` provides a permissions-free way to check for newly recorded activity from the MCP's own instrumented HTTP testing tools. Call it with `session_id` and `consent: true`; pass the returned `next_since` value as `since` on the next call to fetch only newer events. It returns immediately, so the MCP client can poll while a test is running. It is not a packet monitor and cannot see traffic from a browser, a separately launched scanner, or other applications. Packet capture still requires the operating system to grant the selected capture tool access to the network interface.

---

## 📁 Project Structure

```
pentest-mcp/
├── pentest_mcp/
│   ├── mcp_server.py      # Main MCP server entry point
│   ├── scan_modes.py      # Quick & Extensive scan logic
│   ├── session.py         # Session & DB management
│   ├── report_engine.py   # AI report generation
│   ├── llm_providers.py   # Gemini API integration
│   ├── tools/             # Tool wrappers & logic
│   └── models.py          # Pydantic data models
├── vulnerable-app/        # Local test target (Node.js)
├── reports/               # Generated scan reports
└── pyproject.toml         # Project dependencies
```

---

## 🔒 Security Notice

**This tool is for authorized security testing only.**
- Always obtain explicit written permission before scanning any target.
- Unauthorized testing is illegal and unethical.
- The `consent` flag is a mandatory requirement for all active scanning tools.

---

**Built with** 🐍 Python · 🧠 Gemini AI · 🛡️ MCP
