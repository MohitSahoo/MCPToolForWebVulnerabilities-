# Claude Desktop Configuration

## Setup Instructions

Add this to your Claude Desktop config file:

**macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`

**Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

**Linux:** `~/.config/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "pentest": {
      "command": "python3",
      "args": [
        "-m",
        "pentest_mcp.mcp_server"
      ],
      "cwd": "/absolute/path/to/MCPToolForWebVulnerabilities-",
      "env": {
        "PYTHONPATH": "/absolute/path/to/MCPToolForWebVulnerabilities-"
      }
    }
  }
}
```

Keep API keys in the project's ignored `.env` file. Use `.env.example`
as a template.

## Usage

After adding the configuration:

1. Restart Claude Desktop
2. The pentest tools will appear in the tool picker
3. **Automated End-to-End Workflow:**
   You can simply prompt Claude Desktop:
   - *"Run an automated security scan on http://localhost:3001 with consent"*
   - *"Perform a quick scan on http://localhost:3001 and give me the compiled report with threat analysis"*
   - *"Run auto_assessment on target http://localhost:3001"*

   Claude Desktop will invoke `auto_assessment` or `quick_scan`, which automatically:
   1. Executes the scanning tools across the target.
   2. Compiles recorded findings into a Markdown report and returns it in the chat.

## Available Tools

### Automated & Preset Scans
- `auto_assessment` - Runs the selected scan mode and returns its compiled findings.
- `quick_scan` - Runs quick triage and compiles its findings.
- `extensive_scan` - Runs a deeper assessment and compiles its findings.

### Session Management & Reporting
- `init_session` - Initialize new security assessment
- `get_report` - Generate a Markdown report from recorded session results.
- `get_threat_intel` - Look up reputation for up to 10 indicators. Set `consent: true` to authorize sending them to VirusTotal.
- `get_threat_intel_report` - Get a cited sandbox ATT&CK report for a SHA-256 with `consent: true`.

### Network Forensics Tools
- `start_packet_capture` and `stop_packet_capture` - Start and stop a session-owned bounded `dumpcap` capture.
- `analyze_pcap` - Analyze an authorized completed PCAP with both tshark and Zeek, returning normalized events and evidence hashes.
- `correlate_network_evidence` and `summarize_forensic_findings` - Use configured Groq reasoning over recorded evidence. They fail explicitly when Groq is unavailable.


### Individual Tools (25)
- `subfinder` - Subdomain enumeration
- `wafw00f` - WAF detection
- `nmap` - Port scanning
- `nuclei` - Vulnerability scanner
- `sqlmap` - SQL injection testing
- `dalfox` - XSS scanner
- `ffuf` - Web fuzzer
- `sslyze` - TLS/SSL analyzer
- `whatweb` - Tech fingerprinting
- `testssl` - SSL/TLS testing
- `nikto` - Web server scanner
- `gobuster` - Directory brute force
- `wfuzz` - Application fuzzer
- `arjun` - Parameter discovery
- `masscan` - Fast port scanner
- `amass` - Subdomain enumeration
- `dnsrecon` - DNS reconnaissance
- `theharvester` - OSINT gathering
- `retire` - JS library scanner
- `trufflehog` - Secret scanner
- `git_dumper` - .git dumper
- `commix` - Command injection
- `corscanner` - CORS scanner
- `jwt_tool` - JWT testing
- `graphql_cop` - GraphQL scanner

## Notes

Claude Desktop is the supported interface for this project. If you need to verify the server outside Claude, use the MCP Inspector locally, but there is no separate browser app to run.

Do not commit API keys or a machine-specific Desktop configuration. Configure an explicit non-empty `SCOPE` allow-list. Select `dumpcap` or the existing macOS `tcpdump` for capture. Select `tshark_zeek` or `suricata` for analysis; the server never silently substitutes a missing analyzer. Forensic reasoning requires `GROQ_API_KEY`. Threat-intelligence lookup uses the real VirusTotal API when `VIRUSTOTAL_API_KEY` is set; the key is read from the environment and never stored in this file. An attributed `THREAT_INTEL_FEED_PATH` can be used only as an explicit offline alternative.

Web attack timeline tools: `get_attack_timeline`, `get_evidence_event`, and `link_evidence_to_finding`. They expose metadata-only HTTP evidence from authorized MCP tool requests, with redacted header values and no body storage. Query and linking require `session_id` plus `consent: true`; filters include test run, tool, endpoint/host, status class, finding ID, and time range.

Target-bounded network tools: `start_network_capture`, `stop_network_capture`, `analyze_network_capture`, `get_network_context`, and `link_network_evidence_to_finding`. Live capture resolves the authorized target, restricts the BPF filter to those addresses, records the selected real backend/analyzer, and fails on missing binaries or BPF permissions. Supplied-PCAP analysis does not require live capture permission. Python never parses PCAPs or creates substitute evidence.
