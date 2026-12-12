# PenTest MCP

**Evidence-focused web security assessment, threat intelligence, and digital forensics through Model Context Protocol.**

PenTest MCP runs as a local Python server and exposes tools to an MCP client such as Claude Desktop. It collects observations from authorized web assessments, queries VirusTotal, and examines saved files with native forensic utilities. Reports can include raw evidence paths, SHA-256 fingerprints, provider references, and a clear account of what was observed and what remains unverified.

**Start with the offline invoice demo.** It uses files in this repository and works without a running lab site, live packet capture, API keys, or macOS capture permissions.

| Workflow | Question it answers | What you get |
| --- | --- | --- |
| Web assessment | What did the authorized site actually return, and which controls need review? | Response observations, recorded findings, and the coverage of the check |
| Threat intelligence | What does a named provider know about this indicator? | Lookup status, provider references, timestamps, and available sandbox ATT&CK mappings |
| Digital forensics | What do these saved files or packets establish? | Native tool output, source and artifact hashes, comparisons, and saved reports |
| Groq reporting | How do I explain the findings to a reviewer or faculty member? | Assessment narratives and optional cited forensic briefings |

## Contents

- [Setup](#setup)
- [Five-minute forensic demo](#five-minute-forensic-demo)
- [Web assessment and request evidence](#web-assessment-and-request-evidence)
- [Threat intelligence and ATT&CK](#threat-intelligence-and-attck)
- [Digital forensics tools](#digital-forensics-tools)
- [Reports and storage](#reports-and-storage)
- [Configuration and scope](#configuration-and-scope)
- [Architecture and development](#architecture-and-development)
- [Troubleshooting](#troubleshooting)

## Setup

### 1. Install the server

Use Python 3.11 or newer. Run these commands in the project folder on macOS:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
make verify
```

`make verify` checks that Python can import the server. The installed command is `pentest-mcp-server`, which uses MCP over standard input and output.

### 2. Install native forensic tools

Install the packages for the evidence types you plan to examine. On Apple Silicon with Homebrew:

```sh
brew install wireshark zeek exiftool qpdf poppler
```

| Evidence | Native dependencies |
| --- | --- |
| Saved PCAP or PCAPNG | Wireshark CLI utilities (`tshark`, `capinfos`) and `zeek`. Suricata is a separate, optional analyzer and must be installed if selected. |
| Image or SVG | `file` and ExifTool. macOS `sips` reports properties of supported raster images. |
| PDF | Poppler (`pdfinfo`, `pdfdetach`, `pdftotext`) and `qpdf` |
| TAR or property list | Native `tar` and macOS `plutil`. The report also uses Perl's `Archive::Tar` for its independent TAR member listing. |
| File header and filesystem metadata | `xxd`, macOS `stat`, and `xattr` |

Use `environment_check` in the client for general installation readiness. A tool can appear in MCP discovery even if its executable is missing, so run the evidence check you intend to demo before presenting.

### 3. Configure Claude Desktop

On macOS, open `~/Library/Application Support/Claude/claude_desktop_config.json`. Add the server entry to your existing `mcpServers` object:

```json
{
  "mcpServers": {
    "pentest": {
      "command": "/absolute/path/to/PenTest-MCP/.venv/bin/python",
      "args": ["-m", "pentest_mcp.mcp_server"],
      "cwd": "/absolute/path/to/PenTest-MCP"
    }
  }
}
```

Replace both example paths with your checkout's actual path. Fully quit and reopen Claude Desktop and ask it to call `ping`. See the [client setup guide](CLAUDE_DESKTOP_CONFIG.md) for more configuration details.

### 4. Configure optional providers

**Groq is the default AI report provider.** For AI reports or live threat intelligence, create a local `.env` in the project root:

```dotenv
LLM_PROVIDER=groq
GROQ_API_KEY=
VIRUSTOTAL_API_KEY=
```

Fill in only the keys you need. Groq writes assessment narratives and optional forensic briefings. VirusTotal supplies reputation records and file sandbox mappings. Browsing local evidence, running native analyzers, and saving per-file forensic reports do not require either key.

## Five-minute forensic demo

The [suspicious invoice fixtures](evidence/suspicious-demo) are deliberately inert. They are already in the server's local evidence directory. Restart Claude Desktop if you just updated the checkout, then paste:

> Start a fresh localhost session and investigate the suspicious invoice files in the local evidence folder. Tell me what looks unusual, what you can prove, and what you still don't know. Check whether the PDF attachment matches the standalone file. Show me the saved reports.

What to show during the presentation:

1. **Check the bytes.** `invoice.jpg` identifies as PNG despite its extension. ExifTool finds the training indicator in the PNG comment and the SVG description.
2. **Inspect the PDF.** The file can pass a structure check while listing an embedded file named `invoice.exe`. These observations answer different questions.
3. **Compare the attachment.** `compare_pdf_attachment_hash` hashes the embedded bytes through qpdf and compares them with the standalone file. The fixture matches a plain-text training marker.
4. **Cite the results.** Show the SHA-256 fingerprints and paths to the native outputs. The hash match establishes byte equality. The files alone do not establish how they were created or delivered.

For a separate network exercise, ask Claude to analyze `SYNTHETIC_analyzer_test.pcap`. The fixture contains three frames and one decoded HTTP GET. The apparent SYN+ACK belongs to a different TCP stream, and no HTTP response is decoded. That makes it a useful example of why flags, IP addresses, ports, and stream IDs must be considered together.

See the [faculty demo guide](FORENSICS_DEMO.md) for the presentation and grading questions, and the [three-part demo guide](DEMO.md) for the full walkthrough.

## Web assessment and request evidence

Start with a session for an authorized URL. The local header review works with `http://127.0.0.1:3001` when the lab is running.

> Start a session for my local site at http://127.0.0.1:3001. With my consent, check the response headers. Explain what the check covered and which controls I should review.

| Tool | What it reports |
| --- | --- |
| `init_session` | Creates a session for an in-scope target and returns the session ID. |
| `inspect_response_headers` | Makes one GET request to the session URL without following redirects. Returns selected headers and security header coverage for that response. |
| `get_attack_timeline` | Lists recorded HTTP events with filters such as run, tool, endpoint, status class, finding ID, and time range. |
| `get_recent_web_activity` | Returns a page of events. Use `next_since` as the next request's `since` value to follow new activity. |
| `get_evidence_event` / `link_evidence_to_finding` | Reads a specific event or attaches a rationale linking it to an existing finding. |
| `get_report` | Writes a security assessment from recorded findings. Use the forensic report tools for file-only sessions. |

The header check covers one response. HSTS is unassessed on plain HTTP. A missing header is a control observation, and a 403 response does not establish that a resource exists.

The timeline covers requests made through instrumented MCP HTTP clients. It omits browser traffic and requests from independent executables that don't use that client. The default timeline stores metadata and header names rather than request or response bodies. Displayed evidence URLs omit credentials, query strings, and fragments.

## Threat intelligence and ATT&CK

> With my consent, look up this public indicator in VirusTotal. Show the provider result, the date of the analysis if available, and the evidence link. Explain what it tells me and what is still unknown.

| Tool | Input and output |
| --- | --- |
| `get_threat_intel` | Takes up to 10 indicators, including domains, IP addresses, file hashes, or supported URLs. Returns a result per indicator. Live VirusTotal queries require consent. |
| `get_threat_intel_report` | Looks up a file by exact SHA-256 and reports available VirusTotal sandbox ATT&CK mappings with evidence references. Optional `ai_summary` uses Groq to select related, already mapped rows. |
| `get_website_threat_briefing` | Turns recorded website findings into remediation priorities and conditional defensive scenarios. |

A found VirusTotal record means the provider returned a record. Compare the lookup time with the provider's analysis date when available. A missing record, zero detections, invalid response, and rate limit are distinct outcomes. A lookup for `127.0.0.1` cannot tell you whether your Mac or its local app is safe.

Sandbox mappings describe the sample evaluated by the provider. A website scanner finding does not establish actor activity. The Groq assessment template separates evidence-backed mappings and actor attribution from classroom analogies and hypothetical scenarios. It also requests STRIDE and PASTA sections to organize possible impacts and defensive priorities.

## Digital forensics tools

Place approved files inside [`evidence/`](evidence/README.md) and use paths relative to that directory. The demo fixtures can be discovered with `list_local_demo_evidence`. An offline session can use `localhost` even if no site is running.

### File inspection

| Need | MCP tools | Output |
| --- | --- | --- |
| Identify a file by content | `identify_evidence_file`, `inspect_file_signature` | Native type identification and a hex view of the first 256 bytes |
| Inspect an image or SVG | `extract_evidence_metadata`, `inspect_image_properties` | Embedded metadata groups and, for supported images, dimensions, color properties, and transparency |
| Inspect a PDF | `inspect_pdf_evidence`, `check_pdf_structure`, `list_pdf_attachments`, `read_pdf_page_text` | PDF properties, structure diagnostics, attachment names, and extractable text from the first 20 pages |
| Compare a PDF attachment | `compare_pdf_attachment_hash` | Embedded and standalone SHA-256 hashes and a match result. The attachment is streamed for hashing. |
| Inspect an archive | `list_archive_evidence` | Native entry listing without extraction. TAR reports also collect an independent member list for comparison. |
| Review Mac file metadata | `inspect_evidence_plist`, `inspect_evidence_filesystem`, `list_evidence_extended_attributes` | Decoded property list, local filesystem properties, and extended attribute names |

Embedded metadata and filesystem metadata describe different things. An embedded field may be edited. Timestamps and attributes recorded on the local copy may have changed since acquisition. A PDF structure check describes the structure, and an attachment listing alone identifies filenames.

### Saved network captures

| Need | MCP tools |
| --- | --- |
| Fingerprint and characterize a capture | `verify_capture_integrity`, `inspect_pcap_metadata` |
| Review observed protocols and hosts | `get_pcap_protocols`, `get_pcap_conversations` |
| Examine a packet or stream | `inspect_pcap_packet`, `get_pcap_tcp_stream` |
| Extract focused observations | `get_pcap_dns_records`, `get_pcap_tls_handshakes`, `get_pcap_expert_diagnostics` |
| Analyze a capture and review stored results | `analyze_pcap`, `get_forensics_snapshot`, `get_network_context`, `read_forensic_artifact` |

`analyze_pcap` accepts `tshark_zeek` or `suricata`. The selected analyzer must be installed. The server does not switch analyzers automatically. A capture shows what was recorded at the collection point. Missing packets, encrypted traffic, and decoder limits can restrict what the tools can establish. Live capture is separate and requires the operating system to allow interface access.

### Client attachments

The preferred demo path is to use local files from `evidence/`. A sandbox upload path shown to the client may not exist on the Mac.

If the client can supply original bytes, `import_forensic_evidence` saves them and returns an evidence path. `analyze_uploaded_evidence` imports and analyzes a single file in one call. It accepts standard base64 for files up to 5 MiB and supports explicit gzip transport, which the MCP server unwraps before hashing. If only a preview is available, provide the original file in the local evidence folder.

## Reports and storage

| Report type | Tool | Reads | Saves or returns |
| --- | --- | --- | --- |
| Assessment report | `get_report` | Recorded assessment findings | A Markdown assessment using the selected provider |
| Native forensic report | `build_forensic_evidence_report` | A local or imported file and its requested analysis kind | `report.md` and `evidence-report.json`, including native artifact paths and hashes |
| Offline demo report | `build_forensic_demo_report` | Bundled invoice files and, optionally, the other demo fixtures | One Markdown report and evidence index with native outputs and attachment comparisons |
| Groq forensic report | `write_faculty_forensic_report` | A saved demo report ID or one to eight individual forensic report IDs from the same session | `GROQ-FORENSIC-*.md` with a citation index |

An example per-file report request after creating a session:

```json
{
  "session_id": "<session-id>",
  "evidence_path": "suspicious-demo/invoice-with-attachment.pdf",
  "kind": "pdf",
  "consent": true
}
```

Add `expected_sha256` to compare against a trusted baseline, or `compare_path` to compare two whole files. For PDF attachments, pass `attachment_comparisons` with an `attachment_key` and a standalone `comparison_path` for each check. The report separates these comparisons, identifies unavailable checks, and includes the source SHA-256 before and after analysis.

To prepare a Groq briefing after the offline demo, ask Claude in the same chat to use the saved demo report and explicitly authorize sending excerpts to Groq. The tool takes the returned `demo_report_id`, or `report_ids` for individual file reports. It requires both `consent: true` and `allow_groq: true`. Local reports remain available if the provider cannot generate a briefing.

Default storage:

```text
evidence/                              Approved source files and bundled fixtures
.pentest-mcp/
  reports/                             Saved assessment reports
  sessions/<session-id>/
    session_summary.md                 Target and session summary
    session.db                         Recorded findings
    attack_timeline/                   Instrumented web request metadata
    forensics/
      FILE-*/                          Native file inspection artifacts
      STAT-*/                          Capture statistics and focused packet output
      AN-*/                            Saved network analysis artifacts
      REPORT-*/                        Per-file Markdown and JSON reports
      DEMO-*/                          Consolidated offline demo report and evidence index
      GROQ-FORENSIC-*.md               Optional Groq forensic report
```

## Configuration and scope

The included [`SCOPE`](SCOPE) file lists allowed hosts or CIDR ranges. Review it before use and keep only targets you are authorized to assess. `SCOPE_FILE` can point the running server at a separate allowlist. An absent or empty file denies targets.

| Setting | Default or behavior |
| --- | --- |
| `LLM_PROVIDER` | `groq` for assessment report generation |
| `GROQ_API_KEY` | Enables Groq reports and briefing tools |
| `VIRUSTOTAL_API_KEY` | Enables live VirusTotal queries |
| `THREAT_INTEL_FEED_PATH` | Optional path to a maintained, source-attributed JSON feed for indicator lookups when VirusTotal is unconfigured |
| `FORENSICS_TIMEOUT_SECONDS` | 30 seconds for bounded native operations |
| `EVIDENCE_MAX_FILE_SIZE_MB` | 50 MiB size limit for local evidence |
| `TIMELINE_HASH_BODIES` | Disabled by default |
| `PENTEST_MCP_DATA_DIR` | Process environment override that sets a base for sessions, reports, and evidence |
| `PENTEST_MCP_SESSION_DIR`, `PENTEST_MCP_REPORTS_DIR`, `PENTEST_MCP_EVIDENCE_DIR` | Individual process environment overrides when no data directory override is set |

Keep keys, private evidence, and generated findings local. The repository's ignore rules exclude `.env`, the local Claude configuration, session data, and new evidence by default. The checked-in evidence files are synthetic fixtures. VirusTotal requests send indicators to an external provider. Review the evidence excerpts before authorizing a Groq briefing.

## Architecture and development

```text
Claude Desktop or another MCP client
  -> Local MCP server over stdio
  -> Session, consent, and scope checks
  -> Native tools or an explicitly authorized provider call
  -> Structured results and saved evidence
  -> Optional Groq report narrative
```

| Path | Responsibility |
| --- | --- |
| [`pentest_mcp/mcp_server.py`](pentest_mcp/mcp_server.py) | MCP discovery, schemas, tool dispatch, and response serialization |
| [`pentest_mcp/session.py`](pentest_mcp/session.py) and [`scope.py`](pentest_mcp/scope.py) | Session persistence and target scope |
| [`pentest_mcp/attack_timeline.py`](pentest_mcp/attack_timeline.py) | Metadata from instrumented HTTP requests and evidence links |
| [`pentest_mcp/forensics.py`](pentest_mcp/forensics.py) | Native file and capture analysis, hashing, and artifact creation |
| [`pentest_mcp/virustotal.py`](pentest_mcp/virustotal.py) | VirusTotal lookups and cited sandbox mappings |
| [`pentest_mcp/report_engine.py`](pentest_mcp/report_engine.py), [`llm_providers.py`](pentest_mcp/llm_providers.py), and [`forensic_briefing.py`](pentest_mcp/forensic_briefing.py) | Report preparation and Groq writing |
| [`tests/`](tests/) | MCP protocol checks, provider response fixtures, and real native-tool integration tests |
| [`evidence/`](evidence/) | Approved local artifacts and synthetic classroom fixtures |

For a local development setup, install the test dependencies with `python -m pip install -e '.[dev]'`. Run `make test` for the repository suite. Provider tests can use controlled responses. Native integration tests may skip when their required programs are missing. The live capture integration is opt-in and additionally requires OS access to the capture interface.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Claude lists assessment tools but no forensics or intelligence | Verify it is configured for this checkout and the checked-out branch contains the newer tool registrations. Fully restart Claude to refresh discovery. |
| The session target is out of scope | Use an allowlisted target. For bundled files, start a session with `localhost`; an evidence filename is not a session target. |
| Claude cannot find the demo files | Call `list_local_demo_evidence`. Pass the returned relative filenames to the MCP tools. |
| Live capture returns a macOS permission error | Use a saved PCAP for the demo. Offline analysis does not access the capture interface. |
| The assessment report says there are no findings | For a file-only session, use per-file forensic reports and, optionally, the Groq forensic report. |
| The report lists an unavailable check | Read the named tool error and verify the executable and input. Use the observations that did complete. |
| VirusTotal or Groq unavailable | Check the relevant key and provider status. Keep working with the local evidence and reports. |

## License

[MIT](LICENSE)
