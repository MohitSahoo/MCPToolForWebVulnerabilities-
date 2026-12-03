# PenTest MCP

A Python MCP server for **web security assessment, threat intelligence, and digital forensics**. Use a client such as Claude Desktop to review observations, inspect saved evidence, and produce reports that show where each claim comes from.

## Get started

1. Install Python 3.11 or newer and run `python3 -m pip install -e .` from the project folder.
2. Follow the [Claude Desktop configuration guide](CLAUDE_DESKTOP_CONFIG.md). Point the client at this checkout and restart Claude Desktop after changing the tool list.
3. On Apple Silicon, install the native tools for the offline demo:

   ```sh
   brew install wireshark zeek exiftool qpdf poppler
   ```

### Configure Groq and VirusTotal

**Groq is the default provider for AI reports.** Add these settings to your
local `.env` if you want AI reports or live threat intelligence:

```dotenv
LLM_PROVIDER=groq
GROQ_API_KEY=
VIRUSTOTAL_API_KEY=
```

Fill in `GROQ_API_KEY` for assessment reports and faculty briefings.
`VIRUSTOTAL_API_KEY` is separate and enables live reputation and sandbox
lookups. The offline forensic demo works without either key. Keep `.env`
private.

Run `make verify` to check that Python can load the MCP server.

## Try the five-minute forensic demo

The files in `evidence/suspicious-demo/` are inert training fixtures. They are already in the approved evidence folder. You can analyze them without uploading anything, opening a capture interface, or changing macOS permissions.

Paste this into Claude Desktop:

> Start a fresh localhost session and investigate the suspicious invoice files in the local evidence folder. Tell me what looks unusual, what you can prove, and what you still don't know. Check whether the attachment in the PDF matches the standalone file. Show me where the reports are saved.

The [faculty demo guide](FORENSICS_DEMO.md) includes expected findings and discussion questions. The [project demo guide](DEMO.md) covers all three parts of the project.

## What the tools show

| Area | Example tools | Evidence |
| --- | --- | --- |
| Web review | `inspect_response_headers`, `get_attack_timeline` | Response header observations and metadata from instrumented HTTP activity |
| Threat intelligence | `get_threat_intel`, `get_threat_intel_report` | VirusTotal results and available sandbox ATT&CK records, with provider references |
| Saved captures | `inspect_pcap_metadata`, `analyze_pcap`, `get_pcap_tcp_stream` | Native capture metadata, packet observations, and saved tshark and Zeek output |
| File forensics | `build_forensic_evidence_report`, `compare_pdf_attachment_hash` | Native observations for images, documents, archives, and property lists; file fingerprints and comparison artifacts |
| Demo and reporting | `list_local_demo_evidence`, `write_faculty_forensic_report` | Local fixture discovery and optional cited Groq briefings |

The HTTP timeline covers instrumented requests. It cannot establish what a separate scanner sent. A missing header is a hardening observation. VirusTotal reputation is separate from vulnerability evidence, and a scanner finding alone does not identify a threat actor.

## Evidence and reports

- **Local file intake.** Use filenames relative to `evidence/`. If a client can supply original attachment bytes, `import_forensic_evidence` can save them. Some client environments only expose a preview or a remote path, so the local folder is the reliable demo option.
- **Forensic outputs.** The MCP server stores native artifacts, Markdown reports, and JSON evidence bundles under `.pentest-mcp/sessions/<session_id>/forensics/` by default. Each report connects observations to saved paths and SHA-256 fingerprints.
- **Hash comparisons.** Matching fingerprints establish that the compared bytes match. They do not establish authorship, authenticity, or delivery history.
- **Groq reports.** Assessment reports can include STRIDE, PASTA, and clearly labeled classroom comparisons. Faculty forensic briefings require permission to share report excerpts with Groq. The local artifacts remain available independently of that service.

Use localhost or another target you are authorized to assess. Keep the scope allowlist current. Git ignores local session data, credentials, and newly added evidence by default. Only the bundled synthetic fixtures are allowlisted.

## License

[MIT](LICENSE)
