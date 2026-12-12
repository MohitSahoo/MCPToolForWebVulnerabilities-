# Digital forensics faculty demo

**Case question:** What can we establish about a suspicious invoice bundle using only the supplied files?

**Outcome:** Students should be able to distinguish a filename from a file type, explain what a SHA-256 match establishes, and cite the evidence behind a conclusion.

## Setup

Restart Claude Desktop after changing the MCP server. Keep the provided fixtures in the project's `evidence/` directory. The client discovers them with `list_local_demo_evidence` and passes the returned filenames to the Mac server. The demonstration uses a fresh `localhost` session and offline evidence tools. It can run from the local saved reports even if the optional Groq service is unavailable.

## Five-minute presentation

Paste this into Claude Desktop:

> Start a fresh localhost session. I authorize offline analysis of the invoice demo. Build one forensic demo report. Show the file types, the shared metadata clue, the PDF page text, and whether both attachments match the standalone files. Give me the saved report and evidence paths.

The MCP tool `build_forensic_demo_report` saves one Markdown report and a JSON evidence index. It links each native check and per-file report. Set `demo: "all"` to include the other local fixtures. The PCAP remains a separate classroom exercise.

1. **Identify the evidence.** Ask students what they expect from a file called `invoice.jpg`. Reveal that the native file utility and ExifTool identify PNG data. The extension suggests one format and the bytes identify another. The discrepancy alone leaves intent unknown.
2. **Inspect the document.** Show qpdf's structure result, Poppler's attachment list, and the extractable page text. The PDF can pass a structural check and still embed a file called `invoice.exe`. The attachment name by itself leaves the actual content unknown.
3. **Connect the clues.** Show the same defanged indicator in `PNG:Comment` and `SVG:Desc`. That establishes a shared string. It leaves traffic, delivery, sender identity, and intent unknown.
4. **Explain integrity.** Show both attachment comparisons. qpdf streams the embedded `invoice.exe` and plist bytes for hashing. Each matches its standalone copy in this fixture. The standalone plist can then be decoded to show `Synthetic: true`. Compare the attachment bytes directly. The hash of the whole PDF answers a different question.
5. **Close with the limits.** The files are instructor-created fixtures. The report describes their contents, the tools used, and the remaining questions.

## Optional extension

Ask Claude to analyze the synthetic PCAP as a **separate exercise**. Have students compare addresses, ports, and stream IDs for packet 2. It swaps the ports but keeps the IP direction, so tshark assigns it to a different stream. One decoded HTTP request appears. No HTTP response is decoded. The capture has no evidence linking it to delivery of the invoice files.

### Follow up with a Groq report

In the same Claude Desktop chat, after your offline demo report is saved, ask:

> Use the demo report you just saved to write a forensic report with Groq. I authorize sending the evidence excerpts to Groq. Cover each file, cite both PDF attachment comparisons, and show me the saved report.

Claude uses the same session and the saved `demo_report_id` with `write_faculty_forensic_report`. Groq receives bounded evidence excerpts and the result is saved as a separate `GROQ-FORENSIC-*.md` file in the session's forensics folder. The offline report and individual artifacts remain available. This step requires a configured `GROQ_API_KEY`.

## What to grade

| Criterion | What a strong answer shows |
| --- | --- |
| Reproducibility | Session ID, source fingerprints, and paths to native artifacts |
| Interpretation | Separate claim, tool observation, and remaining uncertainty for each finding |
| Accuracy | Structural diagnostics, attachment inventory, and attachment identity treated as distinct checks |
| Scope | File activity and packet activity described independently unless evidence connects them |
