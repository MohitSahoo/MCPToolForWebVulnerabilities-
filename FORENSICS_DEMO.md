# Digital forensics faculty demo

**Case question:** What can we establish about a suspicious invoice bundle using only the supplied files?

**Outcome:** Students should be able to distinguish a filename from a file type, explain what a SHA-256 match establishes, and cite the evidence behind a conclusion.

## Setup

Restart Claude Desktop after changing the MCP server. Keep the provided fixtures in the project's `evidence/` directory. The client discovers them with `list_local_demo_evidence` and passes the returned filenames to the Mac server. The demonstration uses a fresh `localhost` session and offline evidence tools. It can run from the local saved reports even if the optional Groq service is unavailable.

## Five-minute presentation

Paste this into Claude Desktop:

> Start a fresh localhost session. Find the local demo evidence and investigate the suspicious invoice files offline. For each clue, show what you observed, what it supports, and what remains uncertain. Cite the saved evidence. Finish with a short faculty briefing.

1. **Identify the evidence.** Ask students what they expect from a file called `invoice.jpg`. Reveal that the native file utility and ExifTool identify PNG data. The extension suggests one format and the bytes identify another. The discrepancy alone leaves intent unknown.
2. **Inspect the document.** Show the PDF's qpdf output alongside the Poppler attachment list. The PDF can pass a structural check and still embed a file called `invoice.exe`. The attachment name by itself leaves the actual content unknown.
3. **Connect the clues.** Show the same defanged indicator in `PNG:Comment` and `SVG:Desc`. That establishes a shared string. It leaves traffic, delivery, sender identity, and intent unknown.
4. **Explain integrity.** Use `compare_pdf_attachment_hash` with PDF `suspicious-demo/invoice-with-attachment.pdf`, attachment key `invoice.exe`, and comparison file `suspicious-demo/invoice.exe`. The tool hashes the bytes qpdf reads from the attachment and compares them with the standalone file. For this fixture, expect a match. Ask students what the match can establish about content, and what it leaves unknown about delivery and origin.
5. **Close with the limits.** The files are instructor-created fixtures. The report describes their contents, the tools used, and the remaining questions.

## Optional extension

Ask Claude to analyze the synthetic PCAP as a **separate exercise**. Have students compare addresses, ports, and stream IDs for packet 2. It swaps the ports but keeps the IP direction, so tshark assigns it to a different stream. One decoded HTTP request appears. No HTTP response is decoded. The capture has no evidence linking it to delivery of the invoice files.

For an AI-written faculty briefing, explicitly ask Claude to use Groq on the selected demo report excerpts. The saved native evidence and its fingerprints remain the basis for reviewing the prose. If Groq cannot return a cited briefing, use the local Markdown evidence reports for the presentation.

## What to grade

| Criterion | What a strong answer shows |
| --- | --- |
| Reproducibility | Session ID, source fingerprints, and paths to native artifacts |
| Interpretation | Separate claim, tool observation, and remaining uncertainty for each finding |
| Accuracy | Structural diagnostics, attachment inventory, and attachment identity treated as distinct checks |
| Scope | File activity and packet activity described independently unless evidence connects them |
