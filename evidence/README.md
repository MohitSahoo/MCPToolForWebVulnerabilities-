# Approved Evidence Directory

Place authorized captures and other forensic evidence here for local analysis.
Git ignores new evidence by default. The explicitly listed demo fixtures are
synthetic and included so the faculty exercise works from a fresh clone.

### Security and Evidence Handling Policy:
- Only files placed in this directory or subdirectories within it can be analyzed by `analyze_pcap`.
- The PenTest MCP server will reject any paths outside this directory to prevent unauthorized filesystem access.
- Original evidence files are preserved read-only and never modified.
- SHA-256 hashes are calculated to verify evidence integrity.
- Hashes support integrity checks after collection; they do not independently prove authenticity or chain of custody.
