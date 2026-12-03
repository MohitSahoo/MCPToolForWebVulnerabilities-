# PenTest MCP presentation guide

The project answers three separate questions. Use the evidence from each
section to explain the answer before moving on to the next.

| Part | Question | Evidence to show |
| --- | --- | --- |
| Web assessment | What did the authorized site actually return? | One response, its status, selected header values, and the limits of that check |
| Threat intelligence | What does a named provider know about an indicator? | Provider status, source link, lookup time, provider analysis date, and any supported mapping |
| Digital forensics | What can we establish from a saved artifact? | Source fingerprint, native tool output, and comparisons with explicit limits |

## Before presenting

- Restart Claude Desktop and confirm it discovers the tools from this checkout.
- Keep the provided fixtures in `evidence/`. Use the local filenames or have
  Claude find them with `list_local_demo_evidence`. The offline session uses
  `localhost` as its authorized target even when no web server is running.
- Start your authorized local web app on port 3001 only if demonstrating the
  header review. The file exercise uses neither an app nor capture permissions.
- Verify access to VirusTotal or Groq before depending on a live response.
  Groq is optional for the forensic case. The local Markdown and JSON reports
  retain the observations if an external service is unavailable.

## Web assessment

> Start a session for my local site at http://127.0.0.1:3001. With my consent,
> check its response headers. Show what the response actually included, the
> scope of the check, and which controls I should review.

Show the status and header coverage from `inspect_response_headers`. This
checks one response. Demonstrate the distinction between an absent control,
an untested behavior, and a verified vulnerability. For HTTP, HSTS is outside
that response check. A wildcard credentialed CORS declaration does not show
that browsers exposed a private response.

## Threat intelligence

> Look up the public indicator I provide in VirusTotal with my consent. Show
> the provider result and evidence link. Explain what the record supports and
> what is still unknown.

Use a public indicator you are comfortable sending to the provider. A missing
record, provider error, and a record with zero detections are different
outcomes. A real file-behavior record can support a cited ATT&CK mapping.
Website configuration observations alone do not establish a technique,
kill chain, or actor.

## Digital forensics

> Start a fresh localhost session and investigate the suspicious invoice
> files in the local evidence folder. Tell me what you found, what each clue
> supports, and what is still unknown. Give me the saved evidence paths.

Use the [faculty forensic demo](FORENSICS_DEMO.md) for expected observations
and presentation questions. The main demonstration compares the bytes of the
PDF's embedded attachment with the standalone fixture. The synthetic capture
is a separate exercise about packet direction and stream membership.

## Troubleshooting

- **Missing tool:** Check the MCP server is running from this checkout and
  restart the client after a tool change.
- **Missing fixture:** Use the Mac evidence tool and its returned relative
  filename. Client upload directories are separate from the MCP filesystem.
- **Unavailable provider:** Record the provider status and continue the offline
  case with the saved evidence.
- **Unexpected result:** Open the cited artifact and explain the difference.
  The demo grade should follow the quality of the evidence and reasoning.
