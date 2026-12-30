# ada-pdf-mcp (`@crisplo/ada-pdf-mcp`)

[![Glama MCP Server](https://glama.ai/mcp/servers/ww1049282751/ada-pdf-mcp/badges/score.svg)](https://glama.ai/mcp/servers/ww1049282751/ada-pdf-mcp)
[![MCP stdio](https://img.shields.io/badge/MCP-stdio%20JSON--RPC%202.0-111827)](https://modelcontextprotocol.io)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20Runtime-059669)](#security-and-hardening)
[![Node.js >= 20](https://img.shields.io/badge/Node.js-%3E%3D20-339933)](https://nodejs.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ww1049282751-ada-pdf-mcp-bb68c48c/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ww1049282751-ada-pdf-mcp-bb68c48c)


Local, zero-dependency **Model Context Protocol (MCP)** server (`stdio` JSON-RPC 2.0) for deterministic **ISO 14289-1 (PDF/UA)** structural accessibility auditing, **U.S. DOJ ADA Title II** three-bucket triage, `$5–$25/page` manual vendor cost estimation, and single-column **WCAG 2.1 AA HTML5 + WordPress Gutenberg** reflow.

Runs 100% locally on Node.js 20+ with no cloud server, no file uploads, and no paid LLM or API keys.

---

## 10-Second Quick Start

Verify the server in one line (zero global install, zero API key):

```bash
npx -y github:ww1049282751/ada-pdf-mcp --version
```

### Claude Desktop (`claude_desktop_config.json`) & Antigravity (`mcp_config.json`)

```json
{
  "mcpServers": {
    "ada-pdf-mcp": {
      "command": "npx",
      "args": ["-y", "github:ww1049282751/ada-pdf-mcp"]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

Use `--allowed-dir` (repeatable) to sandbox local `filePath` reads to specific folders with `realpath` symlink-escape protection:

```json
{
  "mcpServers": {
    "ada-pdf-mcp": {
      "command": "npx",
      "args": [
        "-y",
        "github:ww1049282751/ada-pdf-mcp",
        "--allowed-dir",
        "/path/to/your/pdfs"
      ]
    }
  }
}
```

### VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "ada-pdf-mcp": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "github:ww1049282751/ada-pdf-mcp"]
    }
  }
}
```

You can also pass directory roots via `CRISPLO_MCP_ALLOWED_DIRS` (path-delimited).

---

## Tools & Example I/O

Both tools are declared read-only (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`) and accept either a local `filePath` or an explicit public `pdfUrl` (`https://` only, mutually exclusive).

### 1. `audit_pdf_accessibility`

Inspects ISO 14289-1 structural tags (`/StructTreeRoot`, `/MarkInfo`, `/Marked`, `/Lang`, `/Title`, `/DisplayDocTitle`, XMP `pdfuaid:part=1`), triages PDFs into 3 DOJ ADA Title II buckets (`likely_exempt_candidate`, `action_required_digital`, `manual_remediation_required`), and estimates `$5–$25/page` vendor remediation costs and savings.

**Input**

```json
{
  "filePath": "./docs/city-council-agenda-2026.pdf",
  "entityPopulationTier": "large_50k_plus",
  "isArchived": false
}
```

**Real Terminal Output (`audit_pdf_accessibility` on a 1-page untagged municipal agenda PDF)**

```bash
# Invoking local stdio MCP server via JSON-RPC 2.0 (tools/call -> audit_pdf_accessibility)
$ npx -y github:ww1049282751/ada-pdf-mcp
```

```json
{
  "status": "audited",
  "source": {
    "sourceType": "local_file",
    "source": "city-council-agenda-2026.pdf",
    "byteLength": 984,
    "fetchDurationMs": 3.03
  },
  "triage": {
    "bucket": "action_required_digital",
    "label": "Clean Single-Column Digital PDF (Fast HTML5/Gutenberg Reflow Candidate)",
    "manualReviewRequired": false,
    "complianceDeadlineReference": "2027-04-26"
  },
  "iso14289Audit": {
    "pdfVersion": "1.7",
    "pageCount": 1,
    "structuralChecksPassed": false,
    "signals": {
      "hasStructTreeRoot": false,
      "hasMarkInfo": false,
      "isMarkedTrue": false,
      "hasLang": false,
      "hasTitle": false,
      "displayDocTitle": false,
      "declaresPdfUa": false
    },
    "structuralIssues": [
      "Missing /StructTreeRoot (untagged PDF; screen readers lack logical reading structure).",
      "Missing /MarkInfo << /Marked true >> declaration required by PDF/UA (ISO 14289-1).",
      "Missing document /Lang attribute (WCAG 2.1 SC 3.1.1 Language of Page).",
      "Missing document /Title metadata (WCAG 2.1 SC 2.4.2 Page Titled)."
    ],
    "isEncrypted": false,
    "isLikelyScanned": false,
    "hasComplexTables": false,
    "hasMultiColumnLayout": false
  },
  "costEstimate": {
    "benchmarkRateUsdPerPage": "$5–$25/page",
    "estimatedManualVendorCostFormatted": "$5–$12",
    "savingsBillSummary": "Estimated $5–$12 manual vendor remediation cost ($5–$12/page × 1 page(s)) potentially avoidable via local WCAG 2.1 AA HTML5/WordPress reflow + human spot-check."
  },
  "auditDurationMs": 2.34,
  "metadata": {
    "server": "crisplo-ada-pdf-mcp",
    "version": "1.0.0",
    "executionMode": "local_zero_cost_deterministic",
    "externalPaidApiCalls": 0
  }
}
```

### 2. `reflow_pdf_to_wcag_html`

Deterministically converts a clean, single-column digital PDF into standalone **WCAG 2.1 AA semantic HTML5** (with `lang`, skip-link, landmarks, CSP, non-skipping headings, lists, and strict XSS escaping) and **WordPress Gutenberg 6.x blocks** (`wp:heading`, `wp:paragraph`, `wp:list`, `wp:list-item`).

**Input**

```json
{
  "filePath": "./docs/city-council-agenda-2026.pdf",
  "outputFormat": "both"
}
```

**Output (clean single-column PDF, abridged)**

```json
{
  "status": "reflowed",
  "reflowStatus": "completed",
  "manualReviewRequired": false,
  "wcagHtml": "<!DOCTYPE html><html lang=\"en\">...<main id=\"main-content\">...</main></html>",
  "wordpressGutenbergBlocks": "<!-- wp:heading {\"level\":1} -->\n<h1 class=\"wp-block-heading\">City Council Agenda</h1>\n<!-- /wp:heading -->\n\n<!-- wp:paragraph -->\n<p>...</p>\n<!-- /wp:paragraph -->"
}
```

**Honest Refusal on Complex PDFs**

Scanned image-only, encrypted, multi-column, or complex-table PDFs are never force-converted with fake OCR or broken reading order. Instead, `reflow_pdf_to_wcag_html` returns:

```json
{
  "status": "manual_review_required",
  "riskFlag": "RED_MANUAL_REMEDIATION_REQUIRED",
  "manualReviewRequired": true,
  "reflowSkipReasons": ["scanned_image_pdf_no_ocr"],
  "wcagHtml": null,
  "wordpressGutenbergBlocks": null
}
```

---

## Security and Hardening

- **Zero Runtime Dependencies**: Pure Node.js 20+ ESM—zero third-party npm packages, zero telemetry, zero crawling, and zero proxies.
- **SSRF Guard (`pdfUrl`)**: Strict `https:` on port `443`, full IPv4/IPv6 private/loopback/CGNAT/cloud-metadata (`169.254.169.254`) blocklist, TLS DNS pinning, hop-by-hop redirect re-validation, `Content-Type` + `%PDF-` magic header check, 25 MB default cap (50 MB hard cap), and request timeout.
- **Local File Guard (`filePath`)**: Blocks Windows UNC/SMB paths (`\\`, `//`, `/\`, `\/`), NTFS alternate data streams, reserved device names, non-regular files (directories/FIFOs/sockets), symlink escapes outside `--allowed-dir`, and non-PDF files (never echoes contents of `.env` or plain text files).
- **Parser DoS Hardening**: 32 MB global FlateDecode decompression budget against zip-bombs, object count caps, and linear `O(N)` stream parsing.

---

## Web & Enterprise Companion Tools

Need a visual browser workflow or full WordPress/enterprise batch remediation? See **[ACRDraft](https://acrdraft.crisplo.com)** (`https://acrdraft.crisplo.com`) & **[CivicReflow](https://civicreflow.crisplo.com)** (`https://civicreflow.crisplo.com`):

- **ACRDraft** — Browser-local WCAG 2.1 Accessibility Conformance Report (`.docx` & OpenACR VPAT) drafting extension and enterprise workflow: https://acrdraft.crisplo.com
- **CivicReflow** — Zero-upload browser-local PDF accessibility triage workbench and WordPress WCAG 2.1 AA batch reflow plugin: https://civicreflow.crisplo.com

## MCP Directory & Inspector

Listed in the [Glama MCP Server Directory (`ww1049282751/ada-pdf-mcp`)](https://glama.ai/mcp/servers/ww1049282751/ada-pdf-mcp), where you can inspect server metadata, quality score, and test MCP tool schemas interactively via [Glama MCP Inspector](https://glama.ai/mcp/inspector).

---

## Development & Verification

```bash
npm run check:syntax
npm test
```

## Legal & Accessibility Disclaimer

This server provides deterministic structural inspection and remediation drafting aids for informational purposes only. It does **not** constitute legal advice, archive-exemption determinations, or any guarantee or certification of ADA Title II, Section 508, PDF/UA (ISO 14289-1), or WCAG 2.1 Level AA compliance. Always perform human assistive-technology testing (NVDA, JAWS, VoiceOver) and consult qualified accessibility specialists and legal counsel before publishing compliance assertions.
