# @nexusclaw/mcp-sharefence-pii

Zero-dependency Node.js 24+ Model Context Protocol (MCP) server implementing the NexusClaw ShareFence pre-model PII gateway, AES-256-GCM session vaulting, role-aware restoration, and naive-regex gap auditing.

## Applicability Boundaries (Read First)

- **When NOT to use this server:** If you are building a 1-2 week proof of concept, personal assistant workflow, or internal demo without regulated customer records, lightweight low-code platforms such as Dify, Coze, or n8n with simple prompt instructions are faster and require less operational overhead.
- **When to use this server:** Multi-role enterprise deployments (for example, a leading custom furniture enterprise processing installation addresses and contacts, or a medical device manufacturer handling regional dealer and service records) where external LLM calls must pass through a deterministic pre-model redaction gateway with encrypted token restoration and auditable role separation.
- **Security boundary notice:** This package implements deterministic pattern, checksum, and structured-key redaction with in-memory session AES-256-GCM vaulting. No single heuristic layer eliminates all privacy risks on unstructured free text; pair it with network egress policies, persistent KMS-backed vault storage in production, and legal compliance review.

## Capabilities

### MCP Tools

| Tool | Purpose |
| --- | --- |
| `scan_pii` | Detects CN National ID (GB11643-1999 checksum + calendar date), CN mobile/landline, bank card (Luhn + network BIN), email, US SSN (SSA range rules), IBAN (ISO 13616 length + mod-97), and composite JSON PII fields while suppressing BOM SKUs, order IDs, and 13-digit Unix millisecond timestamps. |
| `redact_payload` | Replaces verified PII with deterministic typed tokens (`[PII_CN_ID_01]`, `[PII_PHONE_01]`, `[PII_EMAIL_01]`, etc.) so LLM reasoning retains entity coreference while sealing raw values inside an AES-256-GCM session vault. |
| `restore_payload` | Restores tokens according to least-privilege caller role: `admin_compliance` (full restore), `regional_manager` (partial masked restore), `frontline_agent` (remains redacted). Emits an audit trail entry for every request. |
| `audit_regex_gaps` | Runs a naive regex baseline against the ShareFence contextual engine on supplied text or JSON and reports missed structured leaks alongside eliminated false positives. |

### MCP Resources & Prompts

- **Resource:** `sharefence://policy/default` (`application/json`) — active detector configuration, suppression rules, and role visibility matrix.
- **Prompt:** `review_outbound_document` — structured privacy checklist prompt for reviewing outbound enterprise payloads prior to model submission.

## Quick Start

Requires Node.js >= 22.0.0 (verified on Node.js v24.10.0). Zero external npm dependencies.

```bash
# Run directly over stdio
node ./bin/server.mjs

# Once published to npm
npx -y @nexusclaw/mcp-sharefence-pii

# Run unit + spawned stdio JSON-RPC integration tests
npm test
```

### Claude Code / Cursor MCP Configuration

```json
{
  "mcpServers": {
    "nexusclaw-sharefence-pii": {
      "command": "npx",
      "args": ["-y", "@nexusclaw/mcp-sharefence-pii"]
    }
  }
}
```

### Docker

```bash
docker build -t nexusclaw/mcp-sharefence-pii:1.0.0 .
docker run -i --rm nexusclaw/mcp-sharefence-pii:1.0.0
```

## Architecture & Exports

- `bin/server.mjs`: CLI entry point speaking newline-delimited JSON-RPC 2.0 over stdio (`stdout` is strictly reserved for JSON-RPC frames; set `MCP_DEBUG=1` to write diagnostics to `stderr`).
- `src/pii-engine.mjs`: Pure, zero-dependency detection, checksum, suppression, AES-256-GCM vaulting, and audit diff engine.
- `src/protocol.mjs`: Self-contained JSON-RPC 2.0 / MCP runtime supporting `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/read`, `prompts/list`, and `prompts/get`.
- `src/server.mjs`: Wires tools, resources, and prompts via `createShareFenceServer()`.

## License

MIT — [NexusClaw](https://nexusclaw.cn)
