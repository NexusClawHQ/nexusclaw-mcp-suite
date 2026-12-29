# @nexusclaw/mcp-structured-archive

Zero-dependency Node.js 24+ Model Context Protocol (MCP) server implementing NexusClaw's 3D structured enterprise archive (`orgId x storeOrRegionId x customerId`) with immutable SHA-256 versioning, automatic pre-storage PII redaction, strict role/store isolation, handover completeness auditing, and redacted dossier export.

## Applicability Boundaries (Read First)

- **When NOT to use this server:** For 1-2 week prototypes, single-user chat helpers, or simple FAQ bots where conversations end in one session without multi-role handovers, lightweight tools like Dify, Coze, or n8n with built-in chat memory are simpler and faster to ship.
- **When to use this server:** Long-cycle, multi-role enterprise workflows where chat-only agents lose critical context across handovers or risk cross-store data exposure (for example, a leading custom furniture enterprise transitioning customers from frontline consultation to floorplan recommendation, VR design revisions, and onsite repair; or a medical device manufacturer linking remote video triage snapshots and spare-part BOMs before field engineer dispatch).
- **Deployment notice:** This standalone reference server stores archive dossiers and SHA-256 version chains in process memory so it runs out of the box with zero runtime dependencies. For multi-replica production deployments, pair the core engine semantics with a durable relational or append-only database and encrypted object storage.

## Capabilities

### MCP Tools

| Tool | Purpose |
| --- | --- |
| `archive_interaction` | Records an immutable, versioned interaction event indexed by `orgId`, `storeOrRegionId`, `customerId`, `actorRole`, and `stage`, automatically sanitizing raw PII (phones, national IDs, emails, bank cards) and chaining a canonical SHA-256 `contentHash`. |
| `link_design_or_ticket_artifact` | Binds versioned business artifacts (`floorplan_recommendation`, `vr_rendering_revision`, `remote_video_triage_snapshot`, `spare_part_bom`, `measurement_sheet`) to a customer entity timeline with SHA-256 digest verification. |
| `query_role_archive` | Enforces role and store/region isolation (`frontline_advisor` sees own store; `designer` sees assigned design orders; `after_sales_engineer` sees authorized full technical timeline + prior design and remote triage notes; `regional_manager` sees regional scope + commercial notes). Cross-store, cross-org, or unassigned queries return structured `ACCESS_DENIED`. |
| `audit_archive_completeness` | Evaluates whether a customer dossier meets required enterprise handover criteria (`onsite_dispatch`, `design_handover`, `management_review`) and validates SHA-256 chain integrity before dispatch or review. |
| `export_handover_dossier` | Exports a redacted, chronologically linked handover dossier in `json` or `markdown` format for authorized personnel with an export SHA-256 checksum, reusing the same authorization boundary as `query_role_archive`. |

### MCP Resources & Prompts

- **Resource:** `archive://schema/3d-entity-model` (`application/json`) — 3D entity model specification, role isolation matrix, lifecycle stages, artifact taxonomy, and live archive statistics.
- **Prompt:** `summarize_customer_handover` — structured prompt instructing an agent to synthesize a PII-free multi-role handover brief from scoped archive records and completeness checks.

## Quick Start

Requires Node.js >= 22.0.0 (verified on Node.js v24.10.0). Zero external npm runtime dependencies.

```bash
# Run directly over stdio
node ./bin/server.mjs

# Once published to npm
npx -y @nexusclaw/mcp-structured-archive

# Run unit + in-process + spawned stdio JSON-RPC integration tests
npm test
```

### Claude Code / Cursor MCP Configuration

```json
{
  "mcpServers": {
    "nexusclaw-structured-archive": {
      "command": "npx",
      "args": ["-y", "@nexusclaw/mcp-structured-archive"]
    }
  }
}
```

### Docker

```bash
docker build -t nexusclaw/mcp-structured-archive:1.0.0 .
docker run -i --rm nexusclaw/mcp-structured-archive:1.0.0
```

## License

Apache-2.0 — [NexusClaw](https://nexusclaw.cn)
