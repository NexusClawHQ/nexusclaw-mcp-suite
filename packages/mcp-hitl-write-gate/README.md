# @nexusclaw/mcp-hitl-write-gate

Zero-dependency Node.js 24+ Model Context Protocol (MCP) server implementing the NexusClaw Human-in-the-Loop (HITL) enterprise write gate with risk tiering, canonical SHA-256 TOCTOU tamper blocking, retry circuit breaker, deterministic rollback, and hash-chained audit verification.

## Applicability Boundaries (Read First)

- **When NOT to use this server:** For 1-2 week prototypes, read-only Q&A assistants, or personal automation scripts where write mistakes carry no financial or operational consequence, lightweight tools like Dify, Coze, or n8n with simple confirmation prompts are simpler to adopt.
- **When to use this server:** Production enterprise AI workflows that propose state mutations to ERP orders, distributor quotas, pricing/rebate rules, or CRM records (for example, a leading custom furniture enterprise approving production order discount changes, or a medical device manufacturer updating regional dealer credit limits) where human approval, segregation of duties, TOCTOU protection, deterministic rollback, and tamper-evident audit logs are mandatory.
- **Deployment notice:** This standalone reference server stores tickets, snapshots, and the SHA-256 audit ledger in process memory so it runs out of the box with zero dependencies. In multi-replica production deployments, pair the core engine semantics with a durable transactional database and WORM/append-only log sink.

## Capabilities

### MCP Tools

| Tool | Purpose |
| --- | --- |
| `propose_write_action` | Classifies write risk (`low` / `medium` / `high` / `critical`), captures an immutable before-state snapshot, computes canonical SHA-256 `paramsHash`, creates a pending ticket with TTL and retry budget, and logs the proposal to the hash chain. |
| `decide_approval` | Records human approver decision (`approve` / `reject`), enforces segregation of duties (`approverId !== actorId` for medium/high/critical actions), and appends the decision to the audit ledger. |
| `execute_approved_action` | Enforces `approved` state, TTL window, exact canonical SHA-256 `paramsHash` equality (blocking post-approval TOCTOU parameter tampering), and retry circuit breaker; writes new state and appends an immutable `EXECUTE_WRITE` entry. |
| `rollback_action` | Deterministic one-click restoration of the pre-write snapshot captured at proposal time, appending a `ROLLBACK_WRITE` record to the audit chain. |
| `verify_audit_chain` | Cryptographically recomputes and verifies sequence continuity, `prevHash` linkage, and SHA-256 `entryHash` integrity across the full audit ledger (live or externally supplied). |

### MCP Resources & Prompts

- **Resource:** `hitlgate://audit/latest` (`application/json`) — latest SHA-256 audit ledger entries, live verification result, and active ticket count.
- **Prompt:** `prepare_approval_brief` — structured executive brief prompt summarizing risk tier, state diff, `paramsHash` commitment, TTL window, and rollback plan.

## Quick Start

Requires Node.js >= 22.0.0 (verified on Node.js v24.10.0). Zero external npm dependencies.

```bash
# Run directly over stdio
node ./bin/server.mjs

# Once published to npm
npx -y @nexusclaw/mcp-hitl-write-gate

# Run unit + spawned stdio JSON-RPC integration tests
npm test
```

### Claude Code / Cursor MCP Configuration

```json
{
  "mcpServers": {
    "nexusclaw-hitl-write-gate": {
      "command": "npx",
      "args": ["-y", "@nexusclaw/mcp-hitl-write-gate"]
    }
  }
}
```

### Docker

```bash
docker build -t nexusclaw/mcp-hitl-write-gate:1.0.0 .
docker run -i --rm nexusclaw/mcp-hitl-write-gate:1.0.0
```

## License

MIT — [NexusClaw](https://nexusclaw.cn)
