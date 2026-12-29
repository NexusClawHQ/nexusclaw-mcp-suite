# @nexusclaw/mcp-rbac-warehouse-guard

Zero-dependency Node.js 24+ Model Context Protocol (MCP) server implementing NexusClaw 5-layer default-deny RBAC (`org > object > field > record > action`), lexical/structural SQL firewalling, scoped analytics subquery rewriting, and multi-role structured archive simulation.

## Applicability Boundaries (Read First)

- **When NOT to use this server:** For 1-2 week proof-of-concept dashboards, single-user CSV exploration, or personal reporting bots where all users share identical data permissions, lightweight tools like Dify, Coze, or n8n connected directly to a read-only database view are simpler to deploy.
- **When to use this server:** Multi-region, multi-role enterprise analytics and project archive lookup (for example, a leading custom furniture enterprise separating customer, frontline advisor, designer, and after-sales engineer access, or a medical device manufacturer isolating East/South regional BI managers from factory cost margins and peer territories).
- **Defense-in-depth notice:** SQL lexical guardrails and scoped subquery rewrites are an application-layer control designed to sit in front of—not replace—database-native read-only credentials, row-level security (RLS) policies, and network segmentation.

## Capabilities

### MCP Tools

| Tool | Purpose |
| --- | --- |
| `check_five_layer_access` | Evaluates default-deny 5-layer policy strictly in order (`org > object > field > record > action`) and outputs a transparent per-layer decision trace. |
| `validate_sql_query` | Lexical/structural SQL firewall blocking DDL/DML (`DROP`/`DELETE`/`UPDATE`/`INSERT`), `SELECT *`, `UNION`, SQL tautologies (`OR 1=1`, `OR TRUE`), SQL comments, unauthorized tables, forbidden columns (`unit_cost_raw`, `net_margin_secret`, `customer_phone_raw`), cross-region filter tampering, and missing mandatory partition filters. |
| `rewrite_scoped_query` | Validates a read-only analytics query against structural and column guardrails, then rewrites authorized base tables into role-bound, column-projected, partition-scoped inline subquery views with a deterministic `LIMIT` cap. |
| `simulate_archive_access` | Simulates structured project archive lookup across four roles (`customer`, `frontline_advisor`, `designer`, `after_sales_engineer`) on desensitized custom furniture and medical device project archives, proving strict section and field isolation. |

### MCP Resources & Prompts

- **Resource:** `rbacguard://schema/sample-warehouse` (`application/json`) — sample multi-region warehouse schema, column sensitivity tiers, and 5-layer role grant matrix.
- **Prompt:** `safe_bi_analysis_guard` — structured prompt instructing analytical agents to produce explicit-column, partition-scoped SQL vetted before execution.

## Quick Start

Requires Node.js >= 22.0.0 (verified on Node.js v24.10.0). Zero external npm dependencies.

```bash
# Run directly over stdio
node ./bin/server.mjs

# Once published to npm
npx -y @nexusclaw/mcp-rbac-warehouse-guard

# Run unit + spawned stdio JSON-RPC integration tests
npm test
```

### Claude Code / Cursor MCP Configuration

```json
{
  "mcpServers": {
    "nexusclaw-rbac-warehouse-guard": {
      "command": "npx",
      "args": ["-y", "@nexusclaw/mcp-rbac-warehouse-guard"]
    }
  }
}
```

### Docker

```bash
docker build -t nexusclaw/mcp-rbac-warehouse-guard:1.0.0 .
docker run -i --rm nexusclaw/mcp-rbac-warehouse-guard:1.0.0
```

## License

MIT — [NexusClaw](https://nexusclaw.cn)
