# @nexusclaw/mcp-digital-twin-replay

Zero-dependency Node.js 24+ Model Context Protocol (MCP) server productizing NexusClaw's 1:1 Digital Twin & anti-regression promotion flywheel: isolated deterministic state snapshots, expert-distilled golden regression test suites, policy diffing (`vN` vs `vN+1`), and atomic SHA-256 hash-chained policy promotion with clean rollback.

## Applicability Boundaries (Read First)

- **When NOT to use this server:** For 1-2 week prototypes, personal assistants, or exploratory prompt notebooks where changing a prompt carries zero production regression risk, lightweight tools like Dify, Coze, or n8n with manual testing are sufficient and faster to iterate on.
- **When to use this server:** Production enterprise agent deployments where updating routing prompts, discount caps, regional quota rules, or dispatch gates must not silently break previously verified legacy scenarios or weaken security invariants (for example, a leading custom furniture enterprise adjusting VIP discount rules without breaking hard-cap protections, or a medical device manufacturer refining regional quota policies without relaxing cross-region blocks).
- **Deployment notice:** This standalone reference server stores snapshots, golden cases, replay results, and the SHA-256 promotion ledger in process memory for zero-dependency execution. In multi-replica production environments, persist snapshots and the promotion ledger to a transactional store and WORM audit log.

## Capabilities

### MCP Tools

| Tool | Purpose |
| --- | --- |
| `create_twin_snapshot` | Creates an isolated deterministic enterprise state snapshot (sanitized customers, regional quotas, and active policy version `vN`) sealed with canonical SHA-256 hashes. |
| `register_golden_case` | Registers a golden regression test case distilled from an expert annotation, capturing scenario input, expected decision (`ALLOW` / `REQUIRE_HITL` / `BLOCK`), required security invariants, and `isLegacy` flag. |
| `run_regression_replay` | Deterministically clones and resets the digital twin snapshot prior to every golden case execution against candidate policy `vN+1`, returning pass rate, exact newly-broken legacy cases (`regressions[]`), newly fixed cases, and security invariant violations. |
| `diff_policy_versions` | Compares `vN` vs `vN+1` rule-by-rule and case-by-case, returning an explicit release-readiness verdict (`PROMOTE_ALLOWED` vs `PROMOTE_BLOCKED`) and concrete blocking reasons. |
| `promote_verified_version` | Atomically promotes candidate policy `vN+1` only when `regressions.length === 0`, all security invariants hold, and zero golden cases fail, recording a SHA-256 hash-chained ledger entry (or blocking/rolling back cleanly on failure). |

### MCP Resources & Prompts

- **Resource:** `twin://policy/active-version` (`application/json`) — active snapshot hash, active policy version and rules, registered golden case count, and SHA-256 promotion hash-chain status.
- **Prompt:** `triage_regression_diff` — engineering triage prompt isolating rule interactions behind regressed legacy cases and security invariant violations before re-running replay.

## Quick Start

Requires Node.js >= 22.0.0 (verified on Node.js v24.10.0). Zero external npm runtime dependencies.

```bash
# Run directly over stdio
node ./bin/server.mjs

# Once published to npm
npx -y @nexusclaw/mcp-digital-twin-replay

# Run unit + in-process + spawned stdio JSON-RPC integration tests
npm test
```

### Claude Code / Cursor MCP Configuration

```json
{
  "mcpServers": {
    "nexusclaw-digital-twin-replay": {
      "command": "npx",
      "args": ["-y", "@nexusclaw/mcp-digital-twin-replay"]
    }
  }
}
```

### Docker

```bash
docker build -t nexusclaw/mcp-digital-twin-replay:1.0.0 .
docker run -i --rm nexusclaw/mcp-digital-twin-replay:1.0.0
```

## License

Apache-2.0 — [NexusClaw](https://nexusclaw.cn)
