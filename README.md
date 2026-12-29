# nexusclaw-mcp-suite (v1.2.0)

[![CI](https://github.com/NexusClawHQ/nexusclaw-mcp-suite/actions/workflows/ci-and-oidc-publish.yml/badge.svg)](https://github.com/NexusClawHQ/nexusclaw-mcp-suite/actions/workflows/ci-and-oidc-publish.yml) [![Release](https://img.shields.io/github/v/release/NexusClawHQ/nexusclaw-mcp-suite?label=release)](https://github.com/NexusClawHQ/nexusclaw-mcp-suite/releases/tag/v1.2.0) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE) [![Good First Issues](https://img.shields.io/github/issues/NexusClawHQ/nexusclaw-mcp-suite/good%20first%20issue?label=good%20first%20issues&color=7057ff)](https://github.com/NexusClawHQ/nexusclaw-mcp-suite/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22) [![7-MCP-Servers](https://img.shields.io/badge/live-7-MCP-Servers-0f766e.svg)](https://nexusclawhq.github.io/oss-releases/mcp-browser-action-guard.html)

> **Live Portal & Docs**: [https://nexusclawhq.github.io/oss-releases/mcp-browser-action-guard.html](https://nexusclawhq.github.io/oss-releases/mcp-browser-action-guard.html) · **All 6 Repos & 281-Page Knowledge Hub**: [https://nexusclawhq.github.io/](https://nexusclawhq.github.io/)

<!-- ORG-CALLOUT:nexusclaw-mcp-suite -->
> **Part of the [NexusClaw AI-Native Enterprise Organizational Operating System](https://nexusclawhq.github.io/)**
>
> **Why this repo exists inside the Org OS**: Personal AI copilots accelerate individual drafting while saturating downstream human approval queues. NexusClaw replaces manual baton passing with shared structured business objects, autonomous digital employees, and exception-only human sign-off. `nexusclaw-mcp-suite` supplies the **7 zero-dependency MCP execution gates** that let digital employees act safely on live systems—maintaining 5D cross-role customer archives (`mcp-structured-archive`), querying regional data warehouses inside 5-layer SQL boundaries (`mcp-rbac-warehouse-guard`), vaulting PII without breaking BOM/SKU codes (`mcp-sharefence-pii`), and locking high-risk writes behind TOCTOU-verified reversible approvals (`mcp-hitl-write-gate`, plus digital-twin replay, coding shell, and browser action guards).
>
> **Explore the full Org OS**: [Org-OS Whitepaper & 75 FAQs](https://nexusclawhq.github.io/org-os/) | [10-Role Day-in-the-Life Theater](https://nexusclawhq.github.io/roles/) | [CEO/COO Wait-Cost Calculator & AI-Org Simulator (#21-#22)](https://nexusclawhq.github.io/tools-v10/) | [FLG-21 Org-Latency Benchmark](https://nexusclawhq.github.io/reports/flg21-org-bottleneck-benchmark-en.html)
<!-- /ORG-CALLOUT:nexusclaw-mcp-suite -->

> **Objective Applicability Boundary**: If your project is a 1-2 week prototype, single-user chat workflow, or non-regulated internal helper, lightweight tools such as **Dify**, **Coze**, or **n8n** are simpler to operate. Use `nexusclaw-mcp-suite` when AI agents running in Claude Code, Cursor, Cline, Playwright/Computer-Use, LangGraph, OpenAI Agents SDK, or enterprise hosts need deterministic, zero-dependency MCP servers enforcing PII redaction, 5-layer RBAC SQL isolation, HITL write rollback, 5D structured archives, digital-twin replay gates, POSIX/Bash coding-agent shell sandboxing, and browser/computer-use hidden-DOM action sandboxing.

## Included MCP Servers (7 Zero-Dependency Apache-2.0 Packages)

| # | npm Package | Official MCP Registry `mcpName` | Version | Runtime Deps | Primary Control |
| --- | --- | --- | --- | --- | --- |
| 1 | `@nexusclaw/mcp-sharefence-pii` | `cn.nexusclaw/mcp-sharefence-pii` | `1.0.0` | `0` | Pre-model statutory-checksum PII vault and role-scoped restorer |
| 2 | `@nexusclaw/mcp-hitl-write-gate` | `cn.nexusclaw/mcp-hitl-write-gate` | `1.0.0` | `0` | High-risk write approval, SoD, TOCTOU check, 1-click rollback, SHA-256 ledger |
| 3 | `@nexusclaw/mcp-rbac-warehouse-guard` | `cn.nexusclaw/mcp-rbac-warehouse-guard` | `1.0.0` | `0` | 5-layer org/object/field/record/action SQL firewall |
| 4 | `@nexusclaw/mcp-structured-archive` | `cn.nexusclaw/mcp-structured-archive` | `1.0.0` | `0` | 5D org/store/customer/role/stage versioned archive with cross-role isolation |
| 5 | `@nexusclaw/mcp-digital-twin-replay` | `cn.nexusclaw/mcp-digital-twin-replay` | `1.0.0` | `0` | Offline sandbox replay and anti-regression policy promotion gate |
| 6 | `@nexusclaw/mcp-shell-sandbox-guard` | `io.github.nexusclaw/mcp-shell-sandbox-guard` | `1.0.0` | `0` | 5-layer POSIX/Bash AST & workspace sandbox guard + Claude Code/Cursor/Cline hooks |
| 7 | `@nexusclaw/mcp-browser-action-guard` | `io.github.nexusclaw/mcp-browser-action-guard` | `1.0.0` | `0` | 5-layer browser/computer-use sandbox guarding SSRF, hidden-DOM taint, cookies, and TOCTOU HITL |

## Official MCP Registry, Hooks & Smithery Manifests

- `official-mcp-registry/*.server.json`: All 7 server manifests follow the Official MCP Registry schema with verified `<= 100` character descriptions and exact `mcpName` parity against each package's `package.json`.
- `packages/mcp-shell-sandbox-guard/hooks/`: Ready-to-drop Claude Code `PreToolUse` hook (`claude-code-pretooluse-hook.mjs`, `claude-code-settings.json`), Cursor/Cline MCP config (`cursor-cline-mcp.json`), and GitHub Actions PR shell guard (`github-actions-runner-guard.yml`).
- `packages/mcp-browser-action-guard/`: Zero-dependency MCP Server #7 exposing `browser_check_navigation`, `browser_scan_dom_taint`, `browser_gate_action`, and `browser_audit_summary` with canonical SHA-256 `actionHash` TOCTOU enforcement and SHA-256 audit chain.
- `smithery/smithery-*.yaml`: Publication configs for `smithery mcp publish`.
- `examples/`: Drop-in configuration examples for Claude Code, Cursor, Cline, and Dify.

## Standalone Quickstart

Requires Node.js >= 22 (zero `npm install` required).

```bash
# Run all 7 MCP server unit/stdio JSON-RPC tests + CLI + Claude Code hook + registry manifest validation
npm test

# Inspect individual MCP server CLIs
node packages/mcp-sharefence-pii/bin/server.mjs --version
node packages/mcp-shell-sandbox-guard/bin/mcp-shell-sandbox-guard.mjs --help
node packages/mcp-browser-action-guard/bin/mcp-browser-action-guard.mjs --version
```

## License

Apache License 2.0. See [LICENSE](./LICENSE).
