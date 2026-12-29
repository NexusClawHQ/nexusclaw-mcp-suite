# Security Policy — nexusclaw-mcp-suite

## Supported Versions

| Component | Supported Version | Status |
| --- | --- | --- |
| `@nexusclaw/mcp-sharefence-pii` | `1.0.x` | Supported |
| `@nexusclaw/mcp-hitl-write-gate` | `1.0.x` | Supported |
| `@nexusclaw/mcp-rbac-warehouse-guard` | `1.0.x` | Supported |
| `@nexusclaw/mcp-structured-archive` | `1.0.x` | Supported |
| `@nexusclaw/mcp-digital-twin-replay` | `1.0.x` | Supported |
| `@nexusclaw/mcp-shell-sandbox-guard (+ Claude Code/Cursor/Cline hooks)` | `1.0.x` | Supported |
| `@nexusclaw/mcp-browser-action-guard (5-layer DOM/origin/cookie/HITL sandbox)` | `1.0.x` | Supported |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities (such as PII redaction escapes, SQL AST firewall bypasses, capability attenuation breaks, ACL leaks, or hash-chain collisions) in public GitHub issues.

Report them confidentially via one of the following channels:

1. **GitHub Security Advisories:** Use this repository's private "Report a vulnerability" workflow.
2. **Email:** Send a report to `security@nexusclaw.cn` with subject prefix `[SECURITY][nexusclaw-mcp-suite]`.

### What to Include

- Affected component and exact release tag or commit SHA.
- Minimal reproducible synthetic test vector demonstrating the bypass (never submit real customer PII).
- Expected security invariant vs observed result.
- Output of local verification command (`npm test`).

## Disclosure Timeline

- **Acknowledgment:** Within 2 business days.
- **Triage & Severity Classification:** Within 5 business days.
- **Patch & Permanent Regression Test:** Target 14 days for high/critical issues; confirmed bypasses are added as deterministic regression tests prior to public disclosure.

## Operational Security Boundaries

These open-source modules enforce deterministic application-layer governance invariants. In production enterprise environments, pair them with network egress controls, least-privilege database roles, KMS-backed key management, and durable WORM audit storage.
