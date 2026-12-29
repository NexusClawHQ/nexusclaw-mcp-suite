# Changelog — nexusclaw-mcp-suite

All notable changes to `nexusclaw-mcp-suite` are documented in this file.

## [1.2.0] - 2026-12-29

### Highlights

- Added MCP Server #7 (@nexusclaw/mcp-browser-action-guard): zero-dependency 5-layer browser/computer-use agent sandbox exposing browser_check_navigation, browser_scan_dom_taint, browser_gate_action, and browser_audit_summary over JSON-RPC 2.0 stdio with canonical SHA-256 TOCTOU enforcement and SHA-256 audit chain.
- Included Official MCP Registry manifest official-mcp-registry/mcp-browser-action-guard.server.json (90-char description <= 100 limit, exact mcpName parity io.github.nexusclaw/mcp-browser-action-guard).
- Validated all 7 Official MCP Registry server.json manifests, CLI --version/--help flags, and live stdio JSON-RPC 2.0 sessions across 7/7 packages.

### Governance & Supply Chain

- Apache-2.0 licensed with zero external runtime dependencies.
- Clean-room isolated tarball verification passed with SHA-256 checksum manifest.
