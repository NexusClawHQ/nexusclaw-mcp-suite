#!/usr/bin/env node
/**
 * Stdio entrypoint for @nexusclaw/mcp-shell-sandbox-guard.
 * Keeps stdout strictly reserved for newline-delimited JSON-RPC 2.0 frames.
 */

import { createShellSandboxGuardServer } from '../src/server.mjs';

const SERVER_NAME = '@nexusclaw/mcp-shell-sandbox-guard';
const SERVER_VERSION = '1.0.0';
const args = process.argv.slice(2);

if (args.includes('--version') || args.includes('-v')) {
  process.stdout.write(`${SERVER_NAME} ${SERVER_VERSION}\n`);
  process.exit(0);
}

if (args.includes('--help') || args.includes('-h')) {
  process.stdout.write(
    [
      `${SERVER_NAME} v${SERVER_VERSION}`,
      'Zero-dependency POSIX/Bash AST & workspace filesystem sandbox MCP server over stdio.',
      '',
      'Usage:',
      '  mcp-shell-sandbox-guard [--transport=stdio]',
      '  node bin/mcp-shell-sandbox-guard.mjs',
      '',
      'Environment:',
      '  NEXUSCLAW_WORKSPACE_ROOT   Canonical workspace root enforced by L1 containment.',
      '  MCP_DEBUG=1                Write protocol diagnostics to stderr (stdout remains JSON-RPC only).',
    ].join('\n') + '\n'
  );
  process.exit(0);
}

const { server } = createShellSandboxGuardServer({
  workspaceRoot: process.env.NEXUSCLAW_WORKSPACE_ROOT || process.cwd(),
});

server.startStdio();
