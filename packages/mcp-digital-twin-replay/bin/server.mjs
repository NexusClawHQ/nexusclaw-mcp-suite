#!/usr/bin/env node
import { createDigitalTwinReplayServer, SERVER_NAME, SERVER_VERSION } from "../src/server.mjs";

const args = process.argv.slice(2);

if (args.includes("--version") || args.includes("-v")) {
  process.stdout.write(`${SERVER_NAME} ${SERVER_VERSION}\n`);
  process.exit(0);
}

if (args.includes("--help") || args.includes("-h")) {
  process.stdout.write(
    [
      `${SERVER_NAME} v${SERVER_VERSION}`,
      "Zero-dependency Model Context Protocol (MCP) server over stdio for 1:1 digital twin regression replay.",
      "",
      "Usage:",
      "  mcp-digital-twin-replay [--transport=stdio]",
      "  node bin/server.mjs",
      "",
      "Environment:",
      "  MCP_DEBUG=1   Write protocol diagnostics to stderr (stdout remains JSON-RPC only)."
    ].join("\n") + "\n"
  );
  process.exit(0);
}

const { server } = createDigitalTwinReplayServer();
server.startStdio();
