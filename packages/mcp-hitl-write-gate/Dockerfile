FROM node:24-alpine

LABEL org.opencontainers.image.title="@nexusclaw/mcp-hitl-write-gate"
LABEL org.opencontainers.image.description="Zero-dependency MCP server for Human-in-the-Loop write approval, canonical SHA-256 TOCTOU tamper blocking, retry circuit breaker, deterministic rollback, and hash-chained audit verification."
LABEL org.opencontainers.image.source="https://github.com/NexusClawHQ/nexusclaw-mcp-servers"
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /app

COPY package.json ./
COPY bin ./bin
COPY src ./src

RUN chmod +x ./bin/server.mjs && chown -R node:node /app

USER node

ENTRYPOINT ["node", "/app/bin/server.mjs"]
