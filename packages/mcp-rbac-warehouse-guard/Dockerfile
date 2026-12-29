FROM node:24-alpine

LABEL org.opencontainers.image.title="@nexusclaw/mcp-rbac-warehouse-guard"
LABEL org.opencontainers.image.description="Zero-dependency MCP server for 5-layer default-deny RBAC, lexical/structural SQL firewalling, scoped analytics subquery rewriting, and multi-role archive simulation."
LABEL org.opencontainers.image.source="https://github.com/NexusClawHQ/nexusclaw-mcp-servers"
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /app

COPY package.json ./
COPY bin ./bin
COPY src ./src

RUN chmod +x ./bin/server.mjs && chown -R node:node /app

USER node

ENTRYPOINT ["node", "/app/bin/server.mjs"]
