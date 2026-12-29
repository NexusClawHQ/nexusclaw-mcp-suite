FROM node:24-alpine

LABEL org.opencontainers.image.title="@nexusclaw/mcp-sharefence-pii"
LABEL org.opencontainers.image.description="Zero-dependency MCP server for pre-model PII redaction, AES-256-GCM session vaulting, role-aware restoration, and regex gap auditing."
LABEL org.opencontainers.image.source="https://github.com/NexusClawHQ/nexusclaw-mcp-servers"
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /app

COPY package.json ./
COPY bin ./bin
COPY src ./src

RUN chmod +x ./bin/server.mjs && chown -R node:node /app

USER node

ENTRYPOINT ["node", "/app/bin/server.mjs"]
