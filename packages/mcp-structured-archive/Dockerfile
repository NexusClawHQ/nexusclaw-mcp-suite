FROM node:24-alpine

LABEL org.opencontainers.image.title="@nexusclaw/mcp-structured-archive"
LABEL org.opencontainers.image.description="Zero-dependency MCP server for 3D structured enterprise archives, role and store isolation, artifact binding, and redacted handover export."
LABEL org.opencontainers.image.source="https://github.com/NexusClawHQ/nexusclaw-mcp-servers"
LABEL org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /app

COPY package.json ./
COPY bin ./bin
COPY src ./src

RUN chmod +x ./bin/server.mjs && chown -R node:node /app

USER node

ENTRYPOINT ["node", "/app/bin/server.mjs"]
