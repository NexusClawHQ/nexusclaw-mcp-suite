FROM node:24-alpine

LABEL org.opencontainers.image.title="@nexusclaw/mcp-digital-twin-replay"
LABEL org.opencontainers.image.description="Zero-dependency MCP server for 1:1 digital twin snapshot replay, golden regression testing, policy diffing, and atomic hash-chained policy promotion."
LABEL org.opencontainers.image.source="https://github.com/NexusClawHQ/nexusclaw-mcp-servers"
LABEL org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /app

COPY package.json ./
COPY bin ./bin
COPY src ./src

RUN chmod +x ./bin/server.mjs && chown -R node:node /app

USER node

ENTRYPOINT ["node", "/app/bin/server.mjs"]
