FROM python:3.11-slim

WORKDIR /app
RUN pip install --no-cache-dir uv

COPY pyproject.toml ./
RUN uv sync --no-dev --no-install-project

COPY apps ./apps
COPY services ./services
COPY mcp_servers ./mcp_servers

ARG MCP_MODULE=mcp_servers.ledger_mcp.server:app
ENV MCP_MODULE=${MCP_MODULE}
ARG MCP_PORT=8001
ENV MCP_PORT=${MCP_PORT}

CMD ["sh", "-c", "uv run uvicorn ${MCP_MODULE} --host 0.0.0.0 --port ${MCP_PORT}"]
