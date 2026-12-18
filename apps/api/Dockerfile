FROM python:3.11-slim

WORKDIR /app
RUN pip install --no-cache-dir uv

COPY pyproject.toml ./
RUN uv sync --no-dev --no-install-project

COPY apps ./apps
COPY services ./services
COPY mcp_servers ./mcp_servers
COPY scripts ./scripts

EXPOSE 8000
CMD ["sh", "-c", "uv run uvicorn apps.api.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
