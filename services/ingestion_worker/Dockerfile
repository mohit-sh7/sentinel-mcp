FROM python:3.11-slim

WORKDIR /app
RUN pip install --no-cache-dir uv

COPY pyproject.toml ./
RUN uv sync --no-dev --no-install-project

COPY services ./services
CMD ["uv", "run", "arq", "services.ingestion_worker.worker.WorkerSettings"]
