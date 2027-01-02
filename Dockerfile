# Minimal, non-root stdio MCP server image for OpenScamGuard (Glama / Smithery / Docker MCP)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        libglib2.0-0 \
        libgl1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system osd && useradd --system --gid osd --create-home osd

COPY pyproject.toml README.md LICENSE MANIFEST.in ./
COPY openscamdefense ./openscamdefense
COPY core ./core
COPY detectors ./detectors
COPY providers ./providers
COPY api ./api
COPY cli ./cli
COPY protocol ./protocol
COPY intelligence ./intelligence
COPY integrations ./integrations
COPY desktop ./desktop
COPY benchmarks ./benchmarks
COPY models ./models
COPY rules ./rules

RUN pip install --no-cache-dir . && rm -rf /app/*

USER osd

CMD ["openscamdefense", "mcp-serve"]
