# Backend image: Node.js API + Python engine in one container.
# The API invokes the engine with child_process.execFile, so both runtimes
# live here. Build context is the repository root (see docker-compose.yml).
FROM node:20-bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Python engine dependencies in an isolated virtual environment
COPY engine/requirements.txt engine/requirements.txt
RUN python3 -m venv /opt/engine-venv \
 && /opt/engine-venv/bin/pip install --no-cache-dir -r engine/requirements.txt

# Node dependencies (production only)
COPY backend/package.json backend/package-lock.json* backend/
RUN cd backend && npm install --omit=dev --no-audit --no-fund

# Application code. No credentials or .env files are copied into the image.
COPY engine/ engine/
COPY scripts/ scripts/
COPY shared/ shared/
COPY backend/ backend/
RUN mkdir -p /app/data/snapshots /app/data/reports \
 && chown -R node:node /app/data

ENV NODE_ENV=production \
    PYTHON_EXECUTABLE=/opt/engine-venv/bin/python \
    ENGINE_PATH=/app/engine/main.py \
    DATA_DIR=/app/data \
    BACKEND_HOST=0.0.0.0 \
    BACKEND_PORT=4000

USER node
WORKDIR /app/backend
EXPOSE 4000

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:4000/api/health || exit 1

CMD ["node", "server.js"]
