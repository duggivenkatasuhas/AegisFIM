# syntax=docker/dockerfile:1

# --- Builder stage: install dependencies into an isolated venv ---
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# --- Runtime stage: minimal non-root production image ---
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    AEGIS_ENV=production \
    DB_PATH=/data/aegisfim.db \
    AEGIS_DB_PATH=/data/aegisfim.db \
    LOCAL_BUCKET_DIR=/data/local_cloud_bucket \
    LOCAL_VAULT_DIR=/data/.aegis_vault

RUN groupadd --gid 1000 aegis && \
    useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin aegis && \
    mkdir -p /app /data && \
    chown -R aegis:aegis /data

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY app ./app
COPY scripts ./scripts

USER aegis

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; opener = urllib.request.build_opener(urllib.request.ProxyHandler({})); resp = opener.open('http://127.0.0.1:8000/healthz', timeout=3); assert resp.status == 200"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
