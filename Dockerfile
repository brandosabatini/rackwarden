# RackWarden: single container, no external services required.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    PORT=8000 RACKWARDEN_DB=/app/data/rackwarden.db

WORKDIR /app
COPY pyproject.toml README.md ./
COPY rackwarden ./rackwarden
RUN pip install --upgrade pip && pip install . \
    && useradd --create-home --uid 1000 warden && mkdir -p /app/data && chown -R warden /app
USER warden

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD python -c "import urllib.request,os;urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/healthz',timeout=4)"
CMD ["sh", "-c", "uvicorn rackwarden.server:create_app --factory --host 0.0.0.0 --port ${PORT} --proxy-headers --forwarded-allow-ips='*'"]
