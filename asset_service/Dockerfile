# Service 2 - Assets (Sprint II)
# Implemented by: Adam Yahya
#
# Build from the project root (Service 2 imports the shared common/ and database/):
#   docker build -f asset_service/Dockerfile -t service2-assets:2.0.0 .
#
# No secret is copied into the image: SECRET_KEY and ADMIN_PASSWORD are supplied
# when the container starts (env file or orchestrator secrets).

# ---- Stage 1: install the Python dependencies into a virtual environment ----
FROM python:3.12-alpine AS deps
WORKDIR /build
COPY asset_service/requirements.txt ./
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --disable-pip-version-check \
        -r requirements.txt gunicorn==27.0.1

# ---- Stage 2: small runtime image that runs as a non-root user ----
FROM python:3.12-alpine
LABEL org.opencontainers.image.title="service2-assets" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.description="Service 2: asset inventory with database indexes" \
      org.opencontainers.image.authors="Adam Yahya"

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DB_PATH=/data/security_incident.db \
    SERVICE2_PORT=5002

RUN addgroup -S service2 \
 && adduser -S -G service2 -h /app -s /sbin/nologin service2 \
 && mkdir -p /data \
 && chown service2:service2 /data

WORKDIR /app
COPY --from=deps /opt/venv /opt/venv
COPY common/ ./common/
COPY database/__init__.py database/init_db.py database/migrate_notifications.py \
     database/migrate_playbooks.py database/schema.sql ./database/
COPY asset_service/__init__.py asset_service/app.py asset_service/errors.py \
     asset_service/indexing.py asset_service/models.py asset_service/repository.py \
     ./asset_service/
COPY --chmod=755 asset_service/docker/entrypoint.sh /usr/local/bin/service2-entrypoint
COPY --chmod=755 asset_service/docker/healthcheck.py /usr/local/bin/service2-healthcheck

USER service2
# The SQLite database lives on a volume, never only in the container layer.
VOLUME ["/data"]
EXPOSE 5002

# Healthy when the service answers HTTP: see docker/healthcheck.py.
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "/usr/local/bin/service2-healthcheck"]

ENTRYPOINT ["service2-entrypoint"]
CMD ["gunicorn", "--bind", "0.0.0.0:5002", "--workers", "2", "--access-logfile", "-", \
     "asset_service.app:app"]
