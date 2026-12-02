# Service 1 - Users and Authentication (Sprint II)
# Implemented by: Adam Yahya
#
# Build from the project root (Service 1 imports the shared common/ and database/):
#   docker build -f user_service/Dockerfile -t service1-users:2.0.0 .
#
# No secret is copied into the image: SECRET_KEY, MFA_SEED_KEY and ADMIN_PASSWORD
# are supplied when the container starts (env file or orchestrator secrets).

# ---- Stage 1: install the Python dependencies into a virtual environment ----
FROM python:3.12-alpine AS deps
WORKDIR /build
COPY user_service/requirements.txt ./
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --disable-pip-version-check \
        -r requirements.txt gunicorn==27.0.1

# ---- Stage 2: small runtime image that runs as a non-root user ----
FROM python:3.12-alpine
LABEL org.opencontainers.image.title="service1-users" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.description="Service 1: users, JWT authentication and TOTP MFA" \
      org.opencontainers.image.authors="Adam Yahya"

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DB_PATH=/data/security_incident.db \
    SERVICE1_PORT=5001

RUN addgroup -S service1 \
 && adduser -S -G service1 -h /app -s /sbin/nologin service1 \
 && mkdir -p /data \
 && chown service1:service1 /data

WORKDIR /app
COPY --from=deps /opt/venv /opt/venv
COPY common/ ./common/
COPY database/__init__.py database/init_db.py database/migrate_notifications.py \
     database/migrate_playbooks.py database/schema.sql ./database/
COPY user_service/__init__.py user_service/app.py user_service/errors.py user_service/health.py \
     user_service/mfa.py user_service/mfa_repository.py user_service/models.py \
     user_service/rate_limit.py user_service/repository.py user_service/totp_code.py ./user_service/
COPY --chmod=755 user_service/docker/entrypoint.sh /usr/local/bin/service1-entrypoint

USER service1
# The SQLite database lives on a volume, never only in the container layer.
VOLUME ["/data"]
EXPOSE 5001

# Readiness: the database is reachable, has the schema and accepts writes.
# A 503 from the probe makes urlopen raise, so the check exits non-zero.
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5001/users/health/ready/AdamYahya', timeout=2)"

ENTRYPOINT ["service1-entrypoint"]
CMD ["gunicorn", "--bind", "0.0.0.0:5001", "--workers", "2", "--access-logfile", "-", \
     "user_service.app:app"]
