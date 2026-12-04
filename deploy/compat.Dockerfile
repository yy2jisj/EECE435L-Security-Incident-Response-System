# One non-root runtime for the six services awaiting owner-provided images.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt incident_service/requirements-container.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-container.txt \
    && install -d -m 0750 -o 10001 -g 10001 /data

COPY common/ ./common/
COPY database/ ./database/
COPY deploy/init_database.py ./deploy/
COPY user_service/ ./user_service/
COPY asset_service/ ./asset_service/
COPY threat_service/ ./threat_service/
COPY log_service/ ./log_service/
# S6 uses the existing S3 status and severity definitions.
COPY incident_service/__init__.py incident_service/models.py ./incident_service/
COPY report_service/ ./report_service/
COPY vulnerability_service/ ./vulnerability_service/

USER 10001:10001
CMD ["sh", "-ec", "exec waitress-serve --listen=0.0.0.0:${HTTP_PORT:?} \"${APP_MODULE:?}\""]
