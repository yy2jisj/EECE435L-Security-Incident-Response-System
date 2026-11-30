FROM python:3.11-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DB_PATH=/data/security_incident.db
WORKDIR /app
COPY requirements.txt report_service/requirements-container.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-container.txt \
    && install -d -m 0750 -o 10001 -g 10001 /data
COPY common/ ./common/
COPY database/ ./database/
COPY report_service/ ./report_service/
COPY incident_service/__init__.py incident_service/models.py ./incident_service/
COPY asset_service/__init__.py asset_service/models.py ./asset_service/
COPY vulnerability_service/__init__.py vulnerability_service/models.py ./vulnerability_service/
COPY threat_service/__init__.py threat_service/models.py ./threat_service/
USER 10001:10001
EXPOSE 5006
CMD ["sh", "-ec", ": \"${SECRET_KEY:?Set the deployment JWT signing key}\"; exec waitress-serve --listen=0.0.0.0:5006 report_service.app:app"]
