FROM python:3.11-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DB_PATH=/data/security_incident.db
WORKDIR /app
COPY requirements.txt threat_service/requirements-container.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-container.txt \
    && install -d -m 0750 -o 10001 -g 10001 /data
COPY common/ ./common/
COPY database/ ./database/
COPY threat_service/ ./threat_service/
USER 10001:10001
EXPOSE 5004
CMD ["sh", "-ec", ": \"${SECRET_KEY:?Set the deployment JWT signing key}\"; exec waitress-serve --listen=0.0.0.0:5004 threat_service.app:app"]
