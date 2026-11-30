FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DB_PATH=/data/security_incident.db

WORKDIR /app
COPY requirements.txt notification_service/requirements-container.txt /app/
RUN pip install --no-cache-dir -r requirements.txt -r requirements-container.txt \
    && mkdir /data \
    && chown 10001:10001 /data \
    && chmod 0750 /data

COPY common/ ./common/
COPY database/ ./database/
COPY notification_service/ ./notification_service/
COPY user_service/ ./user_service/

USER 10001:10001
EXPOSE 5008
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=2 \
    CMD ["python", "-c", "from urllib.request import Request, urlopen; urlopen(Request('http://127.0.0.1:5008/Youssef-Al-Hajj-Youness/notifications', method='OPTIONS'), timeout=2).close()"]
CMD ["sh", "-ec", ": \"${SECRET_KEY:?Set the deployment JWT signing key}\"; exec waitress-serve --listen=0.0.0.0:5008 notification_service.app:app"]
