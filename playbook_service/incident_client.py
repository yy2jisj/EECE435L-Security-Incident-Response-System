"""Ask S3 to enforce its incident visibility policy with the caller's token."""

import requests

from common import config
from common.errors import ApiError
from common.service_client import TIMEOUT_SECONDS
from playbook_service.models import SEVERITIES

INCIDENT_ROUTE = "/Youssef-Al-Hajj-Youness/incidents"
UNAVAILABLE = "The incidents service is unavailable"


def fetch_incident(incident_id, authorization):
    url = f"{config.service_url('incidents').rstrip('/')}{INCIDENT_ROUTE}/{incident_id}"
    try:
        response = requests.get(url, headers={"Authorization": authorization},
                                timeout=TIMEOUT_SECONDS, allow_redirects=False)
    except requests.RequestException:
        raise ApiError(UNAVAILABLE, 503) from None

    if response.status_code == 403:
        raise ApiError("Incident is not accessible", 403)
    if response.status_code == 404:
        raise ApiError("Incident not found", 404)
    if response.status_code == 401:
        raise ApiError("Incident authentication was rejected", 401)
    if response.status_code != 200:
        raise ApiError(UNAVAILABLE, 503)

    try:
        payload = response.json()
    except ValueError:
        raise ApiError(UNAVAILABLE, 503) from None
    if not isinstance(payload, dict) or payload.get("status") != "success":
        raise ApiError(UNAVAILABLE, 503)
    incident = payload.get("data")
    if not isinstance(incident, dict):
        raise ApiError(UNAVAILABLE, 503)
    category = incident.get("category")
    severity = incident.get("severity_level")
    if (type(incident.get("incident_id")) is not int or incident["incident_id"] != incident_id
            or not isinstance(category, str) or not category.strip() or severity not in SEVERITIES):
        raise ApiError(UNAVAILABLE, 503)
    return {"incident_id": incident_id, "category": category, "severity_level": severity}
