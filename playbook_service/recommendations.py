"""Categorical playbook matching with transparent severity preferences."""

from playbook_service.models import SEVERITIES

SEVERITY_ORDER = {label: i for i, label in enumerate(SEVERITIES)}


def normalize_category(value):
    return " ".join(value.casefold().split()) if isinstance(value, str) else ""


def rank(incident, playbooks):
    """Require matching categories and allow at most one step of severity difference."""
    category = normalize_category(incident["category"])
    incident_level = SEVERITY_ORDER[incident["severity_level"]]
    matches = []
    for playbook in playbooks:
        playbook_category = normalize_category(playbook.get("incident_category"))
        if not playbook_category or playbook_category != category:
            continue
        severity = playbook.get("severity_level")
        if not isinstance(severity, str) or severity not in SEVERITY_ORDER:
            continue
        level = SEVERITY_ORDER[severity]
        distance = abs(incident_level - level)
        if distance > 1:
            continue
        matches.append({
            "playbook_id": playbook["playbook_id"],
            "playbook_name": playbook["playbook_name"],
            "incident_category": playbook["incident_category"],
            "severity_level": severity,
            "severity_distance": distance,
            "reasons": ["Category matches the incident",
                        "Severity matches the incident" if distance == 0
                        else "Severity is one level from the incident"],
        })

    matches.sort(key=lambda item: (item["severity_distance"], -SEVERITY_ORDER[item["severity_level"]],
                                   item["playbook_id"]))
    for position, match in enumerate(matches, 1):
        match["rank"] = position
    return matches
