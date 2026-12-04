"""Daily incident openings and affected assets over a bounded UTC date window."""
from collections import Counter
from datetime import date, timedelta
import re

from common.errors import ApiError, ValidationError
from incident_service.models import SEVERITIES


def window(args, today):
    if set(args) - {"end", "days"} or any(len(args.getlist(k)) != 1 for k in args):
        raise ValidationError("Use at most one end and one days parameter")
    end = args.get("end", today.isoformat())
    days = args.get("days", "7")
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", end):
        raise ValidationError("end must have the form YYYY-MM-DD")
    if not re.fullmatch(r"[1-9][0-9]?", days) or int(days) > 90:
        raise ValidationError("days must be a whole number from 1 to 90")
    try:
        end = date.fromisoformat(end)
        start = end - timedelta(days=int(days) - 1)
    except (ValueError, OverflowError):
        raise ValidationError("Invalid calendar date or window") from None
    return start, end


def incident_trends(records, start, end):
    daily = {(start + timedelta(days=n)).isoformat(): 0 for n in range((end - start).days + 1)}
    severity = dict.fromkeys(SEVERITIES, 0)
    assets = Counter()
    for record in records:
        try:
            day = date.fromisoformat(record["creation_date"]).isoformat()
            if day not in daily:
                continue
            level = record["severity_level"]
            asset = record["asset_id"]
            if level not in severity or type(asset) is not int or asset < 1:
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise ApiError("The incidents service returned an invalid incident", 503) from None
        daily[day] += 1
        severity[level] += 1
        assets[asset] += 1
    return {
        "start": start.isoformat(), "end": end.isoformat(), "total_incidents": sum(daily.values()),
        "daily": [{"date": day, "incidents": count} for day, count in daily.items()],
        "by_severity": severity, "affected_asset_count": len(assets),
        "top_assets": [{"asset_id": asset, "incidents": count}
                      for asset, count in sorted(assets.items(), key=lambda pair: (-pair[1], pair[0]))[:5]],
    }
