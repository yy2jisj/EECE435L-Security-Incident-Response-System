"""Service 2: Asset Management.

Implemented by: Adam Yahya

The routes (``/assets/...AdamYahya``) are unchanged from Sprint I. Sprint II adds
database indexes (``asset_service/indexing.py``) and HTTP error handling that
never exposes internal details.
"""
import os
import sqlite3

from flask import Flask, abort, g

from common import config
from common.audit import log_event
from common.auth import roles_required
from common.db import get_connection
from common.errors import ApiError, ValidationError, register_error_handlers, success_response
from common.validators import (
    check_fields, choice, clean_text, get_json_body, read_filters, validate_ip,
)
from asset_service import repository
from asset_service.errors import register_service2_error_handlers
from asset_service.models import (
    ASSET_STATUSES, ASSET_TYPES, CRITICALITY_LEVELS, Asset, check_owner_id, parse_number,
)

SERVICE = "assets"
MAX_BODY_BYTES = 64 * 1024
SEARCH_PARAMETERS = ("asset_name", "asset_type", "ip_address", "department",
                     "criticality_level")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
# Keep keys in their natural order instead of sorting every object of every
# response (Sprint II optimization 3: cheaper serialisation of large lists).
app.json.sort_keys = False
register_error_handlers(app)
register_service2_error_handlers(app)


# --------------------------------------------------------------------------
# Validation helpers
# --------------------------------------------------------------------------
def check_owner_exists(owner_id, conn=None):
    """Refuse an owner_id that does not belong to a real user."""
    if not repository.owner_exists(owner_id, conn):
        raise ValidationError("owner_id does not match any existing user")


def clean_filters(filters):
    """Check each search filter the same way as when creating an asset."""
    if "asset_name" in filters:
        filters["asset_name"] = clean_text(filters["asset_name"], "asset_name", 100)
    if "department" in filters:
        filters["department"] = clean_text(filters["department"], "department", 100)
    if "asset_type" in filters:
        filters["asset_type"] = choice(filters["asset_type"], "asset_type", ASSET_TYPES)
    if "ip_address" in filters:
        filters["ip_address"] = validate_ip(filters["ip_address"])
    if "criticality_level" in filters:
        filters["criticality_level"] = choice(
            filters["criticality_level"], "criticality_level", CRITICALITY_LEVELS)
    return filters


def clean_update_fields(data):
    """Validate the fields of a PUT."""
    fields = {}
    if "asset_name" in data:
        fields["asset_name"] = clean_text(data["asset_name"], "asset_name", 100)
    if "owner_id" in data:
        fields["owner_id"] = check_owner_id(data["owner_id"])
    if "department" in data:
        fields["department"] = clean_text(data["department"], "department", 100)
    if "criticality_level" in data:
        fields["criticality_level"] = choice(
            data["criticality_level"], "criticality_level", CRITICALITY_LEVELS)
    if "status" in data:
        fields["status"] = choice(data["status"], "status", ASSET_STATUSES)
    return fields


# --------------------------------------------------------------------------
# Asset operations
# --------------------------------------------------------------------------
@app.post("/assets/AdamYahya")
@roles_required(config.ROLE_ADMIN, service=SERVICE)
def add_asset():
    """Add a new asset (Security Administrator only).

    Implemented by: Adam Yahya
    """
    caller = g.current_user
    data = get_json_body()
    check_fields(
        data,
        required=["asset_name", "asset_type", "ip_address", "department",
                  "owner_id", "criticality_level"],
        allowed=["operating_system", "location", "status"],
    )
    asset = Asset(
        data["asset_name"], data["asset_type"], data["ip_address"],
        data["department"], data["owner_id"], data["criticality_level"],
        data.get("operating_system"), data.get("location"),
        data.get("status", "Active"),
    )
    # one connection and one transaction: the owner check, the insert, the
    # audit entry and the read-back commit together (optimization 2)
    with get_connection() as conn:
        check_owner_exists(asset.owner_id, conn)
        new_id = repository.insert_asset(asset, conn)
        log_event(caller["user_id"], "Asset created",
                  f"Asset '{asset.asset_name}' (id {new_id}) created with "
                  f"criticality {asset.criticality_level}", "Information", SERVICE,
                  conn)
        created = repository.get_by_id(new_id, conn)
    return success_response("Asset created successfully", created, 201)


@app.get("/assets/search/AdamYahya")
@roles_required(config.ROLE_ADMIN, config.ROLE_ANALYST, config.ROLE_AUDITOR,
                service=SERVICE)
def search_assets():
    """Search assets by name, type, IP address, department or criticality.

    Filters can be combined. Name and department match part of the text.

    Implemented by: Adam Yahya
    """
    filters = clean_filters(read_filters(SEARCH_PARAMETERS))
    assets = repository.search(filters)
    return success_response(f"{len(assets)} asset(s) found", assets)


@app.get("/assets/AdamYahya")
@roles_required(config.ROLE_ADMIN, config.ROLE_AUDITOR, service=SERVICE)
def get_all_assets():
    """Return every asset (Security Administrator and Auditor only).

    Implemented by: Adam Yahya
    """
    return success_response("Assets retrieved successfully", repository.get_all())


@app.get("/assets/<asset_id>/AdamYahya")
@roles_required(config.ROLE_ADMIN, config.ROLE_ANALYST, config.ROLE_AUDITOR,
                service=SERVICE)
def get_asset(asset_id):
    """Return one asset with its related incidents and vulnerabilities.

    Implemented by: Adam Yahya
    """
    asset_id = parse_number(asset_id, "asset id")
    detail = repository.get_detail(asset_id)
    if detail is None:
        raise ApiError("Asset not found", 404)
    asset = detail["asset"]
    asset["related_incidents"] = detail["incidents"]
    asset["related_vulnerabilities"] = detail["vulnerabilities"]
    return success_response("Asset retrieved successfully", asset)


@app.put("/assets/<asset_id>/AdamYahya")
@roles_required(config.ROLE_ADMIN, service=SERVICE)
def update_asset(asset_id):
    """Update an asset's name, owner, department, criticality and/or status.

    Implemented by: Adam Yahya
    """
    caller = g.current_user
    asset_id = parse_number(asset_id, "asset id")
    data = get_json_body()
    check_fields(data, allowed=["asset_name", "owner_id", "department",
                                "criticality_level", "status"])
    fields = clean_update_fields(data)

    with get_connection() as conn:           # one transaction (optimization 2)
        if repository.get_by_id(asset_id, conn) is None:
            raise ApiError("Asset not found", 404)
        if "owner_id" in fields:
            check_owner_exists(fields["owner_id"], conn)
        repository.update_asset(asset_id, fields, conn)
        log_event(caller["user_id"], "Asset updated",
                  f"Asset {asset_id} updated fields: {', '.join(fields)}",
                  "Information", SERVICE, conn)
        updated = repository.get_by_id(asset_id, conn)
    return success_response("Asset updated successfully", updated)


@app.delete("/assets/<asset_id>/AdamYahya")
@roles_required(config.ROLE_ADMIN, service=SERVICE)
def delete_asset(asset_id):
    """Delete an asset (Security Administrator only).

    Implemented by: Adam Yahya
    """
    caller = g.current_user
    asset_id = parse_number(asset_id, "asset id")

    with get_connection() as conn:
        asset = repository.get_by_id(asset_id, conn)
        if asset is None:
            raise ApiError("Asset not found", 404)
        try:
            repository.delete_asset(asset_id, conn)
        except sqlite3.IntegrityError:
            raise ApiError(
                "Asset is still referenced by incidents or vulnerabilities "
                "and cannot be deleted", 409)
        log_event(caller["user_id"], "Asset deleted",
                  f"Asset '{asset['asset_name']}' (id {asset_id}) deleted",
                  "Warning", SERVICE, conn)
    return success_response("Asset deleted successfully")


# --------------------------------------------------------------------------
# Fault injection
# --------------------------------------------------------------------------
@app.get("/assets/diagnostics/fault/AdamYahya")
def fault_injection():
    """Raise an unexpected error on purpose to demonstrate HTTP 500 handling.

    Disabled (404) unless the environment sets SERVICE2_FAULT_INJECTION=1.

    Implemented by: Adam Yahya
    """
    if os.environ.get("SERVICE2_FAULT_INJECTION") != "1":
        abort(404)
    raise RuntimeError(f"Injected fault while reading the database at {config.DB_PATH}")


if __name__ == "__main__":
    app.run(port=int(os.environ.get("SERVICE2_PORT", config.PORTS["assets"])))
