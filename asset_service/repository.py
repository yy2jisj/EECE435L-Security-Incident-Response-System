from common.db import execute, fetch_all, fetch_one, get_connection

# the owner's name comes from the users table
SELECT_ASSET = (
    "SELECT a.asset_id, a.asset_name, a.asset_type, a.ip_address, "
    "a.operating_system, a.department, a.owner_id, u.full_name AS owner_name, "
    "a.location, a.criticality_level, a.status, a.created_at "
    "FROM assets a JOIN users u ON u.user_id = a.owner_id"
)


def owner_exists(owner_id, conn=None):
    row = fetch_one("SELECT user_id FROM users WHERE user_id = ?", (owner_id,), conn)
    return row is not None


def insert_asset(asset, conn=None):
    """Save a validated Asset and return its new asset_id."""
    return execute(
        "INSERT INTO assets (asset_name, asset_type, ip_address, operating_system, "
        "department, owner_id, location, criticality_level, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (asset.asset_name, asset.asset_type, asset.ip_address,
         asset.operating_system, asset.department, asset.owner_id,
         asset.location, asset.criticality_level, asset.status),
        conn,
    )


def get_by_id(asset_id, conn=None):
    return fetch_one(SELECT_ASSET + " WHERE a.asset_id = ?", (asset_id,), conn)


def get_all():
    return fetch_all(SELECT_ASSET + " ORDER BY a.asset_id")


def get_incidents(asset_id, conn=None):
    return fetch_all(
        "SELECT incident_id, title, severity_level, status, creation_date "
        "FROM incidents WHERE asset_id = ?", (asset_id,), conn)


def get_vulnerabilities(asset_id, conn=None):
    return fetch_all(
        "SELECT vulnerability_id, title, cve_id, severity_level, status "
        "FROM vulnerabilities WHERE asset_id = ?", (asset_id,), conn)


def get_detail(asset_id):
    """One asset with its related incidents and vulnerabilities, or ``None``.

    The three reads share one database connection (Sprint II optimization 1).
    """
    with get_connection() as conn:
        asset = get_by_id(asset_id, conn)
        if asset is None:
            return None
        return {"asset": asset,
                "incidents": get_incidents(asset_id, conn),
                "vulnerabilities": get_vulnerabilities(asset_id, conn)}


def search(filters):
    """Find assets matching every filter that was given."""
    query, params = SELECT_ASSET + " WHERE 1 = 1", []

    # name and department can match part of the text, the others must match exactly
    if "asset_name" in filters:
        query += " AND a.asset_name LIKE ?"
        params.append("%" + filters["asset_name"] + "%")
    if "department" in filters:
        query += " AND a.department LIKE ?"
        params.append("%" + filters["department"] + "%")
    for column in ("asset_type", "ip_address", "criticality_level"):
        if column in filters:
            query += f" AND a.{column} = ?"
            params.append(filters[column])
    return fetch_all(query + " ORDER BY a.asset_id", tuple(params))


def update_asset(asset_id, fields, conn=None):
    """Update the given fields. The column names come from our own code only."""
    columns = ", ".join(f"{name} = ?" for name in fields)
    execute(f"UPDATE assets SET {columns} WHERE asset_id = ?",
            (*fields.values(), asset_id), conn)


def delete_asset(asset_id, conn=None):
    return execute("DELETE FROM assets WHERE asset_id = ?", (asset_id,), conn)
