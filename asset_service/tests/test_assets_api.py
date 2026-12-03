"""Service 2 business rules through the Sprint I routes: CRUD, search, access control."""
import pytest

from asset_service.tests.helpers import (
    add_incident, add_vulnerability, audit_actions, count_rows,
)

pytestmark = pytest.mark.api
URL = "/assets/AdamYahya"


# ---- Add Asset ------------------------------------------------------------
def test_admin_creates_asset(client, admin_headers, asset_payload):
    response = client.post(URL, json=asset_payload, headers=admin_headers)
    assert response.status_code == 201
    data = response.get_json()["data"]
    assert data["asset_id"] == 1
    assert data["asset_name"] == "Web Server 01"
    assert data["status"] == "Active"                       # default
    assert data["owner_name"] == "System Administrator"     # filled in by the service
    assert "created_at" in data


def test_enumerations_are_case_insensitive_and_stored_canonically(client, admin_headers,
                                                                  asset_payload):
    asset_payload.update(asset_type="  network DEVICE ", criticality_level="critical",
                         status="under maintenance")
    data = client.post(URL, json=asset_payload, headers=admin_headers).get_json()["data"]
    assert (data["asset_type"], data["criticality_level"], data["status"]) == (
        "Network Device", "Critical", "Under Maintenance")


def test_create_writes_an_audit_entry(client, admin_headers, asset_payload):
    client.post(URL, json=asset_payload, headers=admin_headers)
    assert "Asset created" in audit_actions()


@pytest.mark.parametrize("field,value,fragment", [
    ("asset_type", "Toaster", "asset_type must be one of"),
    ("criticality_level", "Extreme", "criticality_level must be one of"),
    ("ip_address", "999.1.1.1", "ip_address is not a valid IP address"),
    ("asset_name", "x" * 101, "at most 100 characters"),
    ("asset_name", "bad\x07name", "invalid characters"),
    ("status", "Retired", "status must be one of"),
    ("owner_id", 0, "owner_id must be a positive whole number"),
    ("owner_id", True, "owner_id must be a positive whole number"),
    ("owner_id", 999, "owner_id does not match any existing user"),
])
def test_invalid_field_is_400(client, admin_headers, asset_payload, field, value, fragment):
    asset_payload[field] = value
    response = client.post(URL, json=asset_payload, headers=admin_headers)
    assert response.status_code == 400
    assert fragment in response.get_json()["message"]
    assert count_rows("assets") == 0                         # nothing was saved


def test_missing_required_field_is_400(client, admin_headers, asset_payload):
    del asset_payload["department"]
    response = client.post(URL, json=asset_payload, headers=admin_headers)
    assert response.status_code == 400
    assert response.get_json()["message"] == "Missing required fields: department"


def test_unknown_field_is_400(client, admin_headers, asset_payload):
    asset_payload["colour"] = "red"
    response = client.post(URL, json=asset_payload, headers=admin_headers)
    assert response.status_code == 400
    assert "Unknown fields: colour" in response.get_json()["message"]


@pytest.mark.parametrize("body", [b"not json", b"[1, 2]", b"{}", b""])
def test_malformed_body_is_400(client, admin_headers, body):
    response = client.post(URL, data=body, headers={**admin_headers,
                                                    "Content-Type": "application/json"})
    assert response.status_code == 400
    assert response.get_json()["status"] == "error"


def test_ipv6_address_is_accepted_and_normalised(client, admin_headers, asset_payload):
    asset_payload["ip_address"] = "2001:DB8:0:0:0:0:0:1"
    data = client.post(URL, json=asset_payload, headers=admin_headers).get_json()["data"]
    assert data["ip_address"] == "2001:db8::1"


def test_name_boundary_100_characters_is_accepted(client, admin_headers, asset_payload):
    asset_payload["asset_name"] = "n" * 100
    assert client.post(URL, json=asset_payload, headers=admin_headers).status_code == 201


# ---- Read -------------------------------------------------------------------
def test_get_all_lists_every_asset(client, admin_headers, make_asset):
    make_asset()
    make_asset()
    response = client.get(URL, headers=admin_headers)
    assert response.status_code == 200
    assert [a["asset_id"] for a in response.get_json()["data"]] == [1, 2]


def test_get_asset_includes_related_records(client, admin_headers, make_asset):
    asset = make_asset()
    add_incident(asset["asset_id"])
    add_vulnerability(asset["asset_id"])
    data = client.get(f"/assets/{asset['asset_id']}/AdamYahya",
                      headers=admin_headers).get_json()["data"]
    assert [i["title"] for i in data["related_incidents"]] == ["Phishing"]
    assert [v["cve_id"] for v in data["related_vulnerabilities"]] == ["CVE-2026-0001"]


def test_get_missing_asset_is_404(client, admin_headers):
    response = client.get("/assets/999/AdamYahya", headers=admin_headers)
    assert response.status_code == 404
    assert response.get_json() == {"status": "error", "message": "Asset not found"}


@pytest.mark.parametrize("bad_id", ["abc", "0", "-3", "1.5", "%E0%A5%A8"])
def test_bad_id_is_400(client, admin_headers, bad_id):
    response = client.get(f"/assets/{bad_id}/AdamYahya", headers=admin_headers)
    assert response.status_code == 400
    assert "asset id must be a positive whole number" in response.get_json()["message"]


# ---- Search -----------------------------------------------------------------
def test_search_filters_combine(client, admin_headers, make_asset):
    make_asset(asset_name="Core Router", asset_type="Network Device",
               criticality_level="Critical")
    make_asset(asset_name="Core Switch", asset_type="Network Device", criticality_level="Low")
    make_asset(asset_name="HR Laptop", asset_type="Workstation")
    response = client.get("/assets/search/AdamYahya?asset_name=core&asset_type=network device"
                          "&criticality_level=critical", headers=admin_headers)
    names = [a["asset_name"] for a in response.get_json()["data"]]
    assert names == ["Core Router"]


def test_search_by_exact_ip_and_partial_department(client, admin_headers, make_asset):
    make_asset(ip_address="10.9.9.9", department="Finance Operations")
    make_asset(department="Engineering")
    by_ip = client.get("/assets/search/AdamYahya?ip_address=10.9.9.9", headers=admin_headers)
    assert [a["ip_address"] for a in by_ip.get_json()["data"]] == ["10.9.9.9"]
    by_dept = client.get("/assets/search/AdamYahya?department=financ", headers=admin_headers)
    assert len(by_dept.get_json()["data"]) == 1


def test_search_without_parameters_is_400(client, admin_headers):
    response = client.get("/assets/search/AdamYahya", headers=admin_headers)
    assert response.status_code == 400
    assert "Provide at least one search parameter" in response.get_json()["message"]


def test_search_with_unknown_parameter_is_400(client, admin_headers):
    response = client.get("/assets/search/AdamYahya?color=red", headers=admin_headers)
    assert response.status_code == 400
    assert "Unknown search parameters: color" in response.get_json()["message"]


def test_search_with_no_match_is_200_and_empty(client, admin_headers):
    response = client.get("/assets/search/AdamYahya?asset_name=nothing", headers=admin_headers)
    assert response.status_code == 200
    assert response.get_json()["data"] == []


def test_search_treats_sql_text_as_data(client, admin_headers, make_asset):
    make_asset()
    response = client.get("/assets/search/AdamYahya?asset_name=' OR '1'='1",
                          headers=admin_headers)
    assert response.status_code == 200 and response.get_json()["data"] == []
    assert count_rows("assets") == 1


# ---- Update -----------------------------------------------------------------
def test_update_changes_only_the_given_fields(client, admin_headers, make_asset):
    asset = make_asset()
    response = client.put(f"/assets/{asset['asset_id']}/AdamYahya", headers=admin_headers,
                          json={"criticality_level": "low", "status": "Inactive"})
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert (data["criticality_level"], data["status"]) == ("Low", "Inactive")
    assert data["asset_name"] == asset["asset_name"]
    assert "Asset updated" in audit_actions()


def test_update_missing_asset_is_404(client, admin_headers):
    response = client.put("/assets/77/AdamYahya", headers=admin_headers, json={"status": "Active"})
    assert response.status_code == 404


def test_update_with_bad_owner_is_400_and_changes_nothing(client, admin_headers, make_asset):
    asset = make_asset()
    response = client.put(f"/assets/{asset['asset_id']}/AdamYahya", headers=admin_headers,
                          json={"owner_id": 999, "status": "Inactive"})
    assert response.status_code == 400
    current = client.get(f"/assets/{asset['asset_id']}/AdamYahya", headers=admin_headers)
    assert current.get_json()["data"]["status"] == "Active"


def test_update_rejects_a_field_it_does_not_allow(client, admin_headers, make_asset):
    asset = make_asset()
    response = client.put(f"/assets/{asset['asset_id']}/AdamYahya", headers=admin_headers,
                          json={"ip_address": "10.2.2.2"})
    assert response.status_code == 400
    assert "Unknown fields: ip_address" in response.get_json()["message"]


# ---- Delete -----------------------------------------------------------------
def test_delete_removes_the_asset(client, admin_headers, make_asset):
    asset = make_asset()
    assert client.delete(f"/assets/{asset['asset_id']}/AdamYahya",
                         headers=admin_headers).status_code == 200
    assert client.get(f"/assets/{asset['asset_id']}/AdamYahya",
                      headers=admin_headers).status_code == 404
    assert "Asset deleted" in audit_actions()


def test_delete_missing_asset_is_404(client, admin_headers):
    assert client.delete("/assets/5/AdamYahya", headers=admin_headers).status_code == 404


def test_delete_asset_in_use_is_409_and_keeps_the_asset(client, admin_headers, make_asset):
    asset = make_asset()
    add_incident(asset["asset_id"])
    response = client.delete(f"/assets/{asset['asset_id']}/AdamYahya", headers=admin_headers)
    assert response.status_code == 409
    assert "cannot be deleted" in response.get_json()["message"]
    assert count_rows("assets") == 1
    assert "Asset deleted" not in audit_actions()    # rolled back with the failed delete


# ---- Access control ---------------------------------------------------------
@pytest.mark.parametrize("fixture,can_create,can_list,can_read", [
    ("admin_headers", True, True, True),
    ("auditor_headers", False, True, True),
    ("analyst_headers", False, False, True),
    ("user_headers", False, False, False),
])
def test_role_matrix(request, client, make_asset, asset_payload, fixture,
                     can_create, can_list, can_read):
    make_asset()
    headers = request.getfixturevalue(fixture)
    expected = {True: (201, 200, 200), False: (403, 403, 403)}
    assert client.post(URL, json={**asset_payload, "ip_address": "10.7.7.7"},
                       headers=headers).status_code == expected[can_create][0]
    assert client.get(URL, headers=headers).status_code == expected[can_list][1]
    assert client.get("/assets/1/AdamYahya",
                      headers=headers).status_code == expected[can_read][2]


def test_only_admin_may_update_and_delete(client, make_asset, auditor_headers, analyst_headers):
    make_asset()
    for headers in (auditor_headers, analyst_headers):
        assert client.put("/assets/1/AdamYahya", json={"status": "Inactive"},
                          headers=headers).status_code == 403
        assert client.delete("/assets/1/AdamYahya", headers=headers).status_code == 403
    assert count_rows("assets") == 1


def test_refused_requests_are_audited(client, user_headers):
    client.get(URL, headers=user_headers)
    client.get(URL)
    assert audit_actions().count("Unauthorized access attempt") == 2
