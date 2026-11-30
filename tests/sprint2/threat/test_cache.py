from unittest.mock import Mock

import pytest

from common import config
from common.db import get_connection
from threat_service.app import BASE_ROUTE, app
from threat_service.cache import CatalogueCache


def test_expiry_capacity_and_retry():
    now = [0]
    cache = CatalogueCache(max_bytes=3, ttl=2, clock=lambda: now[0])
    load = Mock(side_effect=[b"one", b"two", b"large", RuntimeError(), b"ok"])
    assert cache.read(1, load) == (b"one", "MISS")
    assert cache.read(1, load) == (b"one", "HIT")
    now[0] = 2
    assert cache.read(1, load) == (b"two", "MISS")
    assert cache.read(2, load) == (b"large", "BYPASS")
    with pytest.raises(RuntimeError):
        cache.read(2, load)
    assert cache.read(2, load) == (b"ok", "MISS")


def test_mutations_and_authorization_on_warm_reads(identities):
    client = app.test_client()
    admin = identities[config.ROLE_ADMIN]

    def read(expected, status):
        response = client.get(BASE_ROUTE, headers=admin)
        assert response.headers["X-Cache"] == status
        assert [t["severity_level"] for t in response.json["data"]] == expected

    read([], "MISS")
    read([], "HIT")
    assert client.get(BASE_ROUTE).status_code == 401
    assert client.get(BASE_ROUTE, headers=identities[config.ROLE_USER]).status_code == 403
    data = dict(threat_type="Domain", threat_value="cache.example", source="test",
                description="test", severity_level="Low")
    created = client.post(BASE_ROUTE, headers=admin, json=data)
    assert created.status_code == 201
    url = BASE_ROUTE + "/" + str(created.json["data"]["threat_id"])
    read(["Low"], "MISS")
    assert client.put(url, headers=admin, json={"severity_level": "High"}).status_code == 200
    read(["High"], "MISS")
    with get_connection() as conn:
        conn.execute("UPDATE threats SET severity_level='Critical'")
    read(["Critical"], "MISS")
    assert client.delete(url, headers=admin).status_code == 200
    read([], "MISS")
    with get_connection() as conn:
        conn.execute("DROP TABLE threat_catalogue_revision")
    read([], "BYPASS")


def test_replacement_database_at_same_path_does_not_reuse_catalogue(identities):
    from common.db import init_schema

    client = app.test_client()
    admin = identities[config.ROLE_ADMIN]
    assert client.get(BASE_ROUTE, headers=admin).headers["X-Cache"] == "MISS"
    with get_connection() as conn:
        conn.execute("DROP TABLE threat_catalogue_revision")
        conn.execute("DROP TABLE threat_catalogue_identity")
    init_schema()
    assert client.get(BASE_ROUTE, headers=admin).headers["X-Cache"] == "MISS"


def test_very_long_catalogue_id_is_a_client_error(identities):
    response = app.test_client().get(BASE_ROUTE + "/" + "9" * 5000,
                                     headers=identities[config.ROLE_ADMIN])
    assert response.status_code == 400
