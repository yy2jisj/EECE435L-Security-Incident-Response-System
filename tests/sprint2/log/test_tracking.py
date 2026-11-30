import json
from unittest.mock import Mock

from common import config
from log_service import repository
from log_service.app import BASE_ROUTE, app
from log_service.tracking import register_tracking


def test_safe_runtime_event(identities, monkeypatch, caplog):
    secret = "private-body-value"
    monkeypatch.setattr(repository, "get_all", Mock(side_effect=RuntimeError(secret)))
    monkeypatch.setenv("APP_ENV", "sprint-test")
    response = app.test_client().get(BASE_ROUTE + "?token=" + secret,
                                     headers=identities[config.ROLE_ADMIN])
    event, = [json.loads(r.message) for r in caplog.records if r.name == "log_service.runtime"]
    assert response.status_code == 500
    assert response.headers["X-Event-ID"] == event["event_id"]
    assert event["environment"] == "sprint-test"
    assert event["tags"] == {"service": "logs", "endpoint": "get_all_logs"}
    exception, = event["exception"]["values"]
    assert exception["type"] == "RuntimeError"
    assert exception["stacktrace"]["frames"]
    for sensitive in (secret, identities[config.ROLE_ADMIN]["Authorization"]):
        assert sensitive not in caplog.text
        assert sensitive not in response.get_data(as_text=True)


def test_expected_errors_do_not_raise_runtime_events(identities, caplog):
    client = app.test_client()
    assert client.get(BASE_ROUTE).status_code == 401
    assert client.get(BASE_ROUTE + "/0", headers=identities[config.ROLE_ADMIN]).status_code == 400
    assert all(record.name != "log_service.runtime" for record in caplog.records)


def test_sentry_transport_failure_preserves_event_id(monkeypatch, caplog):
    import sentry_sdk
    client = Mock()
    client.capture_event.side_effect = OSError("private DSN")
    monkeypatch.setattr(sentry_sdk, "Client", Mock(return_value=client))
    monkeypatch.setenv("SENTRY_DSN", "https://public@example.test/1")
    capture = register_tracking(app)
    with app.test_request_context(BASE_ROUTE):
        event_id = capture(ValueError("secret"))
    event, = client.capture_event.call_args.args
    assert event_id == event["event_id"]
    assert "private DSN" not in caplog.text
    assert "secret" not in caplog.text


def test_real_sdk_envelope_contains_only_allowlisted_data(monkeypatch):
    import sentry_sdk
    from sentry_sdk.transport import Transport

    envelopes = []

    class LocalTransport(Transport):
        def capture_envelope(self, envelope):
            envelopes.append(envelope)

    build_client = sentry_sdk.Client
    monkeypatch.setattr(sentry_sdk, "Client", lambda **kw: build_client(transport=LocalTransport, **kw))
    monkeypatch.setenv("SENTRY_DSN", "https://test@example.invalid/1")
    capture = register_tracking(app)
    with app.test_request_context(BASE_ROUTE + "?password=private-secret",
                                  headers={"Authorization": "Bearer private-secret"}):
        event_id = capture(RuntimeError("private-secret"))
    event = envelopes[0].get_event()
    assert event["event_id"] == event_id
    assert "private-secret" not in json.dumps(event)
    assert set(event) == {"event_id", "timestamp", "platform", "level", "environment", "tags", "exception"}


def test_long_numeric_log_and_user_ids_remain_validation_errors(identities, caplog):
    client = app.test_client()
    for prefix in ("/", "/user/"):
        response = client.get(BASE_ROUTE + prefix + "9" * 5000, headers=identities[config.ROLE_ADMIN])
        assert response.status_code == 400
    assert all(record.name != "log_service.runtime" for record in caplog.records)
