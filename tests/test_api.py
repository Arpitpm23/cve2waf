from __future__ import annotations

import base64
from dataclasses import replace

from fastapi.testclient import TestClient

from cve2waf import main
from cve2waf.main import app

client = TestClient(app)


def llm_payload(**overrides):
    payload = {"provider": "openrouter", "model": "openai/gpt-4o-mini", "api_key": "sk-test"}
    payload.update(overrides)
    return payload


def run_payload(**overrides):
    payload = {"cve": "CVE-2024-3400", "llm": llm_payload(), "authorized": False}
    payload.update(overrides)
    return payload


def test_health_and_ui_are_served():
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["ok"] is True

    index = client.get("/")
    assert index.status_code == 200
    assert "CVE2WAF" in index.text
    assert "Content-Security-Policy" in index.headers

    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/styles.css").status_code == 200
    assert client.get("/favicon.svg").status_code == 200


def test_provider_list_does_not_expose_server_key_values(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-server-secret")
    response = client.get("/api/providers")
    assert response.status_code == 200
    assert "sk-server-secret" not in response.text
    providers = {item["id"]: item for item in response.json()["providers"]}
    assert providers["openrouter"]["server_key_configured"] is True
    assert providers["custom"]["base_url_editable"] is True


def test_live_probe_without_authorisation_is_rejected_before_any_job_is_created():
    response = client.post(
        "/api/runs",
        json=run_payload(test_site="https://staging.example.com", authorized=False),
    )
    assert response.status_code == 422
    assert "authorised" in response.json()["detail"]


def test_invalid_cve_is_rejected():
    response = client.post("/api/runs", json=run_payload(cve="definitely-not-a-cve"))
    assert response.status_code == 422
    assert "CVE" in response.json()["detail"]


def test_invalid_rule_id_is_rejected():
    response = client.post("/api/runs", json=run_payload(rule_id=1))
    assert response.status_code == 422
    assert "79300" in response.json()["detail"]


def test_custom_base_url_with_credentials_is_rejected():
    response = client.post(
        "/api/test-connection",
        json={
            "llm": llm_payload(
                provider="custom",
                model="local",
                base_url="http://user:pass@localhost:1234/v1",
            )
        },
    )
    assert response.status_code == 422
    assert "credentials" in response.json()["detail"]


def test_unknown_run_and_disallowed_artifact_return_404_and_400():
    assert client.get("/api/runs/does-not-exist").status_code == 404
    assert client.get("/api/runs/some-run/files/private.key").status_code == 400
    assert client.get("/api/runs/some-run/files/report.md").status_code == 404


def _basic(user: str, password: str) -> dict[str, str]:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def test_optional_basic_auth_protects_the_ui_and_api_but_not_health(monkeypatch):
    protected = replace(
        main.settings, basic_auth_user="demo", basic_auth_password="correct horse"
    )
    monkeypatch.setattr(main, "settings", protected)

    assert client.get("/api/health").status_code == 200

    unauthorised = client.get("/")
    assert unauthorised.status_code == 401
    assert unauthorised.headers["WWW-Authenticate"].startswith("Basic ")
    assert unauthorised.headers["X-Frame-Options"] == "DENY"

    assert client.get("/api/providers").status_code == 401
    assert client.get("/", headers=_basic("demo", "wrong")).status_code == 401
    assert client.get("/", headers={"Authorization": "Basic not-base64"}).status_code == 401

    assert client.get("/", headers=_basic("demo", "correct horse")).status_code == 200
    providers = client.get("/api/providers", headers=_basic("demo", "correct horse"))
    assert providers.status_code == 200


def test_partial_basic_auth_configuration_fails_closed(monkeypatch):
    monkeypatch.setattr(
        main, "settings", replace(main.settings, basic_auth_user="demo", basic_auth_password="")
    )
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/providers").status_code == 401
