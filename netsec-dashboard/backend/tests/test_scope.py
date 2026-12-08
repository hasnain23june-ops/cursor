import pytest

from app.adapters.nessus_tool import extract_nessus_targets
from app.scope import ScopeError, ScopeItem, assert_in_scope
from tests.conftest import login


def test_ip_membership_hostname_and_prefix_rules():
    lab = [
        ScopeItem("cidr", "10.10.10.0/24"),
        ScopeItem("host", "192.168.56.10"),
        ScopeItem("hostname", "lab.invalid"),
    ]
    assert_in_scope(["10.10.10.5"], lab, resolve=False)
    assert_in_scope(["10.10.10.0/28"], lab, resolve=False)
    assert_in_scope(["192.168.56.10"], lab, resolve=False)
    with pytest.raises(ScopeError, match="8.8.8.8"):
        assert_in_scope(["10.10.10.5", "8.8.8.8"], lab, resolve=False)
    with pytest.raises(ScopeError, match="10.10.0.0/16"):
        assert_in_scope(["10.10.0.0/16"], lab, resolve=False)
    with pytest.raises(ScopeError, match="192.168.56.11"):
        assert_in_scope(["192.168.56.11"], lab, resolve=False)
    with pytest.raises(ScopeError, match="other.invalid"):
        assert_in_scope(["other.invalid"], lab, resolve=False)
    with pytest.raises(ValueError):
        assert_in_scope(["10.10.10.5;id"], lab, resolve=False)
    with pytest.raises(ValueError):
        assert_in_scope(["-oX"], lab, resolve=False)


def test_listed_hostname_is_refused_when_dns_leaves_scope():
    items = [ScopeItem("hostname", "lab.invalid"), ScopeItem("cidr", "10.10.10.0/24")]
    with pytest.raises(ScopeError):
        assert_in_scope(["lab.invalid"], items, resolver=lambda _name: ["8.8.8.8"])
    assert_in_scope(["lab.invalid"], items, resolver=lambda _name: ["10.10.10.5"])
    with pytest.raises(ScopeError):
        assert_in_scope(["unlisted.invalid"], items, resolver=lambda _name: ["10.10.10.5"])


def test_empty_scope_refuses_work():
    with pytest.raises(ScopeError, match="No authorized scope"):
        assert_in_scope(["10.10.10.5"], [], resolve=False)


def test_nessus_target_extraction_reads_known_fields():
    payload = {
        "info": {"name": "Lab", "status": "completed", "targets": "10.10.10.5, 10.10.10.12"},
        "settings": {"basic": {"inputs": [{"id": "text_targets", "default": "10.10.10.5"}]}},
    }
    assert extract_nessus_targets(payload) == ["10.10.10.5", "10.10.10.12"]
    assert extract_nessus_targets({"info": {"status": "completed", "name": "not a target"}}) == []


def test_api_rejects_target_outside_the_saved_scope(client):
    login(client)
    created = client.post("/api/scope", json={"kind": "cidr", "value": "10.10.10.0/24", "label": "lab"})
    assert created.status_code == 201, created.text

    refused = client.post(
        "/api/jobs",
        json={"tool": "nmap", "action": "discover", "mode": "demo", "params": {"targets": "8.8.8.8"}},
    )
    assert refused.status_code == 403, refused.text
    body = refused.json()["detail"]
    assert "8.8.8.8" in body["message"]
    job = client.get(f"/api/jobs/{body['job_id']}")
    assert job.status_code == 200
    detail = job.json()
    assert detail["status"] == "refused"
    assert detail["raw_output"] == ""
    assert detail["demo"] is False
    assert detail["findings"] == []

    mixed = client.post(
        "/api/jobs",
        json={
            "tool": "nmap",
            "action": "discover",
            "mode": "demo",
            "params": {"targets": "10.10.10.5 8.8.8.8"},
        },
    )
    assert mixed.status_code == 403

    audit = client.get("/api/audit")
    assert audit.status_code == 200
    assert any(event["action"] == "job.refused" and "8.8.8.8" in event["target"] for event in audit.json()["events"])


def test_api_runs_an_in_scope_demo_and_rejects_malformed_targets(client):
    login(client)
    assert client.post("/api/scope", json={"kind": "cidr", "value": "10.10.10.0/24", "label": "lab"}).status_code == 201
    allowed = client.post(
        "/api/jobs",
        json={"tool": "nmap", "action": "discover", "mode": "demo", "params": {"targets": "10.10.10.5"}},
    )
    assert allowed.status_code == 201, allowed.text
    payload = allowed.json()
    assert payload["status"] == "succeeded"
    assert payload["demo"] is True
    assert any(item["target"] == "10.10.10.5" for item in payload["findings"])

    subnet = client.post(
        "/api/jobs",
        json={"tool": "nmap", "action": "discover", "mode": "demo", "params": {"targets": "10.10.10.0/28"}},
    )
    assert subnet.status_code == 201, subnet.text

    injected = client.post(
        "/api/jobs",
        json={"tool": "nmap", "action": "discover", "mode": "demo", "params": {"targets": "10.10.10.5;id"}},
    )
    assert injected.status_code == 400
    jobs = client.get("/api/jobs").json()["jobs"]
    assert all(job["status"] != "refused" or "8.8.8.8" in job["error"] for job in jobs)
    assert not any(";id" in (job.get("summary") or "") for job in jobs)

    broad = client.post("/api/scope", json={"kind": "cidr", "value": "0.0.0.0/0", "label": "world"})
    assert broad.status_code == 400

    anonymous = client.get("/api/jobs")
    # The logged-in client still has a cookie. A fresh rejection is covered below.


def test_jobs_require_a_session(client):
    response = client.post(
        "/api/jobs",
        json={"tool": "nmap", "action": "discover", "mode": "demo", "params": {"targets": "10.10.10.5"}},
    )
    assert response.status_code == 401
