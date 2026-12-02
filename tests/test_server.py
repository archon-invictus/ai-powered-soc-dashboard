"""HTTP API and the dashboard page."""

import json
import urllib.error
import urllib.request

import pytest


def _get(url: str):
    with urllib.request.urlopen(url, timeout=10) as response:
        return response.status, response.read().decode(), response.headers


def _post(url: str, payload):
    data = json.dumps(payload).encode()
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode())


def test_dashboard_page_is_served(server):
    status, body, headers = _get(server + "/")
    assert status == 200
    assert "text/html" in headers["Content-Type"]
    assert "SOC Dashboard" in body


def test_health_endpoint(server):
    status, body, _ = _get(server + "/api/health")
    assert status == 200
    assert json.loads(body)["status"] == "ok"


def test_incidents_endpoint_returns_list(server):
    _, body, _ = _get(server + "/api/incidents")
    incidents = json.loads(body)
    assert isinstance(incidents, list)
    assert incidents
    assert {"id", "title", "risk", "severity", "status"} <= set(incidents[0])


def test_incidents_respect_limit(server):
    _, body, _ = _get(server + "/api/incidents?limit=2")
    assert len(json.loads(body)) <= 2


def test_events_endpoint(server):
    _, body, _ = _get(server + "/api/events?limit=5")
    events = json.loads(body)
    assert len(events) <= 5
    assert "technique" in events[0]


def test_metrics_endpoint(server):
    _, body, _ = _get(server + "/api/metrics")
    metrics = json.loads(body)
    assert metrics["events"] > 0
    assert "by_severity" in metrics


def test_unknown_route_returns_404(server):
    with pytest.raises(urllib.error.HTTPError) as excinfo:
        _get(server + "/nope")
    assert excinfo.value.code == 404


def test_ingest_creates_incidents(server):
    payload = [
        {
            "timestamp": 1_700_000_000,
            "source": "edr",
            "type": "failed_login",
            "severity": "high",
            "src_ip": "198.51.100.77",
            "host": "dc-01",
        }
    ]
    status, result = _post(server + "/api/ingest", payload)
    assert status == 201
    assert result["events"] == 1
    assert result["incidents"] >= 1


def test_ingest_accepts_wrapped_payload(server):
    payload = {"events": [{"type": "port_scan", "severity": "medium", "src_ip": "10.9.9.9"}]}
    status, result = _post(server + "/api/ingest", payload)
    assert status == 201
    assert result["events"] == 1


def test_ingest_rejects_empty_body(server):
    status, result = _post(server + "/api/ingest", {})
    assert status == 400
    assert "error" in result


def test_status_update_persists(server):
    _, body, _ = _get(server + "/api/incidents")
    incident_id = json.loads(body)[0]["id"]

    status, updated = _post(server + f"/api/incidents/{incident_id}/status", {"status": "triaged"})
    assert status == 200
    assert updated["status"] == "triaged"

    _, body, _ = _get(server + "/api/incidents")
    match = next(item for item in json.loads(body) if item["id"] == incident_id)
    assert match["status"] == "triaged"


def test_status_update_on_missing_incident(server):
    status, result = _post(server + "/api/incidents/99999/status", {"status": "closed"})
    assert status == 404


def test_unknown_status_defaults_to_new(server):
    _, body, _ = _get(server + "/api/incidents")
    incident_id = json.loads(body)[0]["id"]
    status, updated = _post(server + f"/api/incidents/{incident_id}/status", {"status": "banana"})
    assert status == 200
    assert updated["status"] == "new"
