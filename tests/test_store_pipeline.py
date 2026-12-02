"""Store, pipeline and metrics."""

from socdash.demo import demo_records, seed_store
from socdash.metrics import compute_metrics
from socdash.models import Event, Severity, Status
from socdash.normalize import normalise
from socdash.pipeline import ingest


def _event(ts: float = 1_700_000_000.0, **kwargs) -> Event:
    base = {
        "ts": ts,
        "source": "edr",
        "event_type": "failed_login",
        "severity": Severity.HIGH,
        "src_ip": "203.0.113.5",
        "technique": "T1110",
        "tactic": "Credential Access",
    }
    base.update(kwargs)
    return Event(**base)


# --- store -------------------------------------------------------------------


def test_store_starts_empty(store):
    assert store.count_events() == 0
    assert store.count_incidents() == 0


def test_add_event_assigns_id(store):
    assert store.add_event(_event()) == 1
    assert store.count_events() == 1


def test_events_listed_newest_first(store):
    store.add_event(_event(ts=1_700_000_000.0))
    store.add_event(_event(ts=1_700_000_500.0))
    events = store.list_events()
    assert events[0].ts > events[1].ts


def test_list_events_filters_by_severity(store):
    store.add_event(_event(severity=Severity.LOW))
    store.add_event(_event(severity=Severity.CRITICAL))
    assert len(store.list_events(min_severity=Severity.HIGH)) == 1


def test_incident_status_transitions(store):
    store.add_events([_event()])
    from socdash.correlate import correlate

    incident_id = store.add_incident(correlate(store.list_events())[0])

    assert store.set_status(incident_id, Status.TRIAGED, "analyst-1") is True
    incident = store.get_incident(incident_id)
    assert incident is not None
    assert incident.status is Status.TRIAGED
    assert incident.assignee == "analyst-1"


def test_set_status_on_missing_incident_returns_false(store):
    assert store.set_status(999, Status.CLOSED) is False


def test_get_missing_incident_returns_none(store):
    assert store.get_incident(404) is None


def test_list_incidents_filters_by_status(store):
    seed_store(store)
    incidents = store.list_incidents()
    assert incidents
    store.set_status(incidents[0].id, Status.CLOSED)
    assert len(store.list_incidents(status=Status.CLOSED)) == 1


def test_incidents_sorted_by_risk(store):
    seed_store(store)
    risks = [incident.risk for incident in store.list_incidents()]
    assert risks == sorted(risks, reverse=True)


# --- pipeline ----------------------------------------------------------------


def test_ingest_stores_events_and_incidents(store):
    result = ingest(store, [normalise(record) for record in demo_records()])
    assert result.events == len(demo_records())
    assert result.incidents > 0
    assert store.count_incidents() == result.incidents


def test_ingest_empty_is_a_noop(store):
    result = ingest(store, [])
    assert result.events == 0
    assert store.count_events() == 0


def test_ingest_links_events_to_incidents(store):
    result = ingest(store, [normalise(record) for record in demo_records()])
    incident = store.get_incident(result.incident_ids[0])
    assert incident is not None
    assert incident.event_count >= 1


# --- metrics -----------------------------------------------------------------


def test_metrics_on_empty_store(store):
    metrics = compute_metrics(store)
    assert metrics["events"] == 0
    assert metrics["incidents"] == 0
    assert metrics["mttr_seconds"] == 0.0


def test_metrics_counts_match_store(seeded):
    metrics = compute_metrics(seeded)
    assert metrics["events"] == seeded.count_events()
    assert metrics["incidents"] == seeded.count_incidents()
    assert sum(metrics["by_severity"].values()) == metrics["incidents"]


def test_open_incidents_decrease_when_closed(seeded):
    before = compute_metrics(seeded)["open_incidents"]
    incident = seeded.list_incidents()[0]
    seeded.set_status(incident.id, Status.CLOSED)
    assert compute_metrics(seeded)["open_incidents"] == before - 1


def test_techniques_are_ranked(seeded):
    techniques = compute_metrics(seeded)["top_techniques"]
    assert techniques
    counts = [technique["count"] for technique in techniques]
    assert counts == sorted(counts, reverse=True)


def test_mttd_is_positive_for_seeded_data(seeded):
    assert compute_metrics(seeded)["mttd_seconds"] > 0


def test_metrics_serialisable_as_json(seeded):
    import json

    json.dumps(compute_metrics(seeded))
