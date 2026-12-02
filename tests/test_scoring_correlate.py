"""ATT&CK mapping, scoring, and correlation."""

import pytest

from socdash.attack import map_technique, technique_by_id
from socdash.correlate import correlate
from socdash.models import Event, Severity
from socdash.scoring import AnomalyModel, score_event


def _event(**kwargs) -> Event:
    base = {
        "ts": 1_700_000_000.0,
        "source": "edr",
        "event_type": "failed_login",
        "severity": Severity.HIGH,
        "src_ip": "203.0.113.5",
        "host": "dc-01",
        "technique": "T1110",
        "tactic": "Credential Access",
        "id": 1,
    }
    base.update(kwargs)
    return Event(**base)


# --- ATT&CK ------------------------------------------------------------------


def test_brute_force_maps_to_credential_access():
    technique = map_technique("failed_login", "Failed login for svc")
    assert technique is not None
    assert technique.id == "T1110"
    assert technique.tactic == "Credential Access"


def test_dns_tunnel_takes_priority_over_generic_c2():
    technique = map_technique("dns_tunnel", "high entropy labels")
    assert technique is not None
    assert technique.id == "T1071.004"


def test_unmapped_alert_returns_none():
    assert map_technique("policy_violation", "blocked category") is None


def test_technique_lookup_by_id():
    assert technique_by_id("T1046").name == "Network Service Discovery"
    assert technique_by_id("T9999") is None


# --- scoring -----------------------------------------------------------------


def test_score_is_bounded():
    scored = score_event(_event(), similar_count=50, anomaly=1.0)
    assert 0 <= scored.score <= 100


def test_critical_outranks_low():
    critical = score_event(_event(severity=Severity.CRITICAL, tactic="Impact")).score
    low = score_event(_event(severity=Severity.LOW, tactic="Discovery")).score
    assert critical > low


def test_critical_asset_raises_score():
    on_dc = score_event(_event(host="dc-01")).score
    on_workstation = score_event(_event(host="ws-3001")).score
    assert on_dc > on_workstation


def test_repetition_raises_score():
    once = score_event(_event(), similar_count=0).score
    repeated = score_event(_event(), similar_count=10).score
    assert repeated > once


def test_every_point_is_explained():
    scored = score_event(_event(host="dc-01"), similar_count=11, anomaly=0.9)
    assert scored.factors
    assert any("severity" in factor for factor in scored.factors)
    assert any("tactic" in factor for factor in scored.factors)


def test_anomaly_contributes_only_a_little():
    without = score_event(_event(), anomaly=0.0).score
    with_anomaly = score_event(_event(), anomaly=1.0).score
    assert 0 <= with_anomaly - without <= 5


def test_anomaly_model_needs_fitting():
    model = AnomalyModel()
    assert model.score(_event()) == 0.0


def test_anomaly_model_scores_within_range():
    events = [_event(ts=1_700_000_000.0 + index * 60) for index in range(40)]
    model = AnomalyModel().fit(events)
    score = model.score(events[0])
    assert 0.0 < score < 1.0


def test_anomaly_model_handles_empty_fit():
    assert AnomalyModel().fit([]).score(_event()) == 0.0


# --- correlation -------------------------------------------------------------


def test_same_actor_and_technique_forms_one_incident():
    events = [_event(ts=1_700_000_000.0 + index * 60, id=index + 1) for index in range(5)]
    drafts = correlate(events)
    assert len(drafts) == 1
    assert drafts[0].event_ids == [1, 2, 3, 4, 5]


def test_gap_beyond_window_splits_incidents():
    events = [
        _event(ts=1_700_000_000.0, id=1),
        _event(ts=1_700_000_060.0, id=2),
        _event(ts=1_700_009_000.0, id=3),
    ]
    drafts = correlate(events, window_seconds=3600)
    assert len(drafts) == 2


def test_different_actors_are_separate_incidents():
    events = [_event(src_ip="203.0.113.5", id=1), _event(src_ip="198.51.100.9", id=2)]
    assert len(correlate(events)) == 2


def test_incident_title_uses_tactic_and_technique():
    drafts = correlate([_event()])
    assert "Credential Access" in drafts[0].title
    assert "Brute Force" in drafts[0].title


def test_event_count_appears_in_title_when_multiple():
    events = [_event(ts=1_700_000_000.0 + index, id=index + 1) for index in range(3)]
    assert "(3 events)" in correlate(events)[0].title


def test_drafts_sorted_by_risk_descending():
    events = [
        _event(severity=Severity.LOW, tactic="Discovery", src_ip="10.0.0.1", id=1),
        _event(severity=Severity.CRITICAL, tactic="Impact", src_ip="10.0.0.2", id=2),
    ]
    drafts = correlate(events)
    assert drafts[0].risk >= drafts[1].risk


def test_empty_input_returns_no_drafts():
    assert correlate([]) == []


@pytest.mark.parametrize("severity", list(Severity))
def test_every_severity_correlates(severity):
    assert len(correlate([_event(severity=severity)])) == 1
