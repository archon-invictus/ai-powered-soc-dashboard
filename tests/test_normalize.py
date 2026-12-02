"""Normalisation from source dialects into Event."""

import json

import pytest

from socdash.models import Severity
from socdash.normalize import NormalisationError, load_events, normalise, to_epoch


def test_generic_record_maps_all_fields():
    event = normalise(
        {
            "timestamp": 1700000000,
            "source": "edr",
            "type": "failed_login",
            "severity": "high",
            "signature": "Failed login for svc",
            "src_ip": "203.0.113.5",
            "dst_ip": "10.0.0.10",
            "host": "dc-01",
            "user": "svc",
        }
    )
    assert event.source == "edr"
    assert event.severity is Severity.HIGH
    assert event.src_ip == "203.0.113.5"
    assert event.host == "dc-01"


def test_technique_is_mapped_during_normalisation():
    event = normalise({"type": "port_scan", "severity": "medium"})
    assert event.technique == "T1046"
    assert event.tactic == "Discovery"


def test_suricata_eve_record_is_understood():
    event = normalise(
        {
            "timestamp": "2023-11-14T22:13:20+00:00",
            "event_type": "alert",
            "src_ip": "198.51.100.9",
            "dest_ip": "10.0.1.5",
            "alert": {
                "signature": "ET SCAN potential port sweep",
                "category": "Attempted Information Leak",
                "severity": 1,
            },
        }
    )
    assert event.source == "suricata"
    assert event.severity is Severity.HIGH
    assert event.dst_ip == "10.0.1.5"


def test_suricata_severity_mapping():
    def severity_for(level: int) -> Severity:
        return normalise(
            {"timestamp": 0, "event_type": "alert", "alert": {"severity": level}}
        ).severity

    assert severity_for(1) is Severity.HIGH
    assert severity_for(2) is Severity.MEDIUM
    assert severity_for(3) is Severity.LOW


def test_unknown_severity_defaults_to_medium():
    assert normalise({"severity": "banana"}).severity is Severity.MEDIUM


def test_iso_timestamp_is_converted():
    assert to_epoch("1970-01-01T00:01:00+00:00") == pytest.approx(60.0)


def test_epoch_passthrough():
    assert to_epoch(1700000000) == 1700000000.0
    assert to_epoch("1700000000") == 1700000000.0


def test_bad_timestamp_raises():
    with pytest.raises(NormalisationError):
        to_epoch("not-a-date")


def test_non_object_record_raises():
    with pytest.raises(NormalisationError):
        normalise(["not", "a", "dict"])


def test_load_events_from_json_array(tmp_path):
    path = tmp_path / "events.json"
    path.write_text(json.dumps([{"type": "port_scan", "severity": "low"}]))
    assert len(load_events(path)) == 1


def test_load_events_from_jsonl(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        "\n".join(json.dumps({"type": "port_scan", "severity": "low"}) for _ in range(3))
    )
    assert len(load_events(path)) == 3


def test_load_events_from_empty_file(tmp_path):
    path = tmp_path / "empty.json"
    path.write_text("")
    assert load_events(path) == []
