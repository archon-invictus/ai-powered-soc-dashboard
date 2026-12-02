"""Normalise alerts from different sources into one Event shape.

Every SOC inherits this problem: Suricata, Zeek, an EDR and a cloud trail all
describe the same incident in different dialects. Normalising at ingest means the
correlation, scoring and dashboard layers never need to know where an alert came
from.

Two adapters ship here — a generic JSON shape and Suricata ``eve.json`` — and
adding another is a function plus a shape check.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from socdash.attack import map_technique
from socdash.models import Event, Severity

__all__ = ["normalise", "normalise_many", "load_events", "NormalisationError"]

_SURICATA_SEVERITY = {1: Severity.HIGH, 2: Severity.MEDIUM, 3: Severity.LOW}


class NormalisationError(ValueError):
    """Raised when a record cannot be understood at all."""


def to_epoch(value: object) -> float:
    """Accept ISO-8601 strings or epoch numbers."""
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return 0.0
        try:
            return float(text)
        except ValueError:
            pass
        cleaned = text.replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(cleaned).timestamp()
        except ValueError as exc:
            raise NormalisationError(f"unparseable timestamp: {value!r}") from exc
    return 0.0


def normalise(record: dict[str, Any]) -> Event:
    """Convert one record from any supported source into an Event."""
    if not isinstance(record, dict):
        raise NormalisationError("record is not an object")

    if "alert" in record and "event_type" in record:
        return _from_suricata(record)
    return _from_generic(record)


def normalise_many(records: list[dict[str, Any]]) -> list[Event]:
    return [normalise(record) for record in records]


def load_events(path: str | Path) -> list[Event]:
    """Load events from a JSON array, or a JSON-lines file (Suricata style)."""
    text = Path(path).read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return []

    if text.startswith("["):
        payload = json.loads(text)
        return normalise_many(payload)

    events: list[Event] = []
    for line in text.splitlines():
        line = line.strip()
        if line:
            events.append(normalise(json.loads(line)))
    return events


def _from_generic(record: dict[str, Any]) -> Event:
    event_type = str(record.get("type") or record.get("event_type") or "unknown")
    signature = str(record.get("signature") or record.get("message") or "")
    technique = map_technique(event_type, signature)

    return Event(
        ts=to_epoch(record.get("timestamp") or record.get("ts") or 0),
        source=str(record.get("source") or "unknown"),
        event_type=event_type,
        severity=Severity.parse(record.get("severity", Severity.MEDIUM)),
        signature=signature,
        src_ip=str(record.get("src_ip") or record.get("source_ip") or ""),
        dst_ip=str(record.get("dst_ip") or record.get("dest_ip") or ""),
        user=str(record.get("user") or record.get("username") or ""),
        host=str(record.get("host") or record.get("hostname") or ""),
        technique=technique.id if technique else "",
        tactic=technique.tactic if technique else "",
        raw=record,
    )


def _from_suricata(record: dict[str, Any]) -> Event:
    alert = record.get("alert") or {}
    signature = str(alert.get("signature", ""))
    category = str(alert.get("category", ""))
    technique = map_technique(category, signature)

    return Event(
        ts=to_epoch(record.get("timestamp", 0)),
        source="suricata",
        event_type=category or "alert",
        severity=_SURICATA_SEVERITY.get(int(alert.get("severity", 3)), Severity.LOW),
        signature=signature,
        src_ip=str(record.get("src_ip", "")),
        dst_ip=str(record.get("dest_ip", "")),
        host=str(record.get("host", "")),
        technique=technique.id if technique else "",
        tactic=technique.tactic if technique else "",
        raw=record,
    )
