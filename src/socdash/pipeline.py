"""Ingest pipeline: normalise → score → correlate → store.

Kept separate from the server so the same path is used by the CLI, the HTTP API
and the tests. If the dashboard and the CLI could disagree about how events
become incidents, one of them would eventually be wrong.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from socdash.correlate import DEFAULT_WINDOW_SECONDS, correlate
from socdash.models import Event
from socdash.scoring import AnomalyModel
from socdash.store import Store

__all__ = ["IngestResult", "ingest"]


@dataclass
class IngestResult:
    events: int = 0
    incidents: int = 0
    incident_ids: list[int] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "events": self.events,
            "incidents": self.incidents,
            "incident_ids": self.incident_ids,
        }


def ingest(
    store: Store,
    events: list[Event],
    *,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
) -> IngestResult:
    """Store events, correlate them, and persist the resulting incidents."""
    if not events:
        return IngestResult()

    store.add_events(events)

    # The anomaly model is fitted per batch: "unusual compared to what just
    # arrived" is the only comparison available without historical baselining.
    model = AnomalyModel().fit(events)
    drafts = correlate(events, window_seconds=window_seconds, anomaly_model=model)

    ids = [store.add_incident(draft) for draft in drafts]
    return IngestResult(events=len(events), incidents=len(ids), incident_ids=ids)
