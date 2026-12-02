"""Dashboard metrics.

Two of these are easy to get subtly wrong, so they are defined explicitly:

* **MTTD** here is ingestion latency — time from the first event in an incident to
  the moment the incident was created. It is *not* true detection time, which
  would need the event's own detection timestamp from the source.
* **MTTR** is time from incident creation to the status change that closed it. An
  incident still open contributes nothing rather than counting as zero.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from socdash.attack import technique_by_id
from socdash.models import Severity, Status
from socdash.store import Store

__all__ = ["compute_metrics"]


def compute_metrics(store: Store) -> dict[str, Any]:
    incidents = store.list_incidents(limit=10_000)
    events = store.count_events()

    by_status = Counter(incident.status.value for incident in incidents)
    by_severity = Counter(incident.severity.label for incident in incidents)

    technique_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    for incident in incidents:
        technique_counts.update(incident.techniques)
        source_counts.update(incident.sources)

    open_incidents = [i for i in incidents if i.status is not Status.CLOSED]
    closed = [i for i in incidents if i.status is Status.CLOSED]

    mttd_values = [i.created_at - i.first_seen for i in incidents if i.first_seen]
    mttr_values = [i.updated_at - i.created_at for i in closed if i.updated_at > i.created_at]

    return {
        "events": events,
        "incidents": len(incidents),
        "open_incidents": len(open_incidents),
        "by_status": dict(by_status),
        "by_severity": {
            severity.label: by_severity.get(severity.label, 0) for severity in Severity
        },
        "critical_and_high": sum(
            1 for i in open_incidents if i.severity >= Severity.HIGH
        ),
        "open_risk": sum(i.risk for i in open_incidents),
        "mttd_seconds": _mean(mttd_values),
        "mttr_seconds": _mean(mttr_values),
        "top_techniques": _techniques(technique_counts),
        "top_sources": [
            {"source": name, "count": count} for name, count in source_counts.most_common(5)
        ],
    }


def _techniques(counts: Counter[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for technique_id, count in counts.most_common(6):
        technique = technique_by_id(technique_id)
        out.append(
            {
                "id": technique_id,
                "name": technique.name if technique else technique_id,
                "tactic": technique.tactic if technique else "",
                "count": count,
            }
        )
    return out


def _mean(values: list[float]) -> float:
    return round(sum(values) / len(values), 1) if values else 0.0
