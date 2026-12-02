"""Correlation: turn a stream of alerts into a small number of incidents.

The problem a SOC actually has is not "no alerts", it is 4,000 alerts that are 40
things. Correlation groups events that share an actor and a technique, and splits
them when the activity goes quiet for longer than the window — so a brute-force
campaign last night and the same source reappearing today are two incidents, not
one that never closes.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from socdash.attack import technique_by_id
from socdash.models import Event, Severity
from socdash.scoring import AnomalyModel, score_event

__all__ = ["IncidentDraft", "correlate", "DEFAULT_WINDOW_SECONDS"]

DEFAULT_WINDOW_SECONDS = 3600.0


@dataclass
class IncidentDraft:
    key: str
    title: str
    severity: Severity
    risk: int
    event_ids: list[int] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    first_seen: float = 0.0
    last_seen: float = 0.0
    factors: list[str] = field(default_factory=list)


def correlate(
    events: list[Event],
    *,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    anomaly_model: AnomalyModel | None = None,
) -> list[IncidentDraft]:
    """Group events into incident drafts."""
    if not events:
        return []

    grouped: dict[tuple, list[Event]] = {}
    for event in events:
        grouped.setdefault(event.key(), []).append(event)

    drafts: list[IncidentDraft] = []
    for key, group in grouped.items():
        group.sort(key=lambda item: item.ts)
        for cluster in _split_by_gap(group, window_seconds):
            drafts.append(_draft(key, cluster, anomaly_model))

    drafts.sort(key=lambda draft: (-draft.risk, draft.first_seen))
    return drafts


def _split_by_gap(events: list[Event], window_seconds: float) -> list[list[Event]]:
    clusters: list[list[Event]] = [[events[0]]]
    for event in events[1:]:
        if event.ts - clusters[-1][-1].ts > window_seconds:
            clusters.append([event])
        else:
            clusters[-1].append(event)
    return clusters


def _draft(
    key: tuple, cluster: list[Event], anomaly_model: AnomalyModel | None
) -> IncidentDraft:
    similar = len(cluster) - 1
    best_score = 0
    best_factors: list[str] = []

    for event in cluster:
        anomaly = anomaly_model.score(event) if anomaly_model else 0.0
        scored = score_event(event, similar_count=similar, anomaly=anomaly)
        if scored.score >= best_score:
            best_score = scored.score
            best_factors = scored.factors

    severity = max(event.severity for event in cluster)
    techniques = sorted({event.technique for event in cluster if event.technique})
    sources = sorted({event.source for event in cluster})

    return IncidentDraft(
        key="|".join(key),
        title=_title(cluster, techniques),
        severity=severity,
        risk=best_score,
        event_ids=[event.id for event in cluster if event.id is not None],
        techniques=techniques,
        sources=sources,
        first_seen=cluster[0].ts,
        last_seen=cluster[-1].ts,
        factors=best_factors,
    )


def _title(cluster: list[Event], techniques: list[str]) -> str:
    if techniques:
        technique = technique_by_id(techniques[0])
        if technique is not None:
            count = len(cluster)
            suffix = f" ({count} events)" if count > 1 else ""
            return f"{technique.tactic}: {technique.name}{suffix}"

    signature = next((event.signature for event in cluster if event.signature), "")
    if signature:
        return signature[:120]

    return f"{cluster[0].event_type} from {cluster[0].src_ip or cluster[0].host or 'unknown'}"
