"""Risk scoring for alerts and incidents.

The score is deliberately **explainable**: every point comes from a named factor
that is shown in the UI, so an analyst can disagree with it. That is the opposite
of a black-box model, and it is the right choice for triage — a number you cannot
argue with is a number you will ignore.

The one non-obvious input is the anomaly factor, produced by a small Isolation
Forest over event shape. It contributes at most 10 of 100 points and is labelled,
so it nudges the ordering without ever deciding it.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field

from socdash.models import Event, Severity

__all__ = ["AnomalyModel", "Scored", "score_event", "FACTOR_WEIGHTS"]

# Maximum contribution of each factor. They sum to 100.
FACTOR_WEIGHTS = {
    "severity": 35,
    "tactic": 20,
    "asset": 15,
    "repetition": 15,
    "source": 10,
    "anomaly": 5,
}

_SEVERITY_POINTS = {
    Severity.INFO: 0.0,
    Severity.LOW: 0.25,
    Severity.MEDIUM: 0.55,
    Severity.HIGH: 0.85,
    Severity.CRITICAL: 1.0,
}

# Tactics ranked by how far along the kill chain they sit. Impact and
# Exfiltration are worse than Discovery, so they weigh more.
_TACTIC_POINTS = {
    "impact": 1.0,
    "exfiltration": 1.0,
    "command and control": 0.9,
    "lateral movement": 0.85,
    "privilege escalation": 0.8,
    "credential access": 0.75,
    "initial access": 0.7,
    "defense evasion": 0.6,
    "execution": 0.6,
    "persistence": 0.55,
    "discovery": 0.3,
}

_CRITICAL_ASSET_MARKERS = ("dc", "db", "prod", "sql", "admin", "vpn", "jump", "core")
_SOURCE_POINTS = {
    "suricata": 0.8,
    "edr": 0.9,
    "zeek": 0.75,
    "cloudtrail": 0.85,
    "manual": 0.5,
}


@dataclass
class Scored:
    """A risk score plus the reasons behind it."""

    score: int
    factors: list[str] = field(default_factory=list)

    def explain(self) -> str:
        return "; ".join(self.factors)


def score_event(
    event: Event,
    *,
    similar_count: int = 0,
    anomaly: float = 0.0,
) -> Scored:
    """Score one event from 0-100 and explain every point."""
    total = 0.0
    factors: list[str] = []

    severity_points = FACTOR_WEIGHTS["severity"] * _SEVERITY_POINTS.get(event.severity, 0.55)
    total += severity_points
    factors.append(f"severity {event.severity.label} +{severity_points:.0f}")

    tactic_points = FACTOR_WEIGHTS["tactic"] * _TACTIC_POINTS.get(event.tactic.lower(), 0.35)
    total += tactic_points
    label = event.tactic or "unmapped tactic"
    factors.append(f"tactic {label} +{tactic_points:.0f}")

    asset_points = FACTOR_WEIGHTS["asset"] * _asset_criticality(event.host)
    total += asset_points
    if asset_points:
        factors.append(f"critical asset {event.host} +{asset_points:.0f}")

    repetition_points = FACTOR_WEIGHTS["repetition"] * min(similar_count / 10.0, 1.0)
    total += repetition_points
    if repetition_points:
        factors.append(f"{similar_count} similar events +{repetition_points:.0f}")

    source_points = FACTOR_WEIGHTS["source"] * _SOURCE_POINTS.get(event.source.lower(), 0.4)
    total += source_points
    factors.append(f"source {event.source} +{source_points:.0f}")

    anomaly_points = FACTOR_WEIGHTS["anomaly"] * max(0.0, min(anomaly, 1.0))
    total += anomaly_points
    if anomaly_points >= 1:
        factors.append(f"unusual event shape +{anomaly_points:.0f}")

    return Scored(score=int(round(min(total, 100.0))), factors=factors)


def _asset_criticality(host: str) -> float:
    if not host:
        return 0.0
    lowered = host.lower()
    return 1.0 if any(marker in lowered for marker in _CRITICAL_ASSET_MARKERS) else 0.25


class AnomalyModel:
    """Small Isolation Forest over event shape.

    Features describe *when* and *what kind* of event this is, not how bad it is —
    severity is already a factor. The model answers "is this event unlike the
    others in this batch", which is a weak signal that earns a weak weight.
    """

    FEATURES = 5

    def __init__(self, n_trees: int = 60, sample_size: int = 128, seed: int = 42) -> None:
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.seed = seed
        self._trees: list = []
        self._normaliser = 1.0
        self._fitted = False

    def fit(self, events: list[Event]) -> AnomalyModel:
        if not events:
            return self
        vectors = [self.vector(event) for event in events]
        count = len(vectors)
        effective = min(self.sample_size, count)
        height_limit = max(1, math.ceil(math.log2(effective))) if effective > 1 else 1
        rng = random.Random(self.seed)

        self._trees = [
            self._build(
                vectors,
                rng.sample(range(count), effective) if count > effective else list(range(count)),
                0,
                height_limit,
                rng,
            )
            for _ in range(self.n_trees)
        ]
        self._normaliser = _average_path_length(effective) or 1.0
        self._fitted = True
        return self

    @staticmethod
    def vector(event: Event) -> list[float]:
        hour = (event.ts % 86400) / 3600.0
        return [
            math.sin(2 * math.pi * hour / 24.0),
            math.cos(2 * math.pi * hour / 24.0),
            float(event.severity),
            1.0 if event.dst_ip else 0.0,
            1.0 if event.technique else 0.0,
        ]

    def score(self, event: Event) -> float:
        if not self._fitted:
            return 0.0
        point = self.vector(event)
        depth = sum(self._depth(tree, point) for tree in self._trees) / len(self._trees)
        return 2.0 ** (-depth / self._normaliser)

    def _build(self, data, indices, depth, height_limit, rng):  # noqa: ANN001
        if depth >= height_limit or len(indices) <= 1:
            return (None, 0.0, None, None, len(indices))

        dimensions = len(data[0])
        splittable = [
            feature
            for feature in range(dimensions)
            if max(data[i][feature] for i in indices) > min(data[i][feature] for i in indices)
        ]
        if not splittable:
            return (None, 0.0, None, None, len(indices))

        feature = rng.choice(splittable)
        low = min(data[i][feature] for i in indices)
        high = max(data[i][feature] for i in indices)
        threshold = rng.uniform(low, high)

        left = [i for i in indices if data[i][feature] < threshold]
        right = [i for i in indices if data[i][feature] >= threshold]
        if not left or not right:
            return (None, 0.0, None, None, len(indices))

        return (
            feature,
            threshold,
            self._build(data, left, depth + 1, height_limit, rng),
            self._build(data, right, depth + 1, height_limit, rng),
            len(indices),
        )

    def _depth(self, node, point, depth: int = 0) -> float:  # noqa: ANN001
        feature, threshold, left, right, size = node
        if feature is None:
            return depth + _average_path_length(size)
        branch = left if point[feature] < threshold else right
        return self._depth(branch, point, depth + 1)


def _average_path_length(n: int) -> float:
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - (2.0 * (n - 1) / n)
