"""Core data model for the SOC dashboard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any

__all__ = ["Event", "Incident", "Severity", "Status", "Technique"]


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name

    @classmethod
    def parse(cls, value: object) -> Severity:
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return cls(max(0, min(4, value)))
        text = str(value).strip().upper()
        try:
            return cls[text]
        except KeyError:
            return cls.MEDIUM


class Status(StrEnum):
    NEW = "new"
    TRIAGED = "triaged"
    CLOSED = "closed"

    @classmethod
    def parse(cls, value: object) -> Status:
        text = str(value).strip().lower()
        for status in cls:
            if status.value == text:
                return status
        return cls.NEW


@dataclass(frozen=True)
class Technique:
    """A MITRE ATT&CK technique."""

    id: str
    name: str
    tactic: str


@dataclass
class Event:
    """One normalised alert from any source."""

    ts: float
    source: str
    event_type: str
    severity: Severity
    signature: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    user: str = ""
    host: str = ""
    technique: str = ""
    tactic: str = ""
    raw: dict[str, Any] = field(default_factory=dict)
    id: int | None = None

    def key(self) -> tuple[str, str, str]:
        """Identity used for correlation: source, actor, technique."""
        actor = self.src_ip or self.user or self.host or "-"
        return (self.source, actor, self.technique or self.event_type)


@dataclass
class Incident:
    """A group of related events requiring one triage decision."""

    id: int | None
    key: str
    title: str
    severity: Severity
    risk: int
    status: Status = Status.NEW
    assignee: str = ""
    created_at: float = 0.0
    updated_at: float = 0.0
    event_count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    techniques: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    factors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "key": self.key,
            "title": self.title,
            "severity": self.severity.label,
            "risk": self.risk,
            "status": self.status.value,
            "assignee": self.assignee,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "event_count": self.event_count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "techniques": self.techniques,
            "sources": self.sources,
            "factors": self.factors,
        }
