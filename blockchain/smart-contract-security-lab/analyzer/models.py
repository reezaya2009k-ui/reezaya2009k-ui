"""Data model for analyzer findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    file: str
    line: int
    column: int
    snippet: str
    message: str
    recommendation: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    category: str
    description: str
    recommendation: str

    def to_dict(self) -> dict:
        return asdict(self)
