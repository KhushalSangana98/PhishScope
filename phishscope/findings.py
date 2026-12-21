"""Shared Finding type so every module reports results the same way."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    category: str          # header, link, body, attachment, intel
    title: str
    detail: str
    points: int            # added to the risk score (can be negative)
    attack: str = ""       # MITRE ATT&CK technique id, if any
    evidence: str = ""     # the exact value that triggered it

    def level(self) -> str:
        if self.points >= 15:
            return "high"
        if self.points > 0:
            return "medium"
        return "info"


@dataclass
class Section:
    findings: list = field(default_factory=list)
    data: dict = field(default_factory=dict)

    def add(self, *args, **kwargs):
        self.findings.append(Finding(*args, **kwargs))
