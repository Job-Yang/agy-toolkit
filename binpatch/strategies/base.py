"""Strategy contract.

A strategy answers one question: "given this image and these parameters, which
exact instructions must change, and why is that provably correct?"

It never writes. Applying bytes is the framework's job, so every strategy gets
the same safety checks for free.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..macho import MachO


class StrategyError(ValueError):
    """Raised when the expected instruction shape is not found."""


@dataclass
class Site:
    offset: int
    original: int
    patched: int
    note: str = ""


@dataclass
class Finding:
    strategy: str
    status: str  # "needs_patch" | "already_applied"
    sites: list[Site] = field(default_factory=list)
    proof: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)

    @property
    def changed_bytes(self) -> int:
        return 4 * sum(1 for s in self.sites if s.original != s.patched)


class Strategy:
    name = "base"

    def inspect(self, macho: MachO, params: dict) -> Finding:  # pragma: no cover
        raise NotImplementedError
