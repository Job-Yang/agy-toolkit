"""Strategy registry.

Adding a strategy is the intended extension point: implement ``inspect`` and
register it here. The framework's safety checks apply to every strategy.
"""

from .base import Finding, Site, Strategy, StrategyError
from .branch_flip import BranchFlip
from .call_site_check import CallSiteCheck

REGISTRY: dict[str, Strategy] = {
    BranchFlip.name: BranchFlip(),
    CallSiteCheck.name: CallSiteCheck(),
}


def get(name: str) -> Strategy:
    try:
        return REGISTRY[name]
    except KeyError:
        raise StrategyError(
            f"unknown strategy {name!r}; available: {', '.join(sorted(REGISTRY))}"
        ) from None


__all__ = ["Finding", "Site", "Strategy", "StrategyError", "REGISTRY", "get"]
