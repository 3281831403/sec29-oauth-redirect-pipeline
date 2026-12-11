"""Authorization redirect triage.

Stages pass plain dicts.  These shapes are the frozen contract:

    Record = {"id": int, "stamp": int, "app": str, "host": str, "site": str,
              "redirect": str, "mode": str, "scope": str, "risk": int}
    Hit    = {"id": int, "stamp": int, "app": str, "site": str, "mode": str,
              "risk": int}
    Spec   = {"site": str, "min_risk": int, "take": int}

``site`` is the registrable pair of labels the redirect host ends with; a
wildcard registration is filed under the bare host.  ``risk`` grows with the
flow the client asked for, the grants it wants, a wildcard host, a query
string, a non-default port and a path that climbs upward.

Every stage charges abstract units for the items it touches.  A caller may hand
in a :class:`Budget`; without one the stage charges a throw-away Budget, so
accounting never survives a call and two runs of the same batch read the same."""

from __future__ import annotations

__all__ = ["Budget", "__version__"]

__version__ = "1"


class Budget:
    """Accumulates abstract work units for the stages that touch items."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def spend(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def clear(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Budget(units=%d)" % self.units
