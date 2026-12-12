"""End to end wiring for one redirect review.

``build`` turns a batch of raw lines into the state every later call works
against; ``search`` answers one question; ``summarize`` and ``text`` expose
the run summary.  A refused question never reaches the query stage, so it
cannot move a counter, spend a budget unit or warm the store.  The cache
capacity handed to ``build`` is a hard tier (including ``0``).
"""

from __future__ import annotations

from . import Budget
from .cache import Cache
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 8


def build(lines, capacity=DEFAULT_CAPACITY, budget=None):
    """Build the state for a batch of raw lines."""
    budget = Budget() if budget is None else budget
    records, reasons = ingest_mod.parse(lines, budget)
    index_obj = index_mod.build(records, budget)
    rejected = sum(reasons.values())
    return {
        "capacity": max(0, int(capacity)),
        "records": records,
        "index": index_obj,
        "cache": Cache(capacity),
        "budget": Budget(),
        "stats": {
            "seen": len(records) + rejected,
            "accepted": len(records),
            "rejected": rejected,
            "reject_reasons": reasons,
            "requests": 0,
            "hits": 0,
        },
    }


def search(state, spec):
    """Answer one question; ``{"ok": bool, "reason": str, "hits": [...]}``.

    Invalid questions are rejected at the door: no query work, no request or
    hit tally, no budget spend and no cache counter movement.
    """
    ok, reason = query_mod.check(spec)
    if not ok:
        return {"ok": False, "reason": reason, "hits": []}
    budget = state.get("budget")
    if budget is None:
        budget = Budget()
    hits = query_mod.run(state["index"], state["cache"], spec, budget)
    stats = state.get("stats")
    if stats is None:
        stats = {"requests": 0, "hits": 0}
        state["stats"] = stats
    stats["requests"] += 1
    stats["hits"] += len(hits)
    return {"ok": True, "reason": "", "hits": hits}


def summarize(state):
    """Return the run summary for a state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered run summary for a state."""
    return report_mod.render(report_mod.build(state))
