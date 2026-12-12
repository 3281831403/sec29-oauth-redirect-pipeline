"""Question checking and hit assembly.

A question names one site, a floor on the risk and a take.  The check is
strict: exactly the three keys, a site matching the frozen lower-case dotted
name grammar, a floor inside the scale and a take inside the documented
window, with booleans rejected even though they are ints in Python.  A refused question is not a request: the pipeline never
calls :func:`run`, so it moves no counter, no budget unit and no cache state.

Assembly reads the site bucket already ordered loudest first.  The floor
cutoff is a precomputed prefix length, so the answer is the first ``take``
records of that prefix in the checklist order.  Every answer is handed out as
fresh dicts; the cache keeps its own canonical lists.
"""

from __future__ import annotations

import re

from . import Budget
from .ingest import FLOOR_MAX, TAKE_MAX

_SITE = re.compile(r"^[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+$")
_SPEC_KEYS = frozenset(("site", "min_risk", "take"))


def check(spec):
    """Return ``(ok, reason)`` for a question without touching any store."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if frozenset(spec.keys()) != _SPEC_KEYS:
        return False, "bad_keys"
    site = spec["site"]
    if not isinstance(site, str):
        return False, "bad_site"
    # The site grammar is the frozen lower-case dotted-name shape; the intake
    # folds redirect hosts, while questions in the contract already name the
    # folded bucket (the assembly still folds defensively).
    if _SITE.fullmatch(site) is None:
        return False, "bad_site"
    floor = spec["min_risk"]
    if isinstance(floor, bool) or not isinstance(floor, int):
        return False, "bad_min_risk"
    if not 0 <= floor <= FLOOR_MAX:
        return False, "bad_min_risk"
    take = spec["take"]
    if isinstance(take, bool) or not isinstance(take, int):
        return False, "bad_take"
    if not 1 <= take <= TAKE_MAX:
        return False, "bad_take"
    return True, ""


def _hit(record):
    return {"id": record["id"],
            "stamp": record["stamp"],
            "app": record["app"],
            "site": record["site"],
            "mode": record["mode"],
            "risk": record["risk"]}


def _copy_hits(hits):
    """Fresh list with fresh hit dicts; caller edits cannot reach the store."""
    return [dict(hit) for hit in hits]


def run(index, cache, spec, budget=None):
    """Assemble the hit list for an already checked question.

    Budget charges one unit per answered question plus one unit per hit
    assembled, which is the real item touch for the prefix slice.  Cache hits
    serve the resident canonical list and charge nothing: a repeated
    question costs only the lookup and returns identical entries.
    """
    budget = budget if budget is not None else Budget()
    site = spec["site"].lower()
    floor = spec["min_risk"]
    take = spec["take"]
    key = (site, floor, take)

    cached = cache.fetch(key)
    if cached is not None:
        return _copy_hits(cached)

    ordered = index["postings"].get(site)
    if not ordered:
        cache.store(key, [])
        budget.spend(1)
        return []

    prefix_len = index["cuts"][site][floor]
    width = min(take, prefix_len)
    by_id = index["records_by_id"]
    hits = [_hit(by_id[rid]) for rid in ordered[:width]]
    cache.store(key, hits)
    budget.spend(1 + len(hits))
    return _copy_hits(hits)
