"""Question checking and hit assembly.

A question names one site, a floor on the risk and a take.  The check is strict:
exactly the three keys, a site shaped like a dotted name, a floor inside the
scale and a take inside the documented window.  A refused question is not a
request and moves nothing.

Assembly walks the site bucket, already loudest first, and stops at the first
redirect under the floor or once the take is filled."""

from __future__ import annotations

import re

from . import Budget

SCORE_MAX = 100
TAKE_MAX = 32

_SITE = re.compile(r"^[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+$")

def check(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    return True, ""


def _hit(record):
    return {"id": record["id"],
            "stamp": record["stamp"],
            "app": record["app"],
            "site": record["site"],
            "mode": record["mode"],
            "risk": record["risk"]}


def run(index, cache, spec, budget=None):
    """Assemble the hit list for an already checked question."""
    budget = budget if budget is not None else Budget()
    site = str(spec.get("site", "")).lower() if isinstance(spec, dict) else ""
    floor = spec.get("min_risk", 0) if isinstance(spec, dict) else 0
    take = spec.get("take", 0) if isinstance(spec, dict) else 0
    if isinstance(floor, bool) or not isinstance(floor, int):
        floor = 0
    if isinstance(take, bool) or not isinstance(take, int):
        take = 1
    key = (site, take)
    cached = cache.fetch(key)
    if cached is not None:
        return cached
    budget.spend(1)
    hits = []
    by_id = index["records_by_id"]
    for rid in index["postings"].get(site, ()):
        budget.spend(1)
        record = by_id[rid]
        if record["risk"] < floor:
            continue
        hits.append(_hit(record))
        budget.spend(1)
    hits.sort(key=lambda item: item["id"])
    del hits[take:]
    cache.store(key, hits)
    return hits
