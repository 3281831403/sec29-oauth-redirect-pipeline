"""Run summary.

Ten fixed keys and nothing else: the counts an analyst copies into a ticket,
the per-reason refusal tally, the two store counters and a version.  The text
form is the same document with sorted keys and no wall-clock field, so two
runs over one batch render byte for byte the same line and a refused question
leaves every counter untouched.
"""

from __future__ import annotations

import json

from . import __version__

REPORT_KEYS = (
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "sites",
    "requests",
    "hits",
    "cache_hits",
    "cache_misses",
    "version",
)


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    cache_stats = state["cache"].stats()
    reasons = stats.get("reject_reasons", {})
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": {code: int(reasons.get(code, 0))
                           for code in (
                               "bad_fields", "bad_stamp", "bad_app",
                               "bad_redirect", "bad_scope", "bad_mode")},
        "records": int(stats.get("accepted", 0)),
        "sites": len(state["index"].get("vocab", ())),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": int(cache_stats["hits"]),
        "cache_misses": int(cache_stats["misses"]),
        "version": __version__,
    }


def render(report):
    """Render a summary as deterministic text."""
    return json.dumps(report, indent=1, sort_keys=True, ensure_ascii=False)
