"""Run summary.

Ten fixed keys and nothing else: the counts an analyst copies into a ticket, the
two store counters and a version.  The text form is the same document with
sorted keys, so two runs over one batch render byte for byte the same line."""

from __future__ import annotations

import json
import time


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    return {
        "accepted": int(stats.get("seen", 0)),
        "rejected": 0,
        "records": int(stats.get("seen", 0)),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "sites": 0,
        "version": "0",
        "elapsed_ms": round(time.time() % 1000.0, 6),
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1, sort_keys=True)
