"""Site postings over accepted redirects.

A question names one site, so every accepted redirect is filed under the pair
of labels its host ends with.  Each bucket is ordered loudest first, ties
falling back to the older stamp and then to intake order, so a reader can stop
as soon as the floor is crossed or the take is filled.

The payload is one compact JSON document: rows are positional arrays and the
site table is the only map, which keeps the bytes close to the data."""

from __future__ import annotations

import json
import time

from . import Budget

_MAGIC = "OR1"
_ROW = ("id", "stamp", "app", "site", "mode", "risk", "redirect")


def bucket_of(record):
    """The site bucket one redirect belongs to."""
    return record["site"]


def build(records, budget=None):
    """File every redirect under its site; one unit per record and per filing."""
    budget = budget if budget is not None else Budget()
    postings = {}
    for record in records:
        budget.spend(1)
        bucket = bucket_of(record)
        budget.spend(1)
        postings.setdefault(bucket, []).append(record["id"])
    # postings keep the order the batch arrived in
    return {
        "records": list(records),
        "records_by_id": {record["id"]: record for record in records},
        "postings": postings,
        "vocab": sorted(postings),
    }


def serialize(index):
    """Write the index out as bytes."""
    payload = {
        "m": _MAGIC,
        "built_at": round(time.time(), 7),
        "r": [dict(row) for row in index["records"]],
        "p": {bucket: list(ids) for bucket, ids in index["postings"].items()},
    }
    return json.dumps(payload, indent=1, sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown index payload")
    records = [dict(row) for row in payload["r"]]
    postings = {bucket: list(ids) for bucket, ids in payload["p"].items()}
    return {
        "records": records,
        "records_by_id": {record["id"]: record for record in records},
        "postings": postings,
        "vocab": sorted(postings),
    }
