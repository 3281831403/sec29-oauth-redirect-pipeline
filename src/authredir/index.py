"""Site postings over accepted redirects.

A question names one site, so every accepted redirect is filed under the pair
of labels its host ends with.  Each bucket is ordered loudest first
(``-risk``, then older stamp, then intake id), exactly the checklist order, so
the qualifying records for any floor form a prefix.  ``cuts[site][floor]`` is
the length of that prefix for every integer floor 0..100, which turns a
question into a prefix slice plus at most ``take`` hit copies.

The ledger payload is one compact deterministic JSON document: rows are
positional arrays in the frozen ``_ROW`` column order and the site table is
the only map.  There is no timestamp and no indentation, so two builds of the
same batch produce byte-identical ledgers and a rebuilt index re-serialises
to the same bytes.
"""

from __future__ import annotations

import json

from . import Budget
from .ingest import FLOOR_MAX

_MAGIC = "OR1"
_LEDGER_VERSION = 1
_ROW = ("id", "stamp", "app", "site", "mode", "risk", "redirect")
_FLOORS = range(FLOOR_MAX + 1)


def bucket_of(record):
    """The site bucket one redirect belongs to."""
    return record["site"]


def _rank_key(record):
    return (-record["risk"], record["stamp"], record["id"])


def _make_cuts(records_by_id, ranked):
    """``cuts[site][f]`` = number of ranked records with risk >= f."""
    cuts = {}
    for site, ids in ranked.items():
        freq = [0] * (FLOOR_MAX + 1)
        for rid in ids:
            freq[records_by_id[rid]["risk"]] += 1
        ge = 0
        table = [0] * (FLOOR_MAX + 1)
        for floor in range(FLOOR_MAX, -1, -1):
            ge += freq[floor]
            table[floor] = ge
        cuts[site] = table
    return cuts


def assemble(records, postings=None, budget=None):
    """Build the queryable index from records (and optional filing order).

    When ``postings`` is omitted every record is filed under its site in
    intake order and the buckets are then ranked in place.  When ``postings``
    is supplied (ledger rebuild) its id lists are already the canonical
    ranked order and are kept as-is.
    """
    budget = budget if budget is not None else Budget()
    records_by_id = {record["id"]: record for record in records}
    if postings is None:
        postings = {}
        for record in records:
            budget.spend(1)  # touch the record while filing it
            budget.spend(1)  # file it under its site bucket
            postings.setdefault(bucket_of(record), []).append(record["id"])
        for ids in postings.values():
            ids.sort(key=lambda rid: _rank_key(records_by_id[rid]))
    ranked = postings
    cuts = _make_cuts(records_by_id, ranked)
    return {
        "records": list(records),
        "records_by_id": records_by_id,
        "postings": postings,
        "ranked": ranked,
        "cuts": cuts,
        "vocab": sorted(postings),
    }


def build(records, budget=None):
    """File every redirect under its site; one unit per record filing."""
    return assemble(records, budget=budget)


def serialize(index):
    """Write the index out as deterministic compact bytes."""
    payload = {
        "m": _MAGIC,
        "v": _LEDGER_VERSION,
        "r": [[row[key] for key in _ROW] for row in index["records"]],
        "p": {bucket: list(index["postings"][bucket])
              for bucket in index["vocab"]},
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True,
                      ensure_ascii=False).encode("utf-8")


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown index payload")
    records = [dict(zip(_ROW, row)) for row in payload.get("r", ())]
    postings = {bucket: list(ids) for bucket, ids in payload.get("p", {}).items()}
    return assemble(records, postings=postings)
