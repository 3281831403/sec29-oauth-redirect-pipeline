"""Print the current value of every counted target next to its threshold.

Run from the repository root::

    python tools/bench.py

The batch is generated here, so the numbers move only when the implementation
moves.  Every line is one target: current value, comparison, threshold, verdict.
The last line repeats the readings in machine readable form.
"""

from __future__ import annotations

import gc
import json
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from authredir import Budget, index, pipeline  # noqa: E402

from batch import *  # noqa: E402,F403
from batch import (  # noqa: E402
    ACCEPTED, ACC_MIN, BAD, BUCKETS, BUILD_MAX, BYTES_MAX, CAPACITY, CORPUS,
    FLOORS, LARGE_ACCEPTED, LARGE_CORPUS, LARGE_BAD, LARGE_QOPS_MAX,
    LARGE_QUERIES, MEM_MAX, QOPS_MAX, QOPS_ONE_MAX, REPORT_KEYS, TAKE_MAX,
    WARM_RATIO_MAX, batch_with_rejects, f1, ids, make_specs, parse_reference,
    reference_hits, spec_at,
)


def pipeline_hits(state, spec):
    return pipeline.search(state, spec)["hits"]


def _row(name, fn, op, limit, default=-1):
    try:
        value = fn()
    except Exception:
        value = default
    return (name, value, op, limit)


def rows():
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)
    out = []

    def build_cost():
        budget = Budget()
        pipeline.build(lines, capacity=CAPACITY, budget=budget)
        return budget.units

    out.append(_row("intake+build units", build_cost, "<=", BUILD_MAX))

    def accepted():
        return pipeline.summarize(pipeline.build(lines, capacity=CAPACITY))["accepted"]

    def rejected():
        return pipeline.summarize(pipeline.build(lines, capacity=CAPACITY))["rejected"]

    out.append(_row("accepted lines", accepted, "==", ACCEPTED))
    out.append(_row("rejected lines", rejected, "==", BAD))

    def payload():
        return len(index.serialize(pipeline.build(lines, capacity=CAPACITY)["index"]))

    out.append(_row("payload bytes", payload, "<=", BYTES_MAX))

    def mean_overlap():
        state = pipeline.build(lines, capacity=CAPACITY)
        scores = [f1(pipeline_hits(state, spec), reference_hits(reference, spec))
                  for spec in make_specs(31, QUERIES)]
        return round(sum(scores) / len(scores), 4)

    out.append(_row("mean overlap", mean_overlap, ">=", ACC_MIN))

    def question_units():
        state = pipeline.build(lines, capacity=CAPACITY)
        for spec in make_specs(31, QUERIES):
            pipeline.search(state, spec)
        return state["budget"].units

    out.append(_row("question units", question_units, "<=", QOPS_MAX))

    def one_units():
        state = pipeline.build(lines, capacity=CAPACITY)
        for spec in make_specs(32, QUERIES, take=1):
            pipeline.search(state, spec)
        return state["budget"].units

    out.append(_row("take1 units", one_units, "<=", QOPS_ONE_MAX))

    def warm():
        state = pipeline.build(lines, capacity=CAPACITY)
        specs = [spec_at(BUCKETS[i % 3], FLOORS[i % 4], 5) for i in range(8)]
        before = state["budget"].units
        first = [pipeline.search(state, spec)["hits"] for spec in specs]
        first_cost = state["budget"].units - before
        before = state["budget"].units
        second = [pipeline.search(state, spec)["hits"] for spec in specs]
        second_cost = state["budget"].units - before
        ratio = 0.0 if not first_cost else second_cost / first_cost
        wrong = sum(1 for spec, hits in zip(specs, second)
                    if ids(hits) != ids(reference_hits(reference, spec)))
        return round(ratio, 3), wrong + (0 if first == second else 1)

    def warm_ratio():
        return warm()[0]

    def warm_mismatch():
        return warm()[1]

    out.append(_row("warm ratio", warm_ratio, "<=", WARM_RATIO_MAX))
    out.append(_row("warm mismatch", warm_mismatch, "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)

    def tenfold():
        state = pipeline.build(large_lines, capacity=CAPACITY)
        scores = [f1(pipeline_hits(state, spec), reference_hits(large_reference, spec))
                  for spec in make_specs(201, LARGE_QUERIES)]
        return round(sum(scores) / len(scores), 4), state["budget"].units

    def tenfold_overlap():
        return tenfold()[0]

    def tenfold_units():
        return tenfold()[1]

    out.append(_row("tenfold overlap", tenfold_overlap, ">=", ACC_MIN))
    out.append(_row("tenfold units", tenfold_units, "<=", LARGE_QOPS_MAX))

    def tenfold_peak():
        gc.collect()
        tracemalloc.start()
        state = pipeline.build(large_lines, capacity=CAPACITY)
        for spec in make_specs(202, 100):
            pipeline.search(state, spec)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        return peak

    out.append(_row("tenfold peak", tenfold_peak, "<=", MEM_MAX))

    def tenfold_accepted():
        state = pipeline.build(large_lines, capacity=CAPACITY)
        return pipeline.summarize(state)["accepted"]

    out.append(_row("tenfold accepted", tenfold_accepted, "==", LARGE_ACCEPTED))

    def faulty():
        return pipeline.summarize(pipeline.build(bad_lines()))["rejected"]

    out.append(_row("faulty refused", faulty, "==", BAD))

    def invalid():
        state = pipeline.build(make_lines(22, 80), capacity=CAPACITY)
        leaked = 0
        for spec in BAD_SPECS[:12]:
            try:
                if pipeline.search(state, spec).get("ok"):
                    leaked += 1
            except Exception:
                leaked += 1
        return leaked

    out.append(_row("invalid accepted", invalid, "==", 0))

    def same_payload():
        one = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
        two = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
        return 1 if index.serialize(one["index"]) == index.serialize(two["index"]) else 0

    def same_summary():
        one = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
        two = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
        return 1 if pipeline.text(one) == pipeline.text(two) else 0

    out.append(_row("same payload", same_payload, "==", 1))
    out.append(_row("same summary", same_summary, "==", 1))

    def summary_keys():
        state = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
        return len(pipeline.summarize(state))

    out.append(_row("summary keys", summary_keys, "==", len(REPORT_KEYS)))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    measured = rows()
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit),
                                         "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
