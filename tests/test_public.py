"""Public checks for sec29-oauth-redirect-pipeline.

The batch below is generated deterministically, so a failure is reproducible.
Nothing here measures a budget; it pins the contract the counted targets rest
on: what a batch reports about itself, what a hit looks like, how the floor
narrows a bucket, and that a broken line never reaches the payload.
"""

from __future__ import annotations

import json
import random
import re

from authredir import index, pipeline

CORPUS = 380
BAD = 19
QUERIES = 28
CAPACITY = 8

LARGE_CORPUS = 3800
LARGE_BAD = 190
LARGE_QUERIES = 280

ACC_MIN = 0.95
QOPS_MAX = 234
QOPS_ONE_MAX = 73
WARM_RATIO_MAX = 0.05
BYTES_MAX = 38852
BUILD_MAX = 1537
LARGE_QOPS_MAX = 2532
MEM_MAX = 2953151
ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

CAPACITIES = (0, 1, 4, 7)

BUCKETS = ("partner-x.com", "northwind.io", "acme-labs.net", "delta-pay.co", "kite-mail.org", "orbit-store.dev")
FLOORS = (0, 25, 50, 75)
VALUE_KEY = "risk"
HIT_KEYS = {"id", "stamp", "app", "site", "mode", "risk"}
REPORT_KEYS = {"accepted", "rejected", "reject_reasons", "records", "sites", "requests", "hits", "cache_hits", "cache_misses", "version"}
BUCKET_KEY = "sites"
CODES = ("bad_fields", "bad_stamp", "bad_app", "bad_redirect", "bad_scope", "bad_mode")
TAKE_MAX = 32
FLOOR_MAX = 100
TAKE_KEY = "take"

_SITE = re.compile(r"^[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+$")
_REF_HOST = re.compile(r"^(?:\*\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")
_REF_APP = re.compile(r"^[a-z][a-z0-9-]{2,15}$")
GRANTS = ("openid", "email", "profile", "offline", "admin", "write")
FLOWS = ("code", "code-pkce", "implicit", "hybrid")
GRANT_WEIGHT = {"openid": 1, "email": 3, "profile": 2, "offline": 14,
                "admin": 25, "write": 8}
FLOW_WEIGHT = {"code": 4, "code-pkce": 2, "hybrid": 18, "implicit": 30}


def read_redirect(text):
    lowered = text.lower()
    if not lowered.startswith("https://"):
        return None
    body = lowered[8:]
    if not body or "#" in body:
        return None
    head, sep, tail = body.partition("/")
    path = ("/" + tail) if sep else ""
    if "@" in head:
        return None
    host, port = head, 443
    if ":" in head:
        host, port_text = head.rsplit(":", 1)
        if not port_text.isdigit():
            return None
        port = int(port_text)
        if port != 443 and not 1024 <= port <= 65535:
            return None
    if not _REF_HOST.match(host):
        return None
    query = ""
    if "?" in path:
        path, query = path.split("?", 1)
    if path and not path.startswith("/"):
        return None
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in path):
        return None
    wildcard = host.startswith("*.")
    return (host[2:] if wildcard else host), port, path, query, wildcard


def risk_of(flow, grants, wildcard, port, path, query):
    total = FLOW_WEIGHT[flow] + min(44, sum(GRANT_WEIGHT[g] for g in grants))
    if flow == "code":
        total += 12
    if wildcard:
        total += 22
    if ".." in path:
        total += 16
    if query:
        total += 11
    if port != 443:
        total += 9
    return min(100, total)


def parse_reference(lines):
    out = []
    for line in lines:
        parts = line.strip().split(";")
        if len(parts) != 5:
            continue
        stamp_text, app, redirect, scope_text, flow = parts
        if len(stamp_text) != 10 or not stamp_text.isdigit():
            continue
        stamp = int(stamp_text)
        if not 1600000000 <= stamp <= 1900000000:
            continue
        app = app.strip().lower()
        if not _REF_APP.match(app):
            continue
        read = read_redirect(redirect)
        if read is None:
            continue
        host, port, path, query, wildcard = read
        grants = scope_text.split()
        if not grants or len(grants) > 4 or len(set(grants)) != len(grants):
            continue
        if any(token not in GRANTS for token in grants):
            continue
        flow = flow.strip().lower()
        if flow not in FLOWS:
            continue
        out.append({
            "id": len(out),
            "stamp": stamp,
            "app": app,
            "host": host,
            "site": ".".join(host.split(".")[-2:]),
            "redirect": redirect.strip().lower(),
            "mode": flow,
            "scope": " ".join(grants),
            "risk": risk_of(flow, grants, wildcard, port, path, query),
        })
    return out


def reference_hits(records, spec):
    hits = [
        {"id": row["id"], "stamp": row["stamp"], "app": row["app"],
         "site": row["site"], "mode": row["mode"], "risk": row["risk"]}
        for row in records
        if row["site"] == spec["site"].lower()
        and row["risk"] >= spec["min_risk"]
    ]
    hits.sort(key=lambda item: (-item["risk"], item["stamp"], item["id"]))
    return hits[: spec["take"]]


def spec_at(site, floor, take):
    return {"site": site, "min_risk": floor, "take": take}


def make_specs(seed, n, take=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        width = take if take is not None else rng.choice((2, 3, 4, 5, 6))
        out.append(spec_at(rng.choice(BUCKETS), rng.choice(FLOORS), width))
    return out


def bucket_of(hit):
    return hit["site"]


def order_key(hit):
    return (-hit["risk"], hit["stamp"], hit["id"])


def folded_ok(hit):
    return hit["site"] == hit["site"].lower()


def ids(hits):
    return [hit["id"] for hit in hits]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


APPS = ("crm-portal", "ledger-sync", "atlas-ops", "inbox-relay", "quota-desk",
        "billing-hub", "audit-view", "media-drop")
SITES = ("partner-x.com", "northwind.io", "acme-labs.net", "delta-pay.co",
         "kite-mail.org", "orbit-store.dev")
SUBS = ("login", "sso", "auth", "id", "accounts")
PATHS = ("/cb", "/callback", "/oauth/return", "/auth/done", "/cb/../admin",
         "/return", "/v2/consent")
SCOPE_SETS = ("openid", "openid email", "openid profile email", "offline openid",
              "openid write", "openid admin", "admin write offline", "email")
FLOW_CHOICES = ("code", "code", "code-pkce", "hybrid", "implicit")


def make_lines(seed, n):
    rng = random.Random(seed)
    stamp = 1655000000
    out = []
    for _ in range(n):
        stamp += rng.randint(1, 12)
        site = rng.choice(SITES)
        host = "%s.%s" % (rng.choice(SUBS), site)
        if rng.random() < 0.12:
            host = "*." + host
        uri = "https://%s%s" % (host, rng.choice(PATHS))
        if rng.random() < 0.16:
            uri += "?next=%d" % rng.randint(1, 90)
        if rng.random() < 0.10:
            uri = uri.replace(host, host + ":8443", 1)
        out.append("%d;%s;%s;%s;%s" % (stamp, rng.choice(APPS), uri,
                                       rng.choice(SCOPE_SETS),
                                       rng.choice(FLOW_CHOICES)))
    return out


def bad_lines():
    s = "1655000000"
    app = "crm-portal"
    url = "https://login.partner-x.com/cb"
    return [
        "%s;%s;%s;openid" % (s, app, url),
        "%s;%s;%s;openid;code;extra" % (s, app, url),
        "165500000;%s;%s;openid;code" % (app, url),
        "16550000x0;%s;%s;openid;code" % (app, url),
        "1200000000;%s;%s;openid;code" % (app, url),
        "1950000000;%s;%s;openid;code" % (app, url),
        "%s;9lives;%s;openid;code" % (s, url),
        "%s;x;%s;openid;code" % (s, url),
        "%s;crm_portal;%s;openid;code" % (s, url),
        "%s;%s;http://login.partner-x.com/cb;openid;code" % (s, app),
        "%s;%s;https://;openid;code" % (s, app),
        "%s;%s;https://deploy@login.partner-x.com/cb;openid;code" % (s, app),
        "%s;%s;https://login.partner-x.com:80/cb;openid;code" % (s, app),
        "%s;%s;%s#frag;openid;code" % (s, app, url),
        "%s;%s;%s;;code" % (s, app, url),
        "%s;%s;%s;openid shell;code" % (s, app, url),
        "%s;%s;%s;openid openid;code" % (s, app, url),
        "%s;%s;%s;openid;token" % (s, app, url),
        "%s;%s;%s;openid;implicitx" % (s, app, url),
    ]


def malformed_lines():
    return bad_lines()


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def upper_lines(seed, n):
    out = []
    for line in make_lines(seed, n):
        stamp, app, url, scope, flow = line.split(";")
        out.append("%s;%s;%s;%s;%s" % (stamp, app, url.upper(), scope, flow))
    return out


BAD_SPECS = [
    "not a question",
    None,
    17,
    {},
    {"site": BUCKETS[0], "min_risk": 0},
    {"site": BUCKETS[0], "min_risk": 0, "take": 5, "extra": 1},
    {"site": "single", "min_risk": 0, "take": 5},
    {"site": "", "min_risk": 0, "take": 5},
    {"site": BUCKETS[0], "min_risk": 0, "take": 0},
    {"site": BUCKETS[0], "min_risk": 0, "take": TAKE_MAX + 1},
    {"site": BUCKETS[0], "min_risk": -1, "take": 5},
    {"site": BUCKETS[0], "min_risk": FLOOR_MAX + 1, "take": 5},
    {"site": BUCKETS[0], "min_risk": True, "take": 5},
    {"site": BUCKETS[0], "min_risk": 0, "take": True},
    {"site": 7, "min_risk": 0, "take": 5},
]



def test_batch_reports_clean_and_broken_lines():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 46
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == len(bad_lines())


def test_hit_shape_and_ranking():
    lines = make_lines(12, 104) + bad_lines()
    state = pipeline.build(lines)
    assert pipeline.summarize(state)["rejected"] == len(bad_lines())
    spec = spec_at(BUCKETS[0], 0, 5)
    answer = pipeline.search(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    assert 0 < len(hits) <= 5
    for hit in hits:
        assert set(hit) == HIT_KEYS
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert isinstance(hit["stamp"], int)
        assert isinstance(hit[VALUE_KEY], int)
        assert bucket_of(hit) == BUCKETS[0]
    order = [order_key(hit) for hit in hits]
    assert order == sorted(order)


def test_bucket_selection_and_order():
    lines = make_lines(13, 152) + bad_lines()
    reference = parse_reference(lines)
    state = pipeline.build(lines)
    assert pipeline.summarize(state)["accepted"] == 152
    assert pipeline.summarize(state)["records"] == 152
    spec = spec_at(BUCKETS[1], FLOORS[0], 8)
    got = [hit["id"] for hit in pipeline.search(state, spec)["hits"]]
    want = [hit["id"] for hit in reference_hits(reference, spec)]
    assert got
    assert got == want
    again = pipeline.search(state, spec)["hits"]
    assert all(hit[VALUE_KEY] >= FLOORS[0] for hit in again)


def test_broken_lines_stay_out_of_the_payload():
    good = make_lines(14, 24)
    lines = good[:12] + bad_lines() + good[12:]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 24
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 24
    assert len(state["index"]["records"]) == 24


def test_summary_column_set():
    lines = make_lines(15, 40)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert set(report) == REPORT_KEYS
    assert report["version"] == "1"
    assert report["accepted"] == 40
    rendered = pipeline.text(state)
    assert json.loads(rendered)["accepted"] == 40
