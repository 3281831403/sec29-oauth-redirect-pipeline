"""Intake for authorization redirect registrations.

One line carries five facts between semicolons:
``stamp;app;redirect;scope;mode``.  The stamp is epoch seconds with exactly
ten digits inside the supported window, the app is a short lower-case handle,
the redirect is the address the browser would be sent to, the scope is a space
separated set of grants and the mode is the flow the client asked for.

A redirect may register a wildcard host, carry a query string and point at a
non-default port; those are legal and are graded rather than refused.  What is
refused is a line with the wrong field count, an out-of-window stamp, a handle
outside the app grammar, a redirect that is not https / names no host / embeds
user information / carries a fragment / has a port outside the allowed window /
fails the host or path grammar, an empty / oversized / repeated / unknown
scope, and a mode outside the four flows.

Every accepted fact is folded to lower case on the way in, because a client
that only understands lower case is trivially split.  Validation order and
reason codes are the frozen contract shared with the reviewed checklist.
"""

from __future__ import annotations

import re

from . import Budget

STAMP_LO = 1600000000
STAMP_HI = 1900000000
STAMP_DIGITS = 10
SCORE_MAX = 100
FLOOR_MAX = 100
TAKE_MAX = 32

GRANTS = ("openid", "email", "profile", "offline", "admin", "write")
FLOWS = ("code", "code-pkce", "implicit", "hybrid")
REJECT_CODES = (
    "bad_fields",
    "bad_stamp",
    "bad_app",
    "bad_redirect",
    "bad_scope",
    "bad_mode",
)

FLOW_COST = {"code": 4, "code-pkce": 2, "hybrid": 18, "implicit": 30}
GRANT_COST = {"openid": 1, "email": 3, "profile": 2, "offline": 14,
              "admin": 25, "write": 8}
GRANT_CAP = 44
GRANT_COUNT_MAX = 4
PORT_DEFAULT = 443
PORT_MIN = 1024
PORT_MAX = 65535

_APP = re.compile(r"^[a-z][a-z0-9-]{2,15}$")
_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_HOST = re.compile(r"^(?:\*\.)?%s(?:\.%s)+$" % (_LABEL, _LABEL))


def read_redirect(text):
    """Read one redirect the way the browser/checklist does.

    Returns ``(bare_host, port, path, query, wildcard)`` or ``None`` when the
    address cannot be registered.  The whole address is folded to lower case
    before inspection, so an all-upper-case registration is accepted and
    folded rather than lost.
    """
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
    host, port = head, PORT_DEFAULT
    if ":" in head:
        host, port_text = head.rsplit(":", 1)
        if not port_text.isdigit():
            return None
        port = int(port_text)
        if port != PORT_DEFAULT and not PORT_MIN <= port <= PORT_MAX:
            return None
    if not _HOST.match(host):
        return None
    query = ""
    if "?" in path:
        path, query = path.split("?", 1)
    if path and not path.startswith("/"):
        return None
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in path):
        return None
    wildcard = host.startswith("*.")
    bare = host[2:] if wildcard else host
    return bare, port, path, query, wildcard


def score_of(flow, grants, wildcard, port, path, query):
    """Risk of one registration on the integer scale (0..100)."""
    total = FLOW_COST[flow] + min(GRANT_CAP, sum(GRANT_COST[g] for g in grants))
    if flow == "code":
        total += 12
    if wildcard:
        total += 22
    if ".." in path:
        total += 16
    if query:
        total += 11
    if port != PORT_DEFAULT:
        total += 9
    return min(SCORE_MAX, total)


def parse(lines, budget=None):
    """Split raw lines into records.

    Returns ``(records, reasons)`` where ``reasons`` always carries the six
    fixed rejection codes (zero when nothing failed).  Each line costs one
    abstract unit to touch and each accepted record costs one more to
    materialise.
    """
    budget = budget if budget is not None else Budget()
    records = []
    reasons = {code: 0 for code in REJECT_CODES}
    # Canonical string pool: the generated vocabulary is tiny, so every
    # record references the same folded site/app/mode objects instead of
    # carrying a fresh copy of an identical string.
    pool = {}

    def canonical(value):
        # First occurrence becomes the shared object; later identical values
        # reuse it, so a batch of repeated vocabulary keeps one string per
        # distinct value instead of one copy per record.
        return pool.setdefault(value, value)

    for line in lines:
        budget.spend(1)
        if not isinstance(line, str):
            # A non-text registration cannot carry the five facts; count it
            # as a malformed field line instead of raising.
            reasons["bad_fields"] += 1
            continue
        parts = line.strip().split(";")
        if len(parts) != 5:
            reasons["bad_fields"] += 1
            continue
        stamp_text, app_text, redirect_text, scope_text, mode_text = parts

        if len(stamp_text) != STAMP_DIGITS or not stamp_text.isdigit():
            reasons["bad_stamp"] += 1
            continue
        stamp = int(stamp_text)
        if not STAMP_LO <= stamp <= STAMP_HI:
            reasons["bad_stamp"] += 1
            continue

        app = app_text.strip().lower()
        if not _APP.match(app):
            reasons["bad_app"] += 1
            continue
        app = canonical(app)

        read = read_redirect(redirect_text)
        if read is None:
            reasons["bad_redirect"] += 1
            continue
        host, port, path, query, wildcard = read

        grants = scope_text.split()
        if (not grants or len(grants) > GRANT_COUNT_MAX
                or len(set(grants)) != len(grants)
                or any(token not in GRANTS for token in grants)):
            reasons["bad_scope"] += 1
            continue

        mode = mode_text.strip().lower()
        if mode not in FLOWS:
            reasons["bad_mode"] += 1
            continue
        mode = canonical(mode)

        site = ".".join(host.split(".")[-2:])
        site = canonical(site)
        scope = " ".join(grants)

        budget.spend(1)
        records.append({
            "id": len(records),
            "stamp": stamp,
            "app": app,
            "host": host,
            "site": site,
            "redirect": redirect_text.strip().lower(),
            "mode": mode,
            "scope": scope,
            "risk": score_of(mode, grants, wildcard, port, path, query),
        })
    return records, reasons
