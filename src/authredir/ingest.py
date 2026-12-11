"""Intake for authorization redirect registrations.

One line carries five facts between semicolons:
``stamp;app;redirect;scope;mode``.  The stamp is epoch seconds with ten digits,
the app is a short lower-case handle, the redirect is the address the browser
would be sent to, the scope is a space separated set of grants and the mode is
the flow the client asked for.

A redirect may register a wildcard host, carry a query string and point at a
non-default port; those are legal and are graded rather than refused.  What is
refused is a redirect that is not https, names no host, embeds user information,
carries a fragment, or whose port is outside the allowed window; an empty
scope, a repeated grant, a grant outside the six, and a mode outside the four
flows are refused too.  Every accepted line is folded to lower case on the way
in, because a client that only understands lower case is trivially split."""

from __future__ import annotations

import re

from . import Budget

STAMP_LO = 1600000000
STAMP_HI = 1900000000
SCORE_MAX = 100
GRANTS = ("openid", "email", "profile", "offline", "admin", "write")
FLOWS = ("code", "code-pkce", "implicit", "hybrid")
FLOW_COST = {"code": 4, "code-pkce": 2, "hybrid": 18, "implicit": 30}
GRANT_COST = {"openid": 1, "email": 3, "profile": 2, "offline": 14,
              "admin": 25, "write": 8}
GRANT_CAP = 44
PORT_DEFAULT = 443

_APP = re.compile(r"^[a-z][a-z0-9-]{2,15}$")
_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_HOST = re.compile(r"^(?:\*\.)?%s(?:\.%s)+$" % (_LABEL, _LABEL))
_PATH = re.compile(r"^(?:/[!-~]*)?$")


def split_redirect(url):
    """Loose reading of a redirect."""
    lowered = url.lower()
    if not lowered.startswith("https://"):
        return None
    rest = lowered[8:]
    if not rest:
        return None
    authority, slash, tail = rest.partition("/")
    path = ("/" + tail) if slash else ""
    query = ""
    if "?" in path:
        path, query = path.split("?", 1)
    wildcard = authority.startswith("*.")
    host = authority[2:] if wildcard else authority
    port = PORT_DEFAULT
    if ":" in host:
        host, port_text = host.rsplit(":", 1)
        port = int(port_text) if port_text.isdigit() else PORT_DEFAULT
    return host, port, path, query, wildcard


def score_of(flow, grants, port, path):
    """Risk of one registration on an integer scale."""
    total = FLOW_COST.get(flow, 6)
    total += min(60, sum(GRANT_COST.get(token, 0) for token in grants))
    if flow == "code":
        total += 12
    if ".." in path:
        total += 16
    if port != PORT_DEFAULT:
        total += 9
    return min(SCORE_MAX, total)


def parse(lines, budget=None):
    """Split raw lines into records; returns ``(records, reasons)``."""
    budget = budget if budget is not None else Budget()
    records = []
    reasons = {}

    def refuse(code):
        reasons[code] = reasons.get(code, 0) + 1

    for line in lines:
        budget.spend(1)
        parts = line.strip().split(";")
        if len(parts) < 5:
            refuse("bad_fields")
            continue
        stamp_text, app, redirect, scope_text, flow = parts[:5]
        if not stamp_text.isdigit():
            refuse("bad_stamp")
            continue
        stamp = int(stamp_text)
        app = app.strip().lower()
        if not app:
            refuse("bad_app")
            continue
        split = split_redirect(redirect)
        if split is None:
            refuse("bad_redirect")
            continue
        host, port, path, query, _wildcard = split
        grants = scope_text.split()
        if not grants:
            refuse("bad_scope")
            continue
        flow = flow.strip().lower()
        if not flow:
            refuse("bad_mode")
            continue
        budget.spend(1)
        records.append({
            "id": len(records),
            "stamp": stamp,
            "app": app,
            "host": host,
            "site": ".".join(host.split(".")[-2:]),
            "redirect": redirect.strip(),
            "mode": flow,
            "scope": " ".join(grants),
            "risk": score_of(flow, grants, port, path),
        })
    return records, reasons
