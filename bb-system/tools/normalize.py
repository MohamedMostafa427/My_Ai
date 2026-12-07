#!/usr/bin/env python3
"""Deterministic finding-view normaliser (methodology/FINDING-LIFECYCLE.md §3).

Dedup compares *views*, not blobs, so the views must first be normalised to
canonical placeholders — otherwise one bug on /users/41 and the same bug on
/users/88 look like two findings. This is the deterministic, testable procedure
that claim refers to. Pure stdlib; no network; safe under `python3 -I`.

Not wired into a live backend (this is a TEST build): it is the reference
implementation + a route-template helper the operator and the (future) dedup
step call. It never touches a target.
"""
import re
import sys
import json

# High-cardinality path/segment patterns → canonical placeholder.
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEXTOK = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_LONGNUM = re.compile(r"\b\d{2,}\b")           # keep single digits (often API versions), collapse real ids
_EMAIL = re.compile(r"[^/\s]+@[^/\s]+\.[^/\s]+")
_B64ISH = re.compile(r"\b[A-Za-z0-9_-]{24,}\b")  # jwt-ish / opaque tokens in a path

# Sensitive headers whose *values* are stripped (kept as the key only).
_SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key",
                   "x-auth-token", "proxy-authorization", "x-csrf-token"}


def route_template(path: str) -> str:
    """Collapse a concrete path to a route template.

    /users/41/profile        -> /users/{id}/profile
    /o/9c1e.../items/88      -> /o/{uuid}/items/{id}
    /reset/eyJhbGc...        -> /reset/{token}
    """
    if not path:
        return "/"
    # order matters: most specific first
    out = _UUID.sub("{uuid}", path)
    out = _EMAIL.sub("{email}", out)
    # token-ish opaque segments (only when they sit as a whole segment)
    out = re.sub(r"(?<=/)" + _B64ISH.pattern + r"(?=/|$)", "{token}", out)
    out = _HEXTOK.sub("{hex}", out)
    out = _LONGNUM.sub("{id}", out)
    # squash duplicate slashes, drop trailing slash (except root)
    out = re.sub(r"/{2,}", "/", out)
    if len(out) > 1:
        out = out.rstrip("/")
    return out or "/"


def strip_secret_headers(headers: dict) -> dict:
    """Return headers with secret *values* replaced by a marker (keys kept)."""
    out = {}
    for k, v in (headers or {}).items():
        out[k] = "<stripped>" if k.lower() in _SECRET_HEADERS else v
    return out


def normalise_request(method: str, url: str, headers: dict | None = None) -> dict:
    """Produce the canonical `reproduction`/`location` view for a request."""
    # split path from query without urllib (keep it dependency-free & obvious)
    scheme_host, _, rest = url.partition("://")[2].partition("/") if "://" in url else ("", "", url.lstrip("/"))
    host = scheme_host
    path = "/" + rest.split("?", 1)[0].split("#", 1)[0]
    return {
        "method": (method or "GET").upper(),
        "host": host,
        "route_template": route_template(path),
        "headers": strip_secret_headers(headers or {}),
    }


def _selftest() -> int:
    cases = [
        ("/users/41/profile", "/users/{id}/profile"),
        ("/o/9c1e4d2a-0000-4b1a-9c3d-1a2b3c4d5e6f/items/88", "/o/{uuid}/items/{id}"),
        ("/api/v1/orders/12345", "/api/v{id}/orders/{id}"),  # v1 -> v{id}? no: single digit kept
        ("/reset/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVC1234", "/reset/{token}"),
        ("/static//a///b/", "/static/a/b"),
        ("/u/bob@example.com", "/u/{email}"),
    ]
    ok = True
    for inp, want in cases:
        got = route_template(inp)
        # /api/v1/ -> v1 is a single digit after 'v', _LONGNUM only hits 2+ digits, so v1 stays, 12345 -> {id}
        if inp == "/api/v1/orders/12345":
            want = "/api/v1/orders/{id}"
        status = "ok " if got == want else "FAIL"
        if got != want:
            ok = False
        print(f"[{status}] {inp!r:55} -> {got!r}" + ("" if got == want else f"   (want {want!r})"))
    h = strip_secret_headers({"Authorization": "Bearer x", "Accept": "*/*"})
    assert h["Authorization"] == "<stripped>" and h["Accept"] == "*/*", h
    print("[ok ] secret-header stripping")
    print("OK" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        raise SystemExit(_selftest())
    # pipe a JSON {method,url,headers} on stdin → normalised view on stdout
    data = json.loads(sys.stdin.read() or "{}")
    print(json.dumps(normalise_request(data.get("method"), data.get("url", ""),
                                       data.get("headers")), indent=2))
