#!/usr/bin/env python3
"""Deterministic host/target scorer (methodology/COVERAGE-MODEL.md §4).

Turns raw recon signals into a ranked "hunt these first" list so one operator
spends first where signal is highest. The orchestrator ranks *leads per vuln*;
this ranks *targets* — the missing axis. Pure stdlib; no network; `-I` safe.

Input: a recon JSONL, one host record per line, e.g.
  {"host":"clutch.ig.com","status":200,"has_auth_form":true,"api_surface":true,
   "endpoint_count":320,"tech":["php","laravel"],"waf_present":true,
   "odd_redirects":1,"recently_changed":true}

Single in-scope host → no-op (nothing to order). No scale implied: ordering,
never parallel firing. Operator-fires and the floor are unchanged.
"""
import json
import math
import sys

# Weights: signal of exploitable surface, minus friction. Tunable, documented.
W = {
    "auth": 3.0,        # a login/auth form = session & access-control surface
    "api": 2.5,         # API surface = IDOR/BOLA/mass-assignment territory
    "endpoints": 1.5,   # breadth (log-scaled so 3000 doesn't dwarf everything)
    "tech": 1.2,        # per risky-tech hit
    "redirect": 1.0,    # odd/open redirects = a lead and a chain primitive
    "fresh": 1.5,       # recently changed = re-hunt priority (change-watch §6)
    "waf": 1.0,         # friction (subtracted): slower, not safer
}

# Tech strings that tend to carry server-side exploit surface.
RISKY_TECH = {"php", "laravel", "symfony", "struts", "spring", "jboss", "weblogic",
              "graphql", "wordpress", "drupal", "jenkins", "grafana", "confluence",
              "sharepoint", "aspnet", "rails", "django", "nextjs", "nuxt"}


def score_host(h: dict) -> float:
    s = 0.0
    s += W["auth"] * (1.0 if h.get("has_auth_form") else 0.0)
    s += W["api"] * (1.0 if h.get("api_surface") else 0.0)
    ec = max(0, int(h.get("endpoint_count", 0) or 0))
    s += W["endpoints"] * (math.log10(ec) if ec >= 1 else 0.0)
    tech = [str(t).lower() for t in (h.get("tech") or [])]
    s += W["tech"] * sum(1 for t in tech if t in RISKY_TECH)
    s += W["redirect"] * max(0, int(h.get("odd_redirects", 0) or 0))
    s += W["fresh"] * (1.0 if h.get("recently_changed") else 0.0)
    s -= W["waf"] * (1.0 if h.get("waf_present") else 0.0)
    return round(s, 3)


def rank(records: list[dict]) -> list[dict]:
    scored = [{"host": r.get("host", "?"), "score": score_host(r), "signals": r}
              for r in records]
    scored.sort(key=lambda x: (-x["score"], x["host"]))  # deterministic tie-break
    return scored


def _load_jsonl(path: str) -> list[dict]:
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def _selftest() -> int:
    sample = [
        {"host": "www.ig.com", "has_auth_form": True, "api_surface": False,
         "endpoint_count": 40, "tech": ["php"], "waf_present": True, "odd_redirects": 0},
        {"host": "api.ig.com", "has_auth_form": True, "api_surface": True,
         "endpoint_count": 320, "tech": ["laravel", "graphql"], "waf_present": False,
         "odd_redirects": 1, "recently_changed": True},
        {"host": "cdn.ig.com", "has_auth_form": False, "api_surface": False,
         "endpoint_count": 5, "tech": [], "waf_present": False},
    ]
    r = rank(sample)
    assert r[0]["host"] == "api.ig.com", r          # richest surface, no WAF, fresh → first
    assert r[-1]["host"] == "cdn.ig.com", r         # thin static → last
    # single host is a no-op (one entry, unchanged)
    assert len(rank(sample[:1])) == 1
    for row in r:
        print(f"  {row['score']:6.3f}  {row['host']}")
    print("OK")
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        raise SystemExit(_selftest())
    if len(sys.argv) != 2:
        print("usage: host_score.py <recon.jsonl>   (or --selftest)", file=sys.stderr)
        raise SystemExit(2)
    recs = _load_jsonl(sys.argv[1])
    if len(recs) <= 1:
        print(json.dumps(recs, indent=2))  # no-op: nothing to order
    else:
        print(json.dumps(rank(recs), indent=2))
