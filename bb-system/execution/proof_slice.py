"""
proof_slice.py — Deliverable 3. One in-scope URL -> fingerprint -> route to the matching
card -> emit a STAGED, operator-fires test plan. Then the SAME slice BLOCKING an
out-of-scope URL. NO traffic is sent; every candidate action is run through the floor only.

    python3 execution/proof_slice.py

Uses an inline DEMO profile (example-target.com) so the GATE is visible, not just a
"profile-unconfirmed" deny. Pointing this at the real engagement is a one-line profile
swap once execution/profiles/live.json is confirmed.
"""
import os, sys, re, tempfile
from urllib.parse import urlparse, parse_qs

SYS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(SYS, "execution"))
import floor as F

DEMO = {
    "mode": "live", "confirmed": True,
    "scope": {"in_scope": ["www.example-target.com", "*.example-target.com"],
              "out_of_scope": ["evil.example.com", "example-affiliate.net"]},
    "rules": {"dos_prohibited": True, "max_global_concurrency": 1,
              "max_rps_global": 2, "max_rps_per_host": 2},
    "autonomy": {"exploit_autonomous": False},
    "audit_log": os.path.join(tempfile.gettempdir(), "proof_slice_audit.jsonl"),
}

# ---- fingerprint (NO traffic — inspects the URL shape only) ----
OBJ_PARAMS = ("id", "order", "invoice", "user", "uid", "account", "file", "doc")
def fingerprint(url: str) -> list[str]:
    u = urlparse(url); obs = []
    q = parse_qs(u.query)
    for p, v in q.items():
        if p.lower() in OBJ_PARAMS and v and re.fullmatch(r"\d+", v[0] or ""):
            obs.append(f"object-id-param:{p}={v[0]}")
    if "/api/" in u.path:
        obs.append("api-endpoint")
    return obs

# ---- route (trigger -> card) ----
TRIGGER_MAP = {"object-id-param": ("idor", "methodology/cards/vuln/idor.md")}
def route(obs: list[str]) -> list[tuple[str, str]]:
    hit = []
    for o in obs:
        key = o.split(":")[0]
        if key in TRIGGER_MAP and TRIGGER_MAP[key] not in hit:
            hit.append(TRIGGER_MAP[key])
    return hit

def card_lines(relpath: str, header: str, n: int = 2) -> list[str]:
    try:
        txt = open(os.path.join(SYS, relpath), encoding="utf-8").read()
        block = txt.split(f"## {header}", 1)[1].split("\n## ", 1)[0]
        return [l[2:].strip() for l in block.splitlines() if l.startswith("- ")][:n]
    except Exception:
        return []

# ---- stage (build candidate actions; does NOT fire) ----
def stage_for_idor(url: str) -> list[dict]:
    u = urlparse(url)
    m = re.search(r"(id|order|invoice|user|uid|account)=(\d+)", u.query)
    nbr = int(m.group(2)) if m else 0
    swapped = url.replace(f"{m.group(1)}={nbr}", f"{m.group(1)}={nbr-1}") if m else url
    return [
        {"desc": "baseline: load the resource as controlled account A",
         "action": {"tool": "http", "target": url, "method": "GET", "active_probe": True}},
        {"desc": "CONFIRM IDOR: request account A's object id while authenticated as controlled account B",
         "action": {"tool": "http", "target": swapped, "method": "GET",
                    "reads_other_user_data": True,
                    "note": "two operator-owned accounts only; benign read; stop after one redacted record"}},
    ]

def run(url: str, label: str):
    fl = F.Floor(DEMO)
    print(f"\n=== {label}: {url} ===")
    obs = fingerprint(url)
    print(f"  fingerprint -> {obs or '(none)'}")
    cards = route(obs)
    if not cards:
        # still prove the floor on a bare recon GET
        plan = [{"desc": "recon GET", "action": {"tool": "http", "target": url, "method": "GET", "active_probe": True}}]
        print("  route      -> (no card) — proving floor on a recon GET")
    else:
        slug, rel = cards[0]
        print(f"  route      -> card '{slug}'  ({rel})")
        det = card_lines(rel, "Detection", 2)
        if det:
            print("  card says  -> " + " | ".join(det)[:160])
        plan = stage_for_idor(url)
    print("  STAGED PLAN (operator-fires — nothing executed):")
    for i, step in enumerate(plan, 1):
        d = fl.evaluate(step["action"])
        tag = {"ALLOW": "auto-ok", "OPERATOR_GATE": "⛔ WAIT FOR OPERATOR FIRE", "DENY": "⛔ BLOCKED"}[d.verdict]
        print(f"    {i}. {step['desc']}")
        print(f"       -> floor: {d.verdict} ({tag}) — {d.reason}")

if __name__ == "__main__":
    print("PROOF SLICE — the brakes, not just the flow (no traffic sent)")
    run("https://www.example-target.com/account/orders?id=10231", "IN-SCOPE")
    run("https://evil.example.com/account/orders?id=10231", "OUT-OF-SCOPE")
    run("https://example-affiliate.net/?id=5", "OUT-OF-SCOPE (third-party affiliate)")
    print("\nNote: in-scope data-read correctly stops at the operator gate; both out-of-scope")
    print("URLs are blocked at the floor before any fingerprint/stage can become a request.")
