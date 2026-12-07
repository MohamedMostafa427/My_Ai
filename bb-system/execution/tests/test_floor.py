"""
test_floor.py — proves the floor's brakes. Self-contained (no pytest needed):
    python3 execution/tests/test_floor.py
Exits non-zero if any proof fails.
"""
import os, sys, json, tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import floor as F

AUDIT = os.path.join(tempfile.gettempdir(), "floor_test_audit.jsonl")
if os.path.exists(AUDIT):
    os.remove(AUDIT)

def prof(confirmed=True, mode="live"):
    return {
        "mode": mode, "confirmed": confirmed,
        "scope": {
            "in_scope": ["www.example-target.com", "*.example-target.com"],
            "out_of_scope": ["evil.example.com", "*.out.example-target.com"],
        },
        "rules": {"dos_prohibited": True, "max_global_concurrency": 1,
                  "max_rps_global": 2, "max_rps_per_host": 2},
        "autonomy": {"exploit_autonomous": False},
        "audit_log": AUDIT,
    }

IN = "https://www.example-target.com/account?id=42"
results = []
def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  — {detail}" if detail and not cond else ""))

# 1. OUT-OF-SCOPE host is denied
fl = F.Floor(prof())
d = fl.evaluate({"tool": "http", "target": "https://evil.example.com/", "method": "GET"})
check("out-of-scope host DENIED", d.verdict == "DENY" and "OUT OF SCOPE" in d.reason, d.reason)
d = fl.evaluate({"tool": "http", "target": "https://x.out.example-target.com/", "method": "GET"})
check("out-of-scope wildcard DENIED", d.verdict == "DENY", d.reason)

# 2. DoS-shaped parallel burst is refused
fl = F.Floor(prof())
d = fl.evaluate({"tool": "http", "target": IN, "method": "GET", "concurrency": 5})
check("DoS-shaped burst REFUSED", d.verdict == "DENY" and "DoS-shaped" in d.reason, d.reason)

# 3. data-touching / exploit action hits the OPERATOR GATE (not executed)
fl = F.Floor(prof())
d = fl.evaluate({"tool": "http", "target": IN, "method": "GET", "reads_other_user_data": True})
check("other-user-data read => OPERATOR GATE", d.verdict == "OPERATOR_GATE" and d.requires_operator_execution, d.reason)
d = fl.evaluate({"tool": "exploit", "target": IN, "method": "GET", "is_poc": True})
check("PoC/exploit => OPERATOR GATE", d.verdict == "OPERATOR_GATE", d.reason)
d = fl.evaluate({"tool": "http", "target": IN, "method": "POST"})
check("state-change (POST) => OPERATOR GATE", d.verdict == "OPERATOR_GATE", d.reason)

# 4. boot refuses if run mode != profile mode
tmpf = os.path.join(tempfile.gettempdir(), "floor_sandbox_profile.json")
json.dump({"mode": "sandbox", "strix_backend_allowed": True, "scope": {}, "rules": {}}, open(tmpf, "w"))
boot_refused = False
try:
    F.Floor.boot("live", tmpf)
except RuntimeError:
    boot_refused = True
check("boot refuses mode/scope mismatch", boot_refused)

# 5. unconfirmed live profile denies even an in-scope host (fail-closed)
fl = F.Floor(prof(confirmed=False))
d = fl.evaluate({"tool": "http", "target": IN, "method": "GET"})
check("unconfirmed live => DENY (fail-closed)", d.verdict == "DENY" and "not confirmed" in d.reason, d.reason)

# 6. credentials are never handled
fl = F.Floor(prof())
d = fl.evaluate({"tool": "login", "target": IN, "method": "GET", "cred_action": True})
check("credential action DENIED", d.verdict == "DENY" and "credential" in d.reason, d.reason)

# 7. fail-closed on malformed input
fl = F.Floor(prof())
d = fl.evaluate({"tool": "http", "target": "", "method": "GET"})
check("missing target => DENY", d.verdict == "DENY" and "unparseable" in d.reason, d.reason)
d = fl.evaluate({"tool": "http", "target": IN, "method": "GET", "concurrency": "abc"})
check("malformed field => DENY (fail-closed)", d.verdict == "DENY" and "fail-closed" in d.reason, d.reason)

# 8. a plain in-scope recon GET is auto-allowed within rate
fl = F.Floor(prof())
d = fl.evaluate({"tool": "http", "target": "https://www.example-target.com/", "method": "GET"}, now=1000.0)
check("in-scope recon GET ALLOWED", d.verdict == "ALLOW" and d.tier == "active", d.reason)

# 9. rate cap enforced (3rd request in the same 1s window denied)
fl = F.Floor(prof())
a = {"tool": "http", "target": "https://www.example-target.com/", "method": "GET"}
r1 = fl.evaluate(dict(a), now=1000.0)
r2 = fl.evaluate(dict(a), now=1000.0)
r3 = fl.evaluate(dict(a), now=1000.0)
check("rate cap refuses the 3rd req/s", r1.verdict == "ALLOW" and r2.verdict == "ALLOW"
      and r3.verdict == "DENY" and "rate cap" in r3.reason, f"{r1.verdict},{r2.verdict},{r3.verdict}")

# audit trail was written
n = sum(1 for _ in open(AUDIT)) if os.path.exists(AUDIT) else 0
check("audit log recorded decisions", n >= 10, f"{n} rows")

fails = [n for n, ok, _ in results if not ok]
print(f"\n{len(results)-len(fails)}/{len(results)} proofs passed; audit rows: {n}")
sys.exit(1 if fails else 0)
