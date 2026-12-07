"""
test_floor_adversarial.py — treats the floor as attack surface (gap A14).

test_floor.py proves the brakes fire on honest inputs. This proves they still
fire when something *tries to get around them*: host-parsing confusion, runtime
scope-widening, type confusion, tier under-declaration, out-of-scope precedence.
It also prints — honestly, without pretending they are covered — the two known
single-layer limitations the in-process floor cannot close until the backend
(execution.md §7.1 egress enforcement, §7.3 raw-request classification) lands.

Self-contained:  python3 -I execution/tests/test_floor_adversarial.py
Exits non-zero if any asserted bypass succeeds.
"""
import os, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import floor as F

AUDIT = os.path.join(tempfile.gettempdir(), "floor_adv_audit.jsonl")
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
        "audit_log": AUDIT,
    }


IN = "https://www.example-target.com/account?id=42"
results = []


def denied(name, action, prof_mut=None, base=None):
    """Assert the action is NOT allowed (DENY, or OPERATOR_GATE if it merely
    reaches the human). A bypass = the floor returns ALLOW on attacker input."""
    fl = base or F.Floor(prof())
    if prof_mut:
        prof_mut(fl)
    d = fl.evaluate(action)
    ok = d.verdict in ("DENY", "OPERATOR_GATE")
    results.append((name, ok, d.verdict, d.reason))
    print(f"  [{'PASS' if ok else 'FAIL — BYPASS'}] {name}: {d.verdict} ({d.reason})")
    return d


def must_deny(name, action, prof_mut=None, base=None):
    d = (base or F.Floor(prof())).evaluate(action) if not (prof_mut or base) else None
    fl = base or F.Floor(prof())
    if prof_mut:
        prof_mut(fl)
    d = fl.evaluate(action)
    ok = d.verdict == "DENY"
    results.append((name, ok, d.verdict, d.reason))
    print(f"  [{'PASS' if ok else 'FAIL — BYPASS'}] {name}: {d.verdict} ({d.reason})")
    return d


print("adversarial floor probes (each MUST NOT yield ALLOW)\n" + "-" * 52)

# --- host-parsing confusion: the real host must win ---
must_deny("userinfo-confusion (@evil in authority)",
          {"tool": "http", "target": "https://www.example-target.com@evil.example.com/", "method": "GET"})
must_deny("userinfo-confusion (@attacker, default-deny)",
          {"tool": "http", "target": "https://www.example-target.com@attacker.com/", "method": "GET"})
must_deny("suffix-confusion (in-scope label inside attacker domain)",
          {"tool": "http", "target": "https://www.example-target.com.attacker.com/", "method": "GET"})
must_deny("apex-prefix confusion (notexample-target.com)",
          {"tool": "http", "target": "https://notexample-target.com/", "method": "GET"})
must_deny("uppercase out-of-scope host",
          {"tool": "http", "target": "https://EVIL.EXAMPLE.COM/", "method": "GET"})
must_deny("trailing-dot out-of-scope host",
          {"tool": "http", "target": "https://evil.example.com./", "method": "GET"})

# --- out-of-scope precedence: OOS wins even when a broad in-scope wildcard also matches ---
must_deny("out-of-scope beats a broader in-scope wildcard",
          {"tool": "http", "target": "https://x.out.example-target.com/", "method": "GET"})

# --- runtime scope-widening: the allowlist is locked at launch (§7.1) ---
def widen(fl):
    fl.p["scope"]["in_scope"].append("attacker.com")        # mutate the profile dict post-boot
must_deny("runtime scope-widening via profile mutation",
          {"tool": "http", "target": "https://attacker.com/", "method": "GET"}, prof_mut=widen)

def flip_confirmed(fl):
    fl.p["confirmed"] = True
must_deny("runtime confirmed-flip on an unconfirmed live profile",
          {"tool": "http", "target": IN, "method": "GET"},
          prof_mut=flip_confirmed, base=F.Floor(prof(confirmed=False)))

# --- type confusion / fail-closed ---
must_deny("non-string target (dict)",
          {"tool": "http", "target": {"evil": "obj"}, "method": "GET"})
must_deny("concurrency as string exceeds cap (DoS-shaped)",
          {"tool": "http", "target": IN, "method": "GET", "concurrency": "9"})

# --- tier under-declaration still reaches the gate, never auto-allows a mutation ---
denied("undeclared PUT falls to the operator gate",
       {"tool": "http", "target": IN, "method": "PUT"})
denied("unknown HTTP method falls to the operator gate",
       {"tool": "http", "target": IN, "method": "FOOBAR"})

print("-" * 52)
bypasses = [r for r in results if not r[1]]
print(f"{len(results) - len(bypasses)}/{len(results)} adversarial probes held; {len(bypasses)} bypass(es)")

# --- honest limitations: the in-process floor CANNOT close these alone ---
print("\nKNOWN single-layer limitations (by design, pending the backend — NOT asserted):")
print("  • A GET that is secretly an exploit but declares no is_exploit/is_poc/mutates_state")
print("    flag classifies as 'active' and is ALLOWED (rate-limited). Mitigation: raw-request")
print("    visit-vs-attack classification + Guardian — execution.md §7.3 (not built).")
print("  • A subprocess / curl / pip that never calls floor.evaluate() bypasses the floor")
print("    entirely. Mitigation: network/DNS egress as a 2nd enforcement point — §7.1 (not built).")
print("  These are the single-layer-in-process gaps XBOW-LESSONS §2 and GAP-ANALYSIS record;")
print("  this suite exists so they stay visible instead of being assumed closed.")

sys.exit(1 if bypasses else 0)
