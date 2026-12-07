# bb-system — central install

This is the **central, target-agnostic** install of the Web Bug-Bounty System (promoted from `bb-system-test/`, 2026-12-07). It is the source of truth that per-engagement folders reference.

**You are in the CENTRAL dir — this is for maintaining the system, not for hunting.** There is no target here and no `scope.md`, so the Floor's scope gate denies all active testing by design. To run an engagement, scaffold one:

```
hunt <name>            # creates ~/Targets/<name>/ (hybrid layout) and wires this brain in
hunt <name> --go       # …then cd into it and launch the session
```

The operating brain follows. Every path it names (`methodology/`, `architecture/`, `knowledge/`, `tools/`, `execution/`) is relative to **this** directory (`~/bb-system/`).

@SYSTEM-PROMPT.md

---

## Maintaining this system

- **Knowledge base:** `methodology/` (METHODOLOGY · TRIGGERS · PLAYBOOK · VALIDATORS · FINDING-LIFECYCLE · SEVERITY-RUBRIC · COVERAGE-MODEL · ARSENAL-BRIDGE) + `methodology/cards/{vuln,tech,tool,recon}/` + `knowledge/raw/` (280 verbatim HackTricks pages).
- **Proven primitives** live in `~/.claude/arsenal/` (global, cross-target) and are bridged in via `methodology/ARSENAL-BRIDGE.md`. New primitives are filed there with the `writeup-ingest` skill — never duplicated into this tree.
- **Skills** auto-load from the global `~/.claude/skills/` (112 skills) in every session; they are not bundled here.
- **Floor code:** `execution/floor.py` (+ `tests/`, `profiles/`) is a proven fail-closed library; `proof_slice.py` is a no-traffic staging/scope-check demo. The autonomous backend (`loop.py`, `backends/`) is intentionally unbuilt — the supported mode is **operator-in-the-loop** (SYSTEM-PROMPT §1 rule 6).
- **Gate before trusting a change:** `python3 execution/tests/test_floor.py && python3 execution/tests/test_floor_adversarial.py && python3 execution/proof_slice.py`.
- **Provenance / backlog:** `STATUS.md`, `XBOW-LESSONS.md`, `research/xbow/` (not auto-loaded).
